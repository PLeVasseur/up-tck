// SPDX-License-Identifier: Apache-2.0

//! Untrusted QM Streamer relay role executor (`qm-relay`) for cross-domain
//! Black-Channel topologies.
//!
//! Black-Channel isolation boundary: untrusted QM relays decode only outer
//! `UAttributes` headers, enforce route admission via
//! `up_streamer::StreamerEngine::forward_with_attributes`, and forward
//! payload bytes strictly as opaque octets with zero E2E or inner payload
//! inspection.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use up_core::{UAttributes, UMessageType, UUri as CoreUUri};
use up_streamer::{AttributesCarrierInput, FrameOutcome, StreamerConfig, StreamerEngine};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};
use up_transport_zenoh::{SubscriptionHandle, UUri as ZenohUUri, ZenohTransport};

use crate::process_harness::{wait_for_ready_file, write_ready_file_atomic};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    SHM_MAX_PAYLOAD, default_shm_config, publish_loaned_frame_on, receive_shm_frame,
};
use crate::transports::zenoh::{
    core_uri_to_zenoh, map_core_priority, open_ephemeral_tcp_listener,
    open_tcp_connector_subscriber, parse_locator_marker, publish_opaque_frame,
    wait_for_matching_publish_subscriber,
};
use crate::wires::protobuf::decode_attributes_wire;

/// Relay direction and direction-specific sync parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayDirection {
    /// Safety `iceoryx2` SHM ingress -> QM Streamer -> Zenoh TCP egress.
    ShmToZenoh {
        ingress_ready_file: String,
        inject_zenoh_bitflip: bool,
    },
    /// Zenoh TCP ingress -> QM Streamer -> Safety `iceoryx2` SHM egress.
    ZenohToShm {
        wait_egress_ready: String,
        wait_receiver_done: String,
    },
}

/// Typed invocation spec for `--internal-scenario-worker qm-relay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmRelaySpec {
    /// Direction-specific parameters.
    pub direction: RelayDirection,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// SHM service name connected to this relay.
    pub service: String,
    /// Zenoh listener ready file (written by `ShmToZenoh`, read by `ZenohToShm`).
    pub zenoh_ready_file: String,
    /// Peer relay ready file (read by `ShmToZenoh`, written by `ZenohToShm`).
    pub relay_b_ready_file: String,
    /// Peer relay done file (read by `ShmToZenoh`, written by `ZenohToShm`).
    pub relay_b_done_file: String,
    /// Local Zenoh transport authority name.
    pub zenoh_authority: String,
    /// Canonical Zenoh topic URI string.
    pub zenoh_topic_uri: String,
    /// Configured `StreamerEngine` source key hash.
    pub source_key: u64,
    /// Configured `StreamerEngine` allowed encoding ID.
    pub allowed_encoding: u16,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `qm-relay`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmRelayReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Streamer outcome label.
    pub outcome: String,
    /// Streamer forwarded frame counter.
    pub forwarded: u64,
    /// Streamer refused frame counter.
    pub refused: u64,
    /// Streamer unreserved frame counter.
    pub unreserved: u64,
    /// Downstream SHM subscribers notified (`ZenohToShm`).
    pub delivered: usize,
    /// Whether the opaque Zenoh bit-flip fault was injected.
    pub bitflip_injected: bool,
    /// Opaque payload length forwarded.
    pub payload_len: usize,
    /// Bound ephemeral TCP listener locator (`ShmToZenoh`).
    pub locator: Option<String>,
}

struct ZenohCloseGuard {
    transport: Option<ZenohTransport>,
    sub_handle: Option<SubscriptionHandle>,
}

impl ZenohCloseGuard {
    fn new(transport: ZenohTransport, sub_handle: Option<SubscriptionHandle>) -> Self {
        Self {
            transport: Some(transport),
            sub_handle,
        }
    }

    fn transport(&self) -> Result<&ZenohTransport, String> {
        self.transport
            .as_ref()
            .ok_or_else(|| "zenoh transport already closed".to_owned())
    }

    fn close(mut self, label: &str) -> Result<(), String> {
        if let Some(t) = self.transport.take() {
            if let Some(h) = self.sub_handle.take() {
                t.unregister(h)
                    .map_err(|e| format!("{label} Zenoh unregister failed: {e}"))?;
            }
            t.close()
                .map_err(|e| format!("{label} Zenoh close failed: {e}"))?;
        }
        Ok(())
    }
}

impl Drop for ZenohCloseGuard {
    fn drop(&mut self) {
        if let Some(t) = self.transport.take() {
            if let Some(h) = self.sub_handle.take() {
                let _ = t.unregister(h);
            }
            let _ = t.close();
        }
    }
}

/// Deterministic FNV-1a 64-bit route source key derived from all five
/// canonical `up_core::UUri` components.
#[must_use]
pub fn route_source_key_for_uri(uri: &CoreUUri) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    let auth = uri.authority_bytes();
    feed(&u32::try_from(auth.len()).unwrap_or(u32::MAX).to_be_bytes());
    feed(auth);
    feed(&uri.uentity_type_id().to_be_bytes());
    feed(&uri.uentity_instance_id().to_be_bytes());
    feed(&[uri.uentity_major_version()]);
    feed(&uri.resource_id().to_be_bytes());
    hash
}

fn current_unix_ms() -> Result<u64, String> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("system wall clock precedes UNIX_EPOCH: {err}"))?;
    u64::try_from(dur.as_millis()).map_err(|_| "system wall clock overflowed u64 ms".to_owned())
}

fn outcome_tag(outcome: FrameOutcome) -> &'static str {
    match outcome {
        FrameOutcome::Forwarded { .. } => "forwarded",
        FrameOutcome::Refused { .. } => "refused",
        FrameOutcome::Unreserved => "unreserved",
        FrameOutcome::Deferred { .. } => "deferred",
    }
}

struct OpaqueFrame<'a> {
    attrs: &'a UAttributes<0, 0>,
    metadata: &'a [u8],
    payload: &'a [u8],
}

fn forward_opaque_frame<F>(
    engine: &mut StreamerEngine,
    source_key: u64,
    now_ms: u64,
    frame: &OpaqueFrame<'_>,
    egress_sink: F,
) -> Result<FrameOutcome, String>
where
    F: FnOnce(&[u8], &[u8]) -> Result<(), String>,
{
    let observed_key = frame
        .attrs
        .as_attributes_ref()
        .source
        .map_or_else(|| source_key.wrapping_add(1), route_source_key_for_uri);
    let input = AttributesCarrierInput::from_attributes(
        observed_key,
        frame.attrs,
        now_ms,
        frame.metadata,
        Some(frame.payload),
    );
    engine
        .forward_with_attributes(&input, |meta_out, payload_out| {
            let slice = payload_out.ok_or("streamer egress received absent payload")?;
            egress_sink(meta_out, slice)
        })
        .map_err(|err| format!("streamer forward_with_attributes failed: {err}"))
}

fn run_engine_and_report<F>(
    spec: &QmRelaySpec,
    frame: &OpaqueFrame<'_>,
    label: &str,
    mut report: QmRelayReport,
    egress_sink: F,
) -> Result<(), String>
where
    F: FnOnce(&[u8], &[u8], &mut QmRelayReport) -> Result<(), String>,
{
    let mut engine = StreamerEngine::new(StreamerConfig {
        source_key: spec.source_key,
        allowed_encoding: spec.allowed_encoding,
        max_payload: u64::try_from(SHM_MAX_PAYLOAD).unwrap_or(u64::MAX),
    })
    .map_err(|err| format!("{label} StreamerEngine::new failed: {err}"))?;
    let outcome = forward_opaque_frame(
        &mut engine,
        spec.source_key,
        current_unix_ms()?,
        frame,
        |m, p| egress_sink(m, p, &mut report),
    )?;
    let stats = engine.stats();
    report.outcome = outcome_tag(outcome).to_owned();
    report.forwarded = stats.frames_forwarded;
    report.refused = stats.frames_refused_kernel;
    report.unreserved = stats.frames_unreserved;
    emit_worker_report(&report)?;
    if !matches!(outcome, FrameOutcome::Forwarded { .. }) {
        return Err(format!(
            "{label} streamer did not forward frame: {outcome:?}"
        ));
    }
    Ok(())
}

pub(crate) fn run_qm_relay(spec_json: &str) -> Result<(), String> {
    let spec: QmRelaySpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid relay spec: {err}"))?;
    let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
    let pid = std::process::id();
    let zenoh_topic = ZenohUUri::parse(&spec.zenoh_topic_uri)
        .map_err(|err| format!("qm-relay invalid zenoh_topic_uri: {err}"))?;
    let rem = || deadline.saturating_duration_since(Instant::now());

    match &spec.direction {
        RelayDirection::ShmToZenoh {
            ingress_ready_file,
            inject_zenoh_bitflip,
        } => {
            let label = "qm-relay(shm-to-zenoh)";
            let sub_a = Iceoryx2ShmSubscriber::open_or_create(&default_shm_config(
                &spec.service,
                &spec.root,
            ))
            .map_err(|err| format!("{label} SHM open failed: {err}"))?;
            let (transport, locator) = open_ephemeral_tcp_listener(&spec.zenoh_authority, label)?;
            let zenoh = ZenohCloseGuard::new(transport, None);
            write_ready_file_atomic(
                Path::new(&spec.zenoh_ready_file),
                &format!("pid={pid}\nlocator={locator}\n"),
            )?;
            let _ = wait_for_ready_file(Path::new(&spec.relay_b_ready_file), rem())?;
            wait_for_matching_publish_subscriber(zenoh.transport()?, &zenoh_topic, rem(), label)?;
            write_ready_file_atomic(Path::new(ingress_ready_file), &format!("pid={pid}\n"))?;

            let frame = receive_shm_frame(&sub_a, rem(), label)?;
            let decoded = decode_attributes_wire(&frame.metadata, label)?;
            let attrs = decoded.as_attributes_ref();
            if attrs.kind != Some(UMessageType::Publish) {
                return Err(format!("{label} expected Publish, got {:?}", attrs.kind));
            }
            let z_src = attrs
                .source
                .map(core_uri_to_zenoh)
                .transpose()?
                .ok_or_else(|| format!("{label} decoded UAttributes missing source URI"))?;
            let z_prio = map_core_priority(attrs.priority)?;
            let inject = *inject_zenoh_bitflip;
            let init = QmRelayReport {
                pid,
                locator: Some(locator),
                ..Default::default()
            };
            run_engine_and_report(
                &spec,
                &OpaqueFrame {
                    attrs: &decoded,
                    metadata: &frame.metadata,
                    payload: &frame.payload,
                },
                label,
                init,
                |meta_out, payload_out, rep| {
                    let mut outbound = payload_out.to_vec();
                    if inject {
                        let last = outbound.last_mut().ok_or("cannot bitflip empty payload")?;
                        *last ^= 0x01;
                        rep.bitflip_injected = true;
                    }
                    rep.payload_len = outbound.len();
                    publish_opaque_frame(
                        zenoh.transport()?,
                        z_src,
                        z_prio,
                        meta_out.to_vec(),
                        outbound,
                        label,
                    )
                },
            )?;
            let _ = wait_for_ready_file(Path::new(&spec.relay_b_done_file), rem())?;
            zenoh.close(label)?;
            drop(sub_a);
            Ok(())
        }
        RelayDirection::ZenohToShm {
            wait_egress_ready,
            wait_receiver_done,
        } => {
            let label = "qm-relay(zenoh-to-shm)";
            let _ = wait_for_ready_file(Path::new(wait_egress_ready), rem())?;
            let marker = wait_for_ready_file(Path::new(&spec.zenoh_ready_file), rem())?;
            let (transport, handle, rx) = open_tcp_connector_subscriber(
                &spec.zenoh_authority,
                parse_locator_marker(&marker)?,
                zenoh_topic,
                label,
            )?;
            let zenoh = ZenohCloseGuard::new(transport, Some(handle));

            let mut pub_b = Iceoryx2ShmPublisher::open_or_create(&default_shm_config(
                &spec.service,
                &spec.root,
            ))
            .map_err(|err| format!("{label} SHM open failed: {err}"))?;
            pub_b
                .update_connections()
                .map_err(|err| format!("{label} update_connections failed: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.relay_b_ready_file), &format!("pid={pid}\n"))?;

            let done_path = Path::new(&spec.relay_b_done_file);
            let received = rx.recv_timeout(rem()).map_err(|err| {
                let _ = write_ready_file_atomic(done_path, &format!("pid={pid}\n"));
                format!("{label} timed out waiting for Zenoh frame: {err}")
            })?;
            let decoded = decode_attributes_wire(&received.metadata, label).inspect_err(|_| {
                let _ = write_ready_file_atomic(done_path, &format!("pid={pid}\n"));
            })?;

            let init = QmRelayReport {
                pid,
                ..Default::default()
            };
            let res = run_engine_and_report(
                &spec,
                &OpaqueFrame {
                    attrs: &decoded,
                    metadata: &received.metadata,
                    payload: &received.payload,
                },
                label,
                init,
                |meta_out, payload_out, rep| {
                    let (n, _) = publish_loaned_frame_on(&mut pub_b, meta_out, payload_out, label)?;
                    if n != 1 {
                        return Err(format!("{label} SHM delivered to {n}, expected 1"));
                    }
                    rep.delivered = n;
                    rep.payload_len = payload_out.len();
                    Ok(())
                },
            );
            let _ = write_ready_file_atomic(done_path, &format!("pid={pid}\n"));
            res?;
            let _ = wait_for_ready_file(Path::new(wait_receiver_done), rem())?;
            zenoh.close(label)?;
            drop(pub_b);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::{EncodingId, UUID};

    use crate::wires::protobuf::{
        PROTOBUF_ENCODING, build_publish_attributes, build_topic_uri, encode_attributes_wire,
    };

    const TEST_PROTECTED_ENCODING: EncodingId = EncodingId(0xF102);

    #[test]
    fn route_source_key_is_deterministic_and_distinguishes_endpoints() {
        let a = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("a");
        let b = build_topic_uri(b"veh.other", 0x10AB, 1, 1, 0x8001).expect("b");
        let c = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8002).expect("c");
        assert_eq!(route_source_key_for_uri(&a), route_source_key_for_uri(&a));
        assert_ne!(route_source_key_for_uri(&a), route_source_key_for_uri(&b));
        assert_ne!(route_source_key_for_uri(&a), route_source_key_for_uri(&c));
    }

    #[test]
    fn qm_relay_streamer_forwards_opaque_bytes_and_refuses_policy_violations() {
        let topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("topic");
        let source_key = route_source_key_for_uri(&topic);
        let created_ms: u64 = 1_750_000_000_000;
        let now_ms = created_ms.saturating_add(50);
        let uuid = UUID::from_words((created_ms << 16) | 0x7000, 0x8000_0000_0000_0001);
        let mut engine = StreamerEngine::new(StreamerConfig {
            source_key,
            allowed_encoding: TEST_PROTECTED_ENCODING.0,
            max_payload: 256,
        })
        .expect("valid streamer config");

        let valid_attrs =
            build_publish_attributes(uuid, &topic, TEST_PROTECTED_ENCODING, 30_000).expect("attrs");
        let meta = encode_attributes_wire(&valid_attrs).expect("encode attrs");
        let opaque = b"opaque-payload-bytes-not-decoded-by-qm";
        let mut out = Vec::new();
        let ok = forward_opaque_frame(
            &mut engine,
            source_key,
            now_ms,
            &OpaqueFrame {
                attrs: &valid_attrs,
                metadata: &meta,
                payload: opaque,
            },
            |m, p| {
                assert_eq!(m, meta.as_slice());
                out.extend_from_slice(p);
                Ok(())
            },
        )
        .expect("forwarded");
        assert!(matches!(ok, FrameOutcome::Forwarded { .. }));
        assert_eq!(out.as_slice(), opaque);

        let mut egress_calls = 0_usize;
        for (uri, enc, expect_unreserved) in [
            (topic, PROTOBUF_ENCODING, false),
            (
                build_topic_uri(b"veh.offtopic", 0x10AB, 1, 1, 0x8001).expect("other"),
                TEST_PROTECTED_ENCODING,
                true,
            ),
        ] {
            let attrs = build_publish_attributes(uuid, &uri, enc, 30_000).expect("attrs");
            let wire = encode_attributes_wire(&attrs).expect("meta");
            let outcome = forward_opaque_frame(
                &mut engine,
                source_key,
                now_ms,
                &OpaqueFrame {
                    attrs: &attrs,
                    metadata: &wire,
                    payload: b"opaque",
                },
                |_, _| {
                    egress_calls += 1;
                    Ok(())
                },
            )
            .expect("handled");
            if expect_unreserved {
                assert_eq!(outcome, FrameOutcome::Unreserved);
            } else {
                assert!(matches!(outcome, FrameOutcome::Refused { .. }));
            }
        }
        assert_eq!(egress_calls, 0);
    }
}
