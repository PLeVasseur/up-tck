// SPDX-License-Identifier: Apache-2.0

//! Live four-process cross-domain Black-Channel compatibility probe for matrix
//! row `M08`:
//! `iceoryx2(no_std, Safety) -> QM Streamer -> zenoh(QM) -> QM Streamer -> iceoryx2(no_std, Safety)`,
//! Protobuf + E2E Profile 1 (Black Channel).
//!
//! Spawns four genuinely distinct OS processes (`safety-sender`, `qm-relay-a`,
//! `qm-relay-b`, `safety-receiver`; all four PIDs pairwise distinct and distinct
//! from the coordinator PID) over a private isolated shared-memory namespace
//! and explicit localhost Zenoh TCP (`tcp/127.0.0.1:0` with live bound locator
//! discovery via `ZenohTransport::listening_locators()`):
//! 1. Positive subcase `black_channel_iceoryx2_zenoh_roundtrip`:
//!    - `safety-sender` seals a fresh Protobuf `OwnedStatus` payload inside an
//!      E2E Profile 1 envelope bound to a pre-configured `ProtectedRouteConfig`,
//!      encodes real `UAttributes` (RFC 9562 UUIDv7, valid topic source URI,
//!      positive TTL, distinct protected encoding ID `0xF102`), and sends over
//!      `iceoryx2` `v0` SHM ingress Service A (`<= 1` copy), recording exact
//!      `first_shm_egress_bytes`.
//!    - `qm-relay-a` (`mod qm_relay`, strictly isolated from `up-wire-e2e`)
//!      receives raw metadata + opaque payload bytes from Service A, drives
//!      `up_streamer::StreamerEngine::forward_with_attributes` with real
//!      `now_ms`, and publishes unchanged bytes over `up-transport-zenoh`.
//!    - `qm-relay-b` (`mod qm_relay`, strictly isolated from `up-wire-e2e`)
//!      receives from Zenoh, drives its own `StreamerEngine::forward_with_attributes`
//!      with real `now_ms`, and forwards unchanged metadata + opaque payload bytes
//!      into `iceoryx2` `v0` SHM egress Service B (`<= 1` copy).
//!    - `safety-receiver` reads from Service B, records `last_shm_ingress_bytes`,
//!      enforces the independently configured `ProtectedRouteConfig` (non-circular
//!      `expected_source`, `0xF102` selector, `expected_data_id`), verifies E2E
//!      Profile 1, and decodes the inner Protobuf payload.
//! 2. Planted fault `BitFlip`:
//!    - `qm-relay-a` (`--inject-zenoh-bitflip`) flips 1 bit in the opaque E2E
//!      payload bytes inside the Zenoh hop (after `forward_with_attributes`
//!      admission / before Zenoh publish). Both untrusted QM relays forward the
//!      opaque bytes without E2E verification, and `safety-receiver` rejects the
//!      corrupted frame with `RefusalCause::InvalidE2eIntegrity` (`DATA_LOSS`)
//!      and `0` accepted deliveries.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::iceoryx2_protobuf_probe::{
    PROTOBUF_E2E_PROFILE1_ENCODING, ProtectedRouteConfig, encode_plain_status_wire, failed_fault,
    failed_subcase, fresh_uuid_v7, prepare_shm_subdir, probe_protected_route,
    push_declared_route_args,
};
use crate::model::{
    BlackChannelFrameEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind,
    HopCopyCount, MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalCause, SubcaseObservation,
    VerificationTool,
};
use crate::process_harness::{
    ChildKillGuard, PrivateTempDir, decode_hex, next_fresh_nonce, parse_kv_line, require_kv,
    resolve_self_matrix_binary, wait_group_bounded,
};

const BLACK_CHANNEL_TTL_MS: u32 = 30_000;
const BLACK_CHANNEL_STATUS_PREFIX: &str = "up-tck-black-channel-e2e";
const BLACK_CHANNEL_COHORT_TIMEOUT: Duration = Duration::from_secs(20);
const BLACK_CHANNEL_WORKER_TIMEOUT_MS: u64 = 15_000;

const QM_RELAY_A_AUTHORITY: &str = "qm.relay.a";
const QM_RELAY_B_AUTHORITY: &str = "qm.relay.b";

/// Untrusted QM relay workers (`qm-relay-a`, `qm-relay-b`).
///
/// Black-Channel isolation boundary: this module intentionally does NOT import
/// or call `up_wire_e2e`, `ProtobufStatusCodec`, or `ProtectedRouteConfig`.
/// Relays parse only `UAttributes` headers via `ProtobufAttributesCodec`,
/// enforce route policy via `up_streamer::StreamerEngine::forward_with_attributes`,
/// and transport payload bytes as strictly opaque octets across `iceoryx2` and
/// `up-transport-zenoh`.
mod qm_relay {
    use std::io::Write;
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use up_core::wire::WireCodec;
    use up_core::{UAttributes, UMessageType, UPriority as CorePriority, UUri as CoreUUri};
    use up_streamer::{AttributesCarrierInput, FrameOutcome, StreamerConfig, StreamerEngine};
    use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};
    use up_transport_zenoh::{
        MessageKind, ReceivedFrame, SubscriptionFilter, UFrame, UPriority as ZenohPriority,
        UUri as ZenohUUri, ZenohTransport, ZenohTransportConfig,
    };
    use up_wire_protobuf_core::ProtobufAttributesCodec;

    use super::BLACK_CHANNEL_WORKER_TIMEOUT_MS;
    use crate::iceoryx2_protobuf_probe::shm_v0::{
        PROBE_MAX_PAYLOAD, default_shm_config, publish_loaned_v0_frame_on, receive_v0_sample,
    };
    use crate::process_harness::{
        has_flag, parse_flag_value, parse_u16_hex_flag, parse_u64_dec_flag, parse_u64_hex_flag,
        wait_for_ready_file, write_ready_file_atomic,
    };

    /// Deterministic FNV-1a 64-bit route source key derived from all five
    /// canonical `up_core::UUri` components.
    pub(super) fn route_source_key_for_uri(uri: &CoreUUri) -> u64 {
        const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const FNV_PRIME: u64 = 0x0100_0000_01b3;
        let mut hash = FNV_OFFSET;
        let mut feed = |bytes: &[u8]| {
            for &b in bytes {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(FNV_PRIME);
            }
        };
        let auth = uri.authority_bytes();
        let auth_len = u32::try_from(auth.len()).unwrap_or(u32::MAX);
        feed(&auth_len.to_be_bytes());
        feed(auth);
        feed(&uri.uentity_type_id().to_be_bytes());
        feed(&uri.uentity_instance_id().to_be_bytes());
        feed(&[uri.uentity_major_version()]);
        feed(&uri.resource_id().to_be_bytes());
        hash
    }

    pub(super) fn canonical_zenoh_uri_string(uri: &CoreUUri) -> Result<String, String> {
        let auth = std::str::from_utf8(uri.authority_bytes())
            .map_err(|_| "non-UTF-8 source authority".to_owned())?;
        Ok(format!(
            "up://{auth}/{:X}/{:X}/{:X}/{:X}",
            uri.uentity_type_id(),
            uri.uentity_instance_id(),
            uri.uentity_major_version(),
            uri.resource_id(),
        ))
    }

    fn core_uri_to_zenoh(uri: &CoreUUri) -> Result<ZenohUUri, String> {
        let auth = std::str::from_utf8(uri.authority_bytes())
            .map_err(|_| "non-UTF-8 source authority in decoded UAttributes".to_owned())?;
        Ok(ZenohUUri::new(
            auth,
            uri.uentity_type_id(),
            uri.uentity_instance_id(),
            uri.uentity_major_version(),
            uri.resource_id(),
        ))
    }

    fn map_priority(raw_priority: i32) -> Result<ZenohPriority, String> {
        match CorePriority::from_i32(raw_priority) {
            Ok(Some(CorePriority::CS0)) => Ok(ZenohPriority::Cs0),
            Ok(None | Some(CorePriority::CS1)) => Ok(ZenohPriority::Cs1),
            Ok(Some(CorePriority::CS2)) => Ok(ZenohPriority::Cs2),
            Ok(Some(CorePriority::CS3)) => Ok(ZenohPriority::Cs3),
            Ok(Some(CorePriority::CS4)) => Ok(ZenohPriority::Cs4),
            Ok(Some(CorePriority::CS5)) => Ok(ZenohPriority::Cs5),
            Ok(Some(CorePriority::CS6)) => Ok(ZenohPriority::Cs6),
            Err(err) => Err(format!(
                "invalid UAttributes priority {raw_priority}: {err:?}"
            )),
        }
    }

    fn current_unix_ms() -> Result<u64, String> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| format!("system wall clock precedes UNIX_EPOCH: {err}"))?;
        u64::try_from(dur.as_millis()).map_err(|_| "system wall clock overflowed u64 ms".to_owned())
    }

    fn select_bound_loopback_locator(locators: &[String]) -> Result<String, String> {
        for loc in locators {
            if let Some(port_str) = loc.strip_prefix("tcp/127.0.0.1:")
                && let Ok(port) = port_str.parse::<u16>()
                && port > 0
            {
                return Ok(loc.clone());
            }
        }
        Err(format!(
            "no bound ephemeral tcp/127.0.0.1:<port> locator in listening_locators={locators:?}"
        ))
    }

    fn parse_locator_marker(content: &str) -> Result<String, String> {
        content
            .lines()
            .find_map(|line| line.strip_prefix("locator="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| "zenoh_listener.ready missing locator= line".to_owned())
    }

    fn decode_attributes_for_relay(
        metadata: &[u8],
        label: &str,
    ) -> Result<UAttributes<0, 0>, String> {
        let mut decoded = UAttributes::<0, 0>::EMPTY;
        ProtobufAttributesCodec::<0, 0>::CURRENT
            .decode_into(metadata, &mut decoded)
            .map_err(|code| format!("{label} ProtobufAttributesCodec decode failed: {code:?}"))?;
        Ok(decoded)
    }

    pub(super) struct OpaqueForwardRequest<'a> {
        pub(super) configured_source_key: u64,
        pub(super) decoded_attrs: &'a UAttributes<0, 0>,
        pub(super) now_ms: u64,
        pub(super) metadata: &'a [u8],
        pub(super) payload: &'a [u8],
    }

    /// Drives one opaque frame through `up_streamer::StreamerEngine::forward_with_attributes`
    /// using decoded `UAttributes` headers and real wall-clock `now_ms`, without ever
    /// inspecting or verifying E2E payload bytes.
    pub(super) fn forward_opaque_frame_through_streamer<F>(
        engine: &mut StreamerEngine,
        req: &OpaqueForwardRequest<'_>,
        egress_sink: F,
    ) -> Result<FrameOutcome, String>
    where
        F: FnOnce(&[u8], &[u8]) -> Result<(), String>,
    {
        let attrs_ref = req.decoded_attrs.as_attributes_ref();
        let observed_source_key = attrs_ref.source.map_or_else(
            || req.configured_source_key.wrapping_add(1),
            route_source_key_for_uri,
        );
        let input = AttributesCarrierInput::from_attributes(
            observed_source_key,
            req.decoded_attrs,
            req.now_ms,
            req.metadata,
            Some(req.payload),
        );
        engine
            .forward_with_attributes(&input, |meta_out, payload_out| {
                let Some(payload_slice) = payload_out else {
                    return Err("streamer egress closure received absent payload".to_owned());
                };
                egress_sink(meta_out, payload_slice)
            })
            .map_err(|err| format!("streamer forward_with_attributes failed: {err}"))
    }

    fn outcome_tag(outcome: FrameOutcome) -> &'static str {
        match outcome {
            FrameOutcome::Forwarded { .. } => "forwarded",
            FrameOutcome::Refused { .. } => "refused",
            FrameOutcome::Unreserved => "unreserved",
            FrameOutcome::Deferred { .. } => "deferred",
        }
    }

    pub(super) fn worker_qm_relay_a(args: &[String]) -> Result<(), String> {
        let root = parse_flag_value(args, "--root")?;
        let service_a = parse_flag_value(args, "--service-a")?;
        let zenoh_ready_file = Path::new(parse_flag_value(args, "--zenoh-ready-file")?);
        let relay_b_ready_file = Path::new(parse_flag_value(args, "--relay-b-ready-file")?);
        let service_a_ready_file = Path::new(parse_flag_value(args, "--service-a-ready-file")?);
        let wait_relay_b_done = Path::new(parse_flag_value(args, "--wait-relay-b-done")?);
        let zenoh_authority = parse_flag_value(args, "--zenoh-authority")?;
        let zenoh_topic_str = parse_flag_value(args, "--zenoh-topic-uri")?;
        let source_key = parse_u64_hex_flag(args, "--source-key")?;
        let allowed_encoding = parse_u16_hex_flag(args, "--allowed-encoding")?;
        let inject_zenoh_bitflip = has_flag(args, "--inject-zenoh-bitflip");
        let timeout = Duration::from_millis(parse_u64_dec_flag(
            args,
            "--timeout-ms",
            BLACK_CHANNEL_WORKER_TIMEOUT_MS,
        )?);
        let deadline = Instant::now() + timeout;

        let expected_zenoh_topic = ZenohUUri::parse(zenoh_topic_str)
            .map_err(|err| format!("qm-relay-a invalid --zenoh-topic-uri: {err}"))?;

        let cfg_a = default_shm_config(service_a, root);
        let subscriber_a = Iceoryx2ShmSubscriber::open_or_create(&cfg_a)
            .map_err(|err| format!("qm-relay-a open Service A subscriber failed: {err}"))?;

        let transport = ZenohTransport::open(ZenohTransportConfig::tcp_listener(
            zenoh_authority,
            "tcp/127.0.0.1:0",
        ))
        .map_err(|err| format!("qm-relay-a ZenohTransport::open failed: {err}"))?;
        let locators = transport
            .listening_locators()
            .map_err(|err| format!("qm-relay-a listening_locators failed: {err}"))?;
        let bound_locator = select_bound_loopback_locator(&locators)?;

        let pid = std::process::id();
        write_ready_file_atomic(
            zenoh_ready_file,
            &format!("pid={pid}\nlocator={bound_locator}\n"),
        )?;

        let _ = wait_for_ready_file(
            relay_b_ready_file,
            deadline.saturating_duration_since(Instant::now()),
        )?;

        let matched = transport
            .wait_for_matching_subscriber(
                MessageKind::Publish,
                &expected_zenoh_topic,
                None,
                deadline.saturating_duration_since(Instant::now()),
            )
            .map_err(|err| format!("qm-relay-a wait_for_matching_subscriber failed: {err}"))?;
        if !matched {
            let _ = transport.close();
            return Err("qm-relay-a timed out waiting for matching Zenoh subscriber".to_owned());
        }

        write_ready_file_atomic(service_a_ready_file, &format!("pid={pid}\n"))?;

        let frame = receive_v0_sample(
            &subscriber_a,
            deadline.saturating_duration_since(Instant::now()),
            "qm-relay-a",
        )?;
        let decoded_attrs = decode_attributes_for_relay(&frame.metadata, "qm-relay-a")?;
        let attrs_ref = decoded_attrs.as_attributes_ref();
        if attrs_ref.kind != Some(UMessageType::Publish) {
            let _ = transport.close();
            return Err(format!(
                "qm-relay-a expected Publish message kind, got {:?}",
                attrs_ref.kind
            ));
        }
        let zenoh_source = attrs_ref
            .source
            .map(core_uri_to_zenoh)
            .transpose()?
            .ok_or_else(|| "qm-relay-a decoded UAttributes missing source URI".to_owned())?;
        let zenoh_priority = map_priority(attrs_ref.priority)?;

        let mut engine = StreamerEngine::new(StreamerConfig {
            source_key,
            allowed_encoding,
            max_payload: u64::try_from(PROBE_MAX_PAYLOAD).unwrap_or(u64::MAX),
        })
        .map_err(|err| format!("qm-relay-a StreamerEngine::new failed: {err}"))?;

        let now_ms = current_unix_ms()?;
        let mut bitflip_injected = 0_u32;
        let mut zenoh_payload_len = 0_usize;

        let req = OpaqueForwardRequest {
            configured_source_key: source_key,
            decoded_attrs: &decoded_attrs,
            now_ms,
            metadata: &frame.metadata,
            payload: &frame.payload,
        };
        let outcome =
            forward_opaque_frame_through_streamer(&mut engine, &req, |meta_out, payload_out| {
                let mut outbound_payload = payload_out.to_vec();
                if inject_zenoh_bitflip {
                    // Corrupt 1 bit in the opaque payload bytes inside the untrusted
                    // Zenoh hop without inspecting or decoding any E2E framing.
                    let last = outbound_payload.last_mut().ok_or_else(|| {
                        "qm-relay-a cannot bitflip empty opaque payload".to_owned()
                    })?;
                    *last ^= 0x01;
                    bitflip_injected = 1;
                }
                zenoh_payload_len = outbound_payload.len();
                let uframe = UFrame {
                    kind: MessageKind::Publish,
                    source: zenoh_source,
                    sink: None,
                    priority: zenoh_priority,
                    metadata: meta_out.to_vec(),
                    payload: outbound_payload,
                };
                transport
                    .publish(&uframe)
                    .map_err(|err| format!("qm-relay-a Zenoh publish failed: {err}"))
            })?;

        let stats = engine.stats();
        println!(
            "BLACK_CHANNEL_QM_RELAY_A pid={pid} locator={bound_locator} outcome={} forwarded={} refused={} unreserved={} bitflip_injected={bitflip_injected} payload_len={zenoh_payload_len}",
            outcome_tag(outcome),
            stats.frames_forwarded,
            stats.frames_refused_kernel,
            stats.frames_unreserved,
        );
        let _ = std::io::stdout().flush();

        if !matches!(outcome, FrameOutcome::Forwarded { .. }) {
            let _ = transport.close();
            return Err(format!(
                "qm-relay-a streamer did not forward frame: {outcome:?}"
            ));
        }

        let _ = wait_for_ready_file(
            wait_relay_b_done,
            deadline.saturating_duration_since(Instant::now()),
        )?;

        transport
            .close()
            .map_err(|err| format!("qm-relay-a Zenoh close failed: {err}"))?;
        drop(subscriber_a);
        Ok(())
    }

    pub(super) fn worker_qm_relay_b(args: &[String]) -> Result<(), String> {
        let root = parse_flag_value(args, "--root")?;
        let service_b = parse_flag_value(args, "--service-b")?;
        let wait_service_b_ready = Path::new(parse_flag_value(args, "--wait-service-b-ready")?);
        let wait_zenoh_ready = Path::new(parse_flag_value(args, "--wait-zenoh-ready")?);
        let relay_b_ready_file = Path::new(parse_flag_value(args, "--relay-b-ready-file")?);
        let relay_b_done_file = Path::new(parse_flag_value(args, "--relay-b-done-file")?);
        let wait_receiver_done = Path::new(parse_flag_value(args, "--wait-receiver-done")?);
        let zenoh_authority = parse_flag_value(args, "--zenoh-authority")?;
        let zenoh_topic_str = parse_flag_value(args, "--zenoh-topic-uri")?;
        let source_key = parse_u64_hex_flag(args, "--source-key")?;
        let allowed_encoding = parse_u16_hex_flag(args, "--allowed-encoding")?;
        let timeout = Duration::from_millis(parse_u64_dec_flag(
            args,
            "--timeout-ms",
            BLACK_CHANNEL_WORKER_TIMEOUT_MS,
        )?);
        let deadline = Instant::now() + timeout;
        let pid = std::process::id();

        let zenoh_topic = ZenohUUri::parse(zenoh_topic_str)
            .map_err(|err| format!("qm-relay-b invalid --zenoh-topic-uri: {err}"))?;

        let _ = wait_for_ready_file(
            wait_service_b_ready,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        let zenoh_marker = wait_for_ready_file(
            wait_zenoh_ready,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        let connect_locator = parse_locator_marker(&zenoh_marker)?;

        let transport = ZenohTransport::open(ZenohTransportConfig::tcp_connector(
            zenoh_authority,
            connect_locator,
        ))
        .map_err(|err| format!("qm-relay-b ZenohTransport::open failed: {err}"))?;

        let (tx, rx) = mpsc::sync_channel::<ReceivedFrame>(4);
        let filter = SubscriptionFilter::publish(zenoh_topic);
        let sub_handle = transport
            .subscribe(&filter, move |received| {
                // Non-blocking handoff off the Zenoh callback thread.
                let _ = tx.try_send(received);
            })
            .map_err(|err| format!("qm-relay-b Zenoh subscribe failed: {err}"))?;

        let cfg_b = default_shm_config(service_b, root);
        let mut publisher_b = Iceoryx2ShmPublisher::open_or_create(&cfg_b)
            .map_err(|err| format!("qm-relay-b open Service B publisher failed: {err}"))?;
        publisher_b
            .update_connections()
            .map_err(|err| format!("qm-relay-b Service B update_connections failed: {err}"))?;

        write_ready_file_atomic(relay_b_ready_file, &format!("pid={pid}\n"))?;

        let received = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(frame) => frame,
            Err(err) => {
                let _ = write_ready_file_atomic(relay_b_done_file, &format!("pid={pid}\n"));
                let _ = transport.unregister(sub_handle);
                let _ = transport.close();
                return Err(format!(
                    "qm-relay-b timed out waiting for Zenoh frame: {err}"
                ));
            }
        };

        let decoded_attrs = match decode_attributes_for_relay(&received.metadata, "qm-relay-b") {
            Ok(attrs) => attrs,
            Err(err) => {
                let _ = write_ready_file_atomic(relay_b_done_file, &format!("pid={pid}\n"));
                let _ = transport.unregister(sub_handle);
                let _ = transport.close();
                return Err(err);
            }
        };

        let mut engine = StreamerEngine::new(StreamerConfig {
            source_key,
            allowed_encoding,
            max_payload: u64::try_from(PROBE_MAX_PAYLOAD).unwrap_or(u64::MAX),
        })
        .map_err(|err| format!("qm-relay-b StreamerEngine::new failed: {err}"))?;

        let now_ms = current_unix_ms()?;
        let mut shm_delivered = 0_usize;
        let mut shm_payload_len = 0_usize;

        let req = OpaqueForwardRequest {
            configured_source_key: source_key,
            decoded_attrs: &decoded_attrs,
            now_ms,
            metadata: &received.metadata,
            payload: &received.payload,
        };
        let forward_res =
            forward_opaque_frame_through_streamer(&mut engine, &req, |meta_out, payload_out| {
                let (delivered, _seq) = publish_loaned_v0_frame_on(
                    &mut publisher_b,
                    meta_out,
                    payload_out,
                    "qm-relay-b",
                )?;
                if delivered != 1 {
                    return Err(format!(
                        "qm-relay-b Service B delivered to {delivered} subscriber(s), expected 1"
                    ));
                }
                shm_delivered = delivered;
                shm_payload_len = payload_out.len();
                Ok(())
            });

        let _ = write_ready_file_atomic(relay_b_done_file, &format!("pid={pid}\n"));

        let outcome = match forward_res {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = transport.unregister(sub_handle);
                let _ = transport.close();
                return Err(err);
            }
        };

        let stats = engine.stats();
        println!(
            "BLACK_CHANNEL_QM_RELAY_B pid={pid} outcome={} delivered={shm_delivered} forwarded={} refused={} unreserved={} payload_len={shm_payload_len}",
            outcome_tag(outcome),
            stats.frames_forwarded,
            stats.frames_refused_kernel,
            stats.frames_unreserved,
        );
        let _ = std::io::stdout().flush();

        if !matches!(outcome, FrameOutcome::Forwarded { .. }) {
            let _ = transport.unregister(sub_handle);
            let _ = transport.close();
            return Err(format!(
                "qm-relay-b streamer did not forward frame: {outcome:?}"
            ));
        }

        let _ = wait_for_ready_file(
            wait_receiver_done,
            deadline.saturating_duration_since(Instant::now()),
        )?;

        transport
            .unregister(sub_handle)
            .map_err(|err| format!("qm-relay-b Zenoh unregister failed: {err}"))?;
        transport
            .close()
            .map_err(|err| format!("qm-relay-b Zenoh close failed: {err}"))?;
        drop(publisher_b);
        Ok(())
    }
}

/// Safety-domain endpoints (`safety-sender` and `safety-receiver`) executing
/// E2E Profile 1 sealing and fail-closed non-circular verification at the two
/// `iceoryx2` SHM boundaries.
mod safety_domain {
    use std::io::Write;
    use std::path::Path;
    use std::time::Duration;

    use up_core::UStatusCode;
    use up_transport_iceoryx2::Iceoryx2ShmSubscriber;

    use super::{
        BLACK_CHANNEL_STATUS_PREFIX, BLACK_CHANNEL_TTL_MS, BLACK_CHANNEL_WORKER_TIMEOUT_MS,
    };
    use crate::iceoryx2_protobuf_probe::shm_v0::{
        default_shm_config, publish_loaned_v0_frame, receive_v0_sample,
    };
    use crate::iceoryx2_protobuf_probe::{
        ProtectedAdmissionError, admit_protected_publish_frame, build_e2e_wire_frame_with_ttl,
        e2e_stamp_for_nonce, parse_declared_route_config, parse_uuid_flags,
    };
    use crate::process_harness::{
        encode_hex, has_flag, parse_flag_value, parse_u64_dec_flag, parse_u64_hex_flag,
        wait_for_ready_file, write_ready_file_atomic,
    };

    pub(super) fn worker_safety_sender(args: &[String]) -> Result<(), String> {
        let root = parse_flag_value(args, "--root")?;
        let service_a = parse_flag_value(args, "--service-a")?;
        let wait_service_a_ready = Path::new(parse_flag_value(args, "--wait-service-a-ready")?);
        let wait_receiver_done = Path::new(parse_flag_value(args, "--wait-receiver-done")?);
        let nonce = parse_u64_hex_flag(args, "--nonce")?;
        let uuid = parse_uuid_flags(args)?;
        let timeout = Duration::from_millis(parse_u64_dec_flag(
            args,
            "--timeout-ms",
            BLACK_CHANNEL_WORKER_TIMEOUT_MS,
        )?);

        let _ = wait_for_ready_file(wait_service_a_ready, timeout)?;

        let cfg_a = default_shm_config(service_a, root);
        let sealed = build_e2e_wire_frame_with_ttl(
            args,
            uuid,
            nonce,
            BLACK_CHANNEL_TTL_MS,
            BLACK_CHANNEL_STATUS_PREFIX,
            "safety-sender",
        )?;

        let (publisher_a, delivered, _seq) = publish_loaned_v0_frame(
            &cfg_a,
            &sealed.meta_bytes,
            &sealed.framed_payload,
            "safety-sender",
        )?;
        if delivered != 1 {
            return Err(format!(
                "safety-sender Service A delivered to {delivered} subscriber(s), expected 1"
            ));
        }

        println!(
            "BLACK_CHANNEL_SAFETY_TX pid={} delivered={delivered} data_id={:08x} encoding={:04x} seq={} meta_len={} egress_len={} egress_hex={}",
            std::process::id(),
            sealed.data_id.raw,
            sealed.encoding.0,
            sealed.stamp.counter.get(),
            sealed.meta_bytes.len(),
            sealed.framed_payload.len(),
            encode_hex(&sealed.framed_payload),
        );
        let _ = std::io::stdout().flush();

        let _ = wait_for_ready_file(wait_receiver_done, timeout)?;
        drop(publisher_a);
        Ok(())
    }

    pub(super) fn worker_safety_receiver(args: &[String]) -> Result<(), String> {
        let root = parse_flag_value(args, "--root")?;
        let service_b = parse_flag_value(args, "--service-b")?;
        let service_b_ready_file = Path::new(parse_flag_value(args, "--service-b-ready-file")?);
        let receiver_done_file = Path::new(parse_flag_value(args, "--receiver-done-file")?);
        let nonce = parse_u64_hex_flag(args, "--nonce")?;
        let expected_uuid = parse_uuid_flags(args)?;
        let expect_bitflip = has_flag(args, "--expect-bitflip");
        let timeout = Duration::from_millis(parse_u64_dec_flag(
            args,
            "--timeout-ms",
            BLACK_CHANNEL_WORKER_TIMEOUT_MS,
        )?);

        // Bind route identity strictly from independently configured route parameters
        // before receiving any untrusted SHM sample.
        let route = parse_declared_route_config(args)?;

        let cfg_b = default_shm_config(service_b, root);
        let subscriber_b = Iceoryx2ShmSubscriber::open_or_create(&cfg_b)
            .map_err(|err| format!("safety-receiver open Service B subscriber failed: {err}"))?;

        let pid = std::process::id();
        write_ready_file_atomic(service_b_ready_file, &format!("pid={pid}\n"))?;

        let frame = match receive_v0_sample(&subscriber_b, timeout, "safety-receiver") {
            Ok(frame) => frame,
            Err(err) => {
                let _ = write_ready_file_atomic(receiver_done_file, &format!("pid={pid}\n"));
                return Err(err);
            }
        };

        let expected_stamp = e2e_stamp_for_nonce(nonce)?;
        let ingress_hex = encode_hex(&frame.payload);
        let admission = admit_protected_publish_frame(
            &route,
            expected_uuid,
            expected_stamp,
            &frame.metadata,
            &frame.payload,
        );

        if expect_bitflip {
            let (delivered, refusal) = match admission {
                Err(ProtectedAdmissionError::E2eVerify(code)) if code == UStatusCode::DATA_LOSS => {
                    (0_u32, "invalid_e2e_integrity".to_owned())
                }
                Err(ProtectedAdmissionError::E2eVerify(other)) => {
                    (0_u32, format!("unexpected_status_{}", other.raw_code()))
                }
                Err(err) => (0_u32, err.tag().to_owned()),
                Ok(_) => (1_u32, "none".to_owned()),
            };
            println!(
                "BLACK_CHANNEL_SAFETY_RX pid={pid} delivered={delivered} refusal={refusal} rx_bytes={} ingress_len={} ingress_hex={ingress_hex}",
                frame.payload.len(),
                frame.payload.len(),
            );
            let _ = std::io::stdout().flush();
            write_ready_file_atomic(receiver_done_file, &format!("pid={pid}\n"))?;
            return Ok(());
        }

        match admission {
            Ok(admitted) => {
                println!(
                    "BLACK_CHANNEL_SAFETY_RX pid={pid} delivered=1 refusal=none data_id={:08x} encoding={:04x} seq={} ingress_len={} ingress_hex={ingress_hex} inner_len={} inner_hex={}",
                    admitted.data_id.raw,
                    admitted.encoding.0,
                    expected_stamp.counter.get(),
                    frame.payload.len(),
                    admitted.inner_bytes.len(),
                    encode_hex(&admitted.inner_bytes),
                );
                let _ = std::io::stdout().flush();
                write_ready_file_atomic(receiver_done_file, &format!("pid={pid}\n"))?;
                Ok(())
            }
            Err(err) => {
                let _ = write_ready_file_atomic(receiver_done_file, &format!("pid={pid}\n"));
                Err(format!(
                    "safety-receiver admission refused ({}): {err}",
                    err.tag()
                ))
            }
        }
    }
}

#[derive(Debug)]
struct BlackChannelCohortResult {
    tx_kv: BTreeMap<String, String>,
    relay_a_kv: BTreeMap<String, String>,
    relay_b_kv: BTreeMap<String, String>,
    rx_kv: BTreeMap<String, String>,
}

fn spawn_black_channel_worker(
    worker_bin: &Path,
    mode: &str,
    args: &[String],
) -> Result<ChildKillGuard, String> {
    let child = Command::new(worker_bin)
        .arg("--internal-black-channel-worker")
        .arg(mode)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn black-channel worker '{mode}': {err}"))?;
    Ok(ChildKillGuard::new(child))
}

fn run_black_channel_cohort(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
    subdir: &str,
    route: &ProtectedRouteConfig,
    nonce: u64,
    inject_zenoh_bitflip: bool,
) -> Result<BlackChannelCohortResult, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let uuid = fresh_uuid_v7(nonce);
    let service_a = format!("uprotocol/v0/tck/black_channel/{subdir}_ingress_{nonce:016x}");
    let service_b = format!("uprotocol/v0/tck/black_channel/{subdir}_egress_{nonce:016x}");
    let source_key_hex = format!(
        "{:016x}",
        qm_relay::route_source_key_for_uri(&route.declared_source)
    );
    let allowed_encoding_hex = format!("{:04x}", route.protected_encoding.0);
    let zenoh_topic_uri = qm_relay::canonical_zenoh_uri_string(&route.declared_source)?;

    let service_a_ready = sync_dir.join("service_a.ready").display().to_string();
    let service_b_ready = sync_dir.join("service_b.ready").display().to_string();
    let zenoh_ready = sync_dir.join("zenoh_listener.ready").display().to_string();
    let relay_b_ready = sync_dir.join("relay_b.ready").display().to_string();
    let relay_b_done = sync_dir.join("relay_b.done").display().to_string();
    let receiver_done = sync_dir.join("receiver.done").display().to_string();
    let uuid_msb = format!("{:016x}", uuid.msb());
    let uuid_lsb = format!("{:016x}", uuid.lsb());
    let nonce_hex = format!("{nonce:016x}");
    let timeout = BLACK_CHANNEL_WORKER_TIMEOUT_MS.to_string();

    let tx_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service-a".to_owned(),
        service_a.clone(),
        "--wait-service-a-ready".to_owned(),
        service_a_ready.clone(),
        "--wait-receiver-done".to_owned(),
        receiver_done.clone(),
        "--nonce".to_owned(),
        nonce_hex.clone(),
        "--uuid-msb".to_owned(),
        uuid_msb.clone(),
        "--uuid-lsb".to_owned(),
        uuid_lsb.clone(),
        "--timeout-ms".to_owned(),
        timeout.clone(),
    ];

    let mut relay_a_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service-a".to_owned(),
        service_a,
        "--zenoh-ready-file".to_owned(),
        zenoh_ready.clone(),
        "--relay-b-ready-file".to_owned(),
        relay_b_ready.clone(),
        "--service-a-ready-file".to_owned(),
        service_a_ready,
        "--wait-relay-b-done".to_owned(),
        relay_b_done.clone(),
        "--zenoh-authority".to_owned(),
        QM_RELAY_A_AUTHORITY.to_owned(),
        "--zenoh-topic-uri".to_owned(),
        zenoh_topic_uri.clone(),
        "--source-key".to_owned(),
        source_key_hex.clone(),
        "--allowed-encoding".to_owned(),
        allowed_encoding_hex.clone(),
        "--timeout-ms".to_owned(),
        timeout.clone(),
    ];
    if inject_zenoh_bitflip {
        relay_a_args.push("--inject-zenoh-bitflip".to_owned());
    }

    let relay_b_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service-b".to_owned(),
        service_b.clone(),
        "--wait-service-b-ready".to_owned(),
        service_b_ready.clone(),
        "--wait-zenoh-ready".to_owned(),
        zenoh_ready,
        "--relay-b-ready-file".to_owned(),
        relay_b_ready,
        "--relay-b-done-file".to_owned(),
        relay_b_done,
        "--wait-receiver-done".to_owned(),
        receiver_done.clone(),
        "--zenoh-authority".to_owned(),
        QM_RELAY_B_AUTHORITY.to_owned(),
        "--zenoh-topic-uri".to_owned(),
        zenoh_topic_uri,
        "--source-key".to_owned(),
        source_key_hex,
        "--allowed-encoding".to_owned(),
        allowed_encoding_hex,
        "--timeout-ms".to_owned(),
        timeout.clone(),
    ];

    let mut rx_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service-b".to_owned(),
        service_b,
        "--service-b-ready-file".to_owned(),
        service_b_ready,
        "--receiver-done-file".to_owned(),
        receiver_done,
        "--nonce".to_owned(),
        nonce_hex,
        "--uuid-msb".to_owned(),
        uuid_msb,
        "--uuid-lsb".to_owned(),
        uuid_lsb,
        "--timeout-ms".to_owned(),
        timeout,
    ];
    push_declared_route_args(&mut rx_args, route);
    if inject_zenoh_bitflip {
        rx_args.push("--expect-bitflip".to_owned());
    }

    let rx_guard = spawn_black_channel_worker(worker_bin, "safety-receiver", &rx_args)?;
    let relay_a_guard = spawn_black_channel_worker(worker_bin, "qm-relay-a", &relay_a_args)?;
    let relay_b_guard = spawn_black_channel_worker(worker_bin, "qm-relay-b", &relay_b_args)?;
    let tx_guard = spawn_black_channel_worker(worker_bin, "safety-sender", &tx_args)?;

    let outputs = wait_group_bounded(
        vec![
            ("safety-sender", tx_guard),
            ("qm-relay-a", relay_a_guard),
            ("qm-relay-b", relay_b_guard),
            ("safety-receiver", rx_guard),
        ],
        BLACK_CHANNEL_COHORT_TIMEOUT,
    )?;

    let [tx_out, relay_a_out, relay_b_out, rx_out]: [_; 4] = outputs
        .try_into()
        .map_err(|_| "expected exactly 4 worker outputs".to_owned())?;

    let tx_kv = parse_kv_line(&tx_out.stdout, "BLACK_CHANNEL_SAFETY_TX ")?;
    let relay_a_kv = parse_kv_line(&relay_a_out.stdout, "BLACK_CHANNEL_QM_RELAY_A ")?;
    let relay_b_kv = parse_kv_line(&relay_b_out.stdout, "BLACK_CHANNEL_QM_RELAY_B ")?;
    let rx_kv = parse_kv_line(&rx_out.stdout, "BLACK_CHANNEL_SAFETY_RX ")?;

    // Verify every reported PID matches its spawned child OS PID and all 5 PIDs
    // (coordinator + 4 workers) are pairwise distinct.
    let mut distinct_pids = BTreeSet::new();
    distinct_pids.insert(std::process::id());
    for (label, expected_pid, kv) in [
        ("safety-sender", tx_out.pid, &tx_kv),
        ("qm-relay-a", relay_a_out.pid, &relay_a_kv),
        ("qm-relay-b", relay_b_out.pid, &relay_b_kv),
        ("safety-receiver", rx_out.pid, &rx_kv),
    ] {
        let reported: u32 = require_kv(kv, "pid")?
            .parse()
            .map_err(|_| format!("invalid reported pid on {label}"))?;
        if reported != expected_pid || !distinct_pids.insert(reported) {
            return Err(format!(
                "four-process distinct PID verification failed for {label} (spawned={expected_pid}, reported={reported})"
            ));
        }
    }
    if distinct_pids.len() != 5 {
        return Err("expected 5 pairwise distinct PIDs (coordinator + 4 workers)".to_owned());
    }

    Ok(BlackChannelCohortResult {
        tx_kv,
        relay_a_kv,
        relay_b_kv,
        rx_kv,
    })
}

fn hamming_distance_bits(lhs: &[u8], rhs: &[u8]) -> Option<u32> {
    if lhs.len() != rhs.len() {
        return None;
    }
    let mut total = 0_u32;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        total = total.saturating_add((a ^ b).count_ones());
    }
    Some(total)
}

fn run_roundtrip_subcase(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
) -> Result<SubcaseObservation, String> {
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();
    let expected_inner_bytes = encode_plain_status_wire(BLACK_CHANNEL_STATUS_PREFIX, nonce)?;

    let cohort = run_black_channel_cohort(worker_bin, tmp, "roundtrip", &route, nonce, false)?;

    let expected_encoding_hex = format!("{:04x}", PROTOBUF_E2E_PROFILE1_ENCODING.0);
    let expected_data_id_hex = format!("{:08x}", route.declared_data_id.raw);

    if require_kv(&cohort.tx_kv, "delivered")? != "1"
        || require_kv(&cohort.tx_kv, "encoding")? != expected_encoding_hex
        || require_kv(&cohort.tx_kv, "data_id")? != expected_data_id_hex
    {
        return Err("safety-sender positive roundtrip verification failed".to_owned());
    }
    if require_kv(&cohort.relay_a_kv, "forwarded")? != "1"
        || require_kv(&cohort.relay_a_kv, "bitflip_injected")? != "0"
        || require_kv(&cohort.relay_b_kv, "forwarded")? != "1"
        || require_kv(&cohort.relay_b_kv, "delivered")? != "1"
    {
        return Err("QM relay forwarding verification failed on positive roundtrip".to_owned());
    }
    if require_kv(&cohort.rx_kv, "delivered")? != "1"
        || require_kv(&cohort.rx_kv, "refusal")? != "none"
        || require_kv(&cohort.rx_kv, "encoding")? != expected_encoding_hex
        || require_kv(&cohort.rx_kv, "data_id")? != expected_data_id_hex
    {
        return Err("safety-receiver positive roundtrip verification failed".to_owned());
    }

    let first_shm_egress_bytes = decode_hex(require_kv(&cohort.tx_kv, "egress_hex")?)?;
    let last_shm_ingress_bytes = decode_hex(require_kv(&cohort.rx_kv, "ingress_hex")?)?;
    let observed_inner_bytes = decode_hex(require_kv(&cohort.rx_kv, "inner_hex")?)?;

    Ok(SubcaseObservation {
        subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
        observed_sent: 1,
        expected_payload_bytes: expected_inner_bytes,
        deliveries: vec![DeliveryObservation {
            recipient_id: "safety-receiver".to_owned(),
            observed_payload_bytes: observed_inner_bytes,
        }],
        declared_hop_copies: vec![
            HopCopyCount {
                hop_id: "safety_sender_to_ingress_shm".to_owned(),
                declared_copies: 1,
            },
            HopCopyCount {
                hop_id: "qm_relay_b_to_egress_shm".to_owned(),
                declared_copies: 1,
            },
        ],
        observed_egress_bytes: first_shm_egress_bytes.len(),
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: Some(BlackChannelFrameEvidence {
            first_shm_egress_bytes,
            last_shm_ingress_bytes,
        }),
    })
}

fn run_zenoh_bitflip_fault(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
) -> Result<FaultCheckEvidence, String> {
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();

    let cohort = run_black_channel_cohort(worker_bin, tmp, "bitflip", &route, nonce, true)?;

    if require_kv(&cohort.relay_a_kv, "forwarded")? != "1"
        || require_kv(&cohort.relay_a_kv, "bitflip_injected")? != "1"
        || require_kv(&cohort.relay_b_kv, "forwarded")? != "1"
        || require_kv(&cohort.relay_b_kv, "delivered")? != "1"
    {
        return Err("QM relay forwarding or bitflip injection verification failed".to_owned());
    }

    let first_shm_egress_bytes = decode_hex(require_kv(&cohort.tx_kv, "egress_hex")?)?;
    let last_shm_ingress_bytes = decode_hex(require_kv(&cohort.rx_kv, "ingress_hex")?)?;
    if hamming_distance_bits(&first_shm_egress_bytes, &last_shm_ingress_bytes) != Some(1) {
        return Err(
            "Zenoh hop bit-flip did not alter exactly 1 bit across Black Channel".to_owned(),
        );
    }

    let observed_deliveries: u32 = require_kv(&cohort.rx_kv, "delivered")?
        .parse()
        .map_err(|_| "invalid safety-receiver bitflip delivered count".to_owned())?;
    let observed_egress_bytes: usize = require_kv(&cohort.rx_kv, "rx_bytes")?
        .parse()
        .map_err(|_| "invalid safety-receiver bitflip rx_bytes".to_owned())?;
    let refusal = require_kv(&cohort.rx_kv, "refusal")?;
    let observed_refusal_cause = if observed_deliveries == 0 && refusal == "invalid_e2e_integrity" {
        Some(RefusalCause::InvalidE2eIntegrity)
    } else {
        None
    };

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::BitFlip,
        injected_events: 1,
        observed_deliveries,
        observed_egress_bytes,
        observed_refusal_cause,
        abort_scrub: None,
        detail: format!("Zenoh hop 1-bit flip safety-receiver refusal={refusal}"),
    })
}

/// Executes the live four-process cross-domain Black-Channel probe for matrix
/// row `M08` by spawning `safety-sender`, `qm-relay-a`, `qm-relay-b`, and
/// `safety-receiver` as four distinct OS processes.
///
/// Never panics on I/O, spawn, timeout, or verification errors; instead returns
/// observed failure evidence so the evaluator scores `M08` fail-closed.
#[must_use]
pub fn run_black_channel_iceoryx2_zenoh_probe(spec: &MatrixRowSpec) -> ProbeOutcome {
    match resolve_self_matrix_binary() {
        Ok(worker_bin) => run_black_channel_iceoryx2_zenoh_probe_with_worker_bin(spec, &worker_bin),
        Err(_err) => ProbeOutcome::Executed(ProbeEvidence {
            subcases: Vec::new(),
            planted_fault_checks: Vec::new(),
            executed_tools: Vec::new(),
        }),
    }
}

/// Executes the live four-process cross-domain Black-Channel probe for matrix
/// row `M08` using an explicit `up-tck-matrix` worker executable path.
#[must_use]
pub fn run_black_channel_iceoryx2_zenoh_probe_with_worker_bin(
    spec: &MatrixRowSpec,
    worker_bin: &Path,
) -> ProbeOutcome {
    if spec.id != "M08" {
        return ProbeOutcome::NotRun {
            reason: spec.unwired_not_run_reason.to_owned(),
        };
    }

    let tmp = match PrivateTempDir::new("black-channel-iceoryx2-zenoh") {
        Ok(dir) => dir,
        Err(_err) => {
            return ProbeOutcome::Executed(ProbeEvidence {
                subcases: Vec::new(),
                planted_fault_checks: Vec::new(),
                executed_tools: Vec::new(),
            });
        }
    };

    let roundtrip_obs = run_roundtrip_subcase(worker_bin, &tmp)
        .unwrap_or_else(|_| failed_subcase("black_channel_iceoryx2_zenoh_roundtrip"));
    let bitflip_fault = run_zenoh_bitflip_fault(worker_bin, &tmp)
        .unwrap_or_else(|err| failed_fault(FaultInjectionKind::BitFlip, err));

    ProbeOutcome::Executed(ProbeEvidence {
        subcases: vec![roundtrip_obs],
        planted_fault_checks: vec![bitflip_fault],
        executed_tools: vec![VerificationTool::TwoProc],
    })
}

/// Internal child-process worker dispatcher invoked via
/// `up-tck-matrix --internal-black-channel-worker <mode> ...`.
///
/// # Errors
///
/// Returns a plain-text error description on invalid flags, transport failure,
/// streamer refusal, codec/E2E failure, or timeout.
pub fn run_internal_black_channel_worker(mode: &str, args: &[String]) -> Result<(), String> {
    match mode {
        "safety-sender" => safety_domain::worker_safety_sender(args),
        "qm-relay-a" => qm_relay::worker_qm_relay_a(args),
        "qm-relay-b" => qm_relay::worker_qm_relay_b(args),
        "safety-receiver" => safety_domain::worker_safety_receiver(args),
        other => Err(format!("unknown black-channel worker mode '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::EncodingId;
    use up_streamer::{FrameOutcome, StreamerConfig, StreamerEngine};

    use crate::iceoryx2_protobuf_probe::{
        PROTOBUF_ENCODING, build_publish_attributes_with_ttl, build_topic_uri,
        encode_attributes_wire, probe_topic_uri,
    };

    #[test]
    fn route_source_key_is_deterministic_and_distinguishes_endpoints() {
        let topic_a = probe_topic_uri().expect("probe topic");
        let topic_b = build_topic_uri(b"veh.other", 0x10AB, 1, 1, 0x8001).expect("other topic");
        let topic_c = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8002).expect("other resource");

        let key_a1 = qm_relay::route_source_key_for_uri(&topic_a);
        let key_a2 = qm_relay::route_source_key_for_uri(&topic_a);
        let key_b = qm_relay::route_source_key_for_uri(&topic_b);
        let key_c = qm_relay::route_source_key_for_uri(&topic_c);

        assert_eq!(key_a1, key_a2);
        assert_ne!(key_a1, key_b);
        assert_ne!(key_a1, key_c);
        assert_ne!(key_b, key_c);
    }

    #[test]
    fn hamming_distance_counts_exact_single_bit_flip_and_rejects_length_skew() {
        let orig = [0xAA_u8, 0x55, 0x0F, 0xF0];
        let mut flipped = orig;
        flipped[3] ^= 0x01;
        assert_eq!(hamming_distance_bits(&orig, &orig), Some(0));
        assert_eq!(hamming_distance_bits(&orig, &flipped), Some(1));
        flipped[0] ^= 0x80;
        assert_eq!(hamming_distance_bits(&orig, &flipped), Some(2));
        assert_eq!(hamming_distance_bits(&orig, &orig[..3]), None);
    }

    #[test]
    fn qm_relay_streamer_forwards_opaque_bytes_without_e2e_inspection_and_refuses_policy_violations()
     {
        let topic = probe_topic_uri().expect("probe topic");
        let source_key = qm_relay::route_source_key_for_uri(&topic);
        let created_ms: u64 = 1_750_000_000_000;
        let now_ms = created_ms.saturating_add(50);
        let uuid = up_core::UUID::from_words((created_ms << 16) | 0x7000, 0x8000_0000_0000_0001);

        let mut engine = StreamerEngine::new(StreamerConfig {
            source_key,
            allowed_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
            max_payload: 256,
        })
        .expect("valid streamer config");

        // 1. Opaque arbitrary bytes (NOT a valid E2E frame at all) are forwarded byte-for-byte
        //    on an admitted 0xF102 route, proving QM relay performs zero E2E verification.
        let valid_attrs = build_publish_attributes_with_ttl(
            uuid,
            &topic,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            BLACK_CHANNEL_TTL_MS,
        )
        .expect("valid attrs");
        let meta = encode_attributes_wire(&valid_attrs).expect("encode attrs");
        let arbitrary_opaque = b"not-even-an-e2e-header-just-opaque-bytes";
        let mut observed_out = Vec::new();
        let ok = qm_relay::forward_opaque_frame_through_streamer(
            &mut engine,
            &qm_relay::OpaqueForwardRequest {
                configured_source_key: source_key,
                decoded_attrs: &valid_attrs,
                now_ms,
                metadata: &meta,
                payload: arbitrary_opaque,
            },
            |m, p| {
                assert_eq!(m, meta.as_slice());
                observed_out.extend_from_slice(p);
                Ok(())
            },
        )
        .expect("streamer handles admitted frame");
        assert!(matches!(ok, FrameOutcome::Forwarded { .. }));
        assert_eq!(observed_out.as_slice(), arbitrary_opaque);

        // 2. Disallowed encoding (plain Protobuf 2 instead of 0xF102) is refused with 0 egress.
        let plain_attrs = build_publish_attributes_with_ttl(
            uuid,
            &topic,
            PROTOBUF_ENCODING,
            BLACK_CHANNEL_TTL_MS,
        )
        .expect("plain attrs");
        let plain_meta = encode_attributes_wire(&plain_attrs).expect("encode plain attrs");
        let mut egress_calls = 0_usize;
        let refused_enc = qm_relay::forward_opaque_frame_through_streamer(
            &mut engine,
            &qm_relay::OpaqueForwardRequest {
                configured_source_key: source_key,
                decoded_attrs: &plain_attrs,
                now_ms,
                metadata: &plain_meta,
                payload: b"opaque",
            },
            |_, _| {
                egress_calls += 1;
                Ok(())
            },
        )
        .expect("handled refusal");
        assert!(matches!(refused_enc, FrameOutcome::Refused { .. }));
        assert_eq!(egress_calls, 0);

        // 3. Unreserved off-topic source is refused as Unreserved with 0 egress.
        let other_topic = build_topic_uri(b"veh.offtopic", 0x10AB, 1, 1, 0x8001).expect("other");
        let other_attrs = build_publish_attributes_with_ttl(
            uuid,
            &other_topic,
            EncodingId(PROTOBUF_E2E_PROFILE1_ENCODING.0),
            BLACK_CHANNEL_TTL_MS,
        )
        .expect("other attrs");
        let other_meta = encode_attributes_wire(&other_attrs).expect("encode other attrs");
        let unreserved = qm_relay::forward_opaque_frame_through_streamer(
            &mut engine,
            &qm_relay::OpaqueForwardRequest {
                configured_source_key: source_key,
                decoded_attrs: &other_attrs,
                now_ms,
                metadata: &other_meta,
                payload: b"opaque",
            },
            |_, _| {
                egress_calls += 1;
                Ok(())
            },
        )
        .expect("handled unreserved");
        assert_eq!(unreserved, FrameOutcome::Unreserved);
        assert_eq!(egress_calls, 0);
    }
}
