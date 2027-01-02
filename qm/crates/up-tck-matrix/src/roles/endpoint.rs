// SPDX-License-Identifier: Apache-2.0

//! Safety-domain endpoint role executors (`safety-sender`, `safety-receiver`)
//! wired strictly through generic `up_core::Tx` and `up_core::Rx` traits,
//! instrumented with `CountingSystemAlloc`, pass-through `CountingTx` /
//! `CountingRx` API counters, `Held` pointer-identity checks, 1-slot SHM
//! codec-abort scrub verification, and `TraitPathRefusal` fault injection.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use up_core::frame::TransportOrigin;
use up_core::{EncodingId, FrameMeta, Rx, Tx, UStatusCode, UUID};
use up_wire_protobuf_core::PROTOBUF_WIRE_FORMAT_ID;

use crate::instrumentation::{
    CountingRx, CountingTx, PointerIdentityObservation, RefusingRx, RxApiCounters, TxApiCounters,
    measure_cold_alloc_window, verify_counting_allocator_installed,
};
use crate::model::{TraitOp, TraitRefusalOutcome};
use crate::process_harness::{encode_hex, wait_for_ready_file, write_ready_file_atomic};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    AbortSlotRequest, abort_canary_payload_len, default_shm_config, drain_unexpected_over_rx,
    open_m03_publisher, open_m03_subscriber, prepare_publish_rx_route, prepare_publish_tx_route,
    publish_over_tx_hot, read_aborted_slot_over_tx, receive_over_rx_hot, single_slot_shm_config,
};
use crate::wires::e2e::{
    ProtectedAdmissionError, ProtectedRouteConfig, SealStatusRequest,
    admit_protected_publish_frame_at, e2e_stamp_for_nonce, seal_protected_status_frame,
    topic_payload_flip_offset,
};
use crate::wires::protobuf::{
    PlainAdmissionError, PlainRouteExpectation, TopicFields, admit_plain_publish_frame_at,
    build_publish_attributes, current_epoch_ms, encode_attributes_wire, encode_plain_status_wire,
    fresh_uuid_v7, trigger_undersized_attributes_codec_error,
};

/// Operating mode and mode-specific parameters for `safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SenderMode {
    /// Unprotected plain Protobuf frame exchange over `up_core::Tx`.
    Plain { uuid_msb: u64, uuid_lsb: u64 },
    /// E2E Profile 1 protected Protobuf frame exchange over `up_core::Tx`, with optional 1-bit flip.
    E2e {
        uuid_msb: u64,
        uuid_lsb: u64,
        inject_bitflip: bool,
    },
    /// Single-slot SHM codec-abort scrub verification over `up_core::Tx::abort`.
    Abort { abort_done_file: String },
}

/// Typed invocation spec for `--internal-scenario-worker safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySenderSpec {
    /// Mode-specific sender parameters.
    pub mode: SenderMode,
    /// Distinct non-zero `TransportOrigin` for the sender port.
    pub origin: u32,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Receiver ready file waited on before opening publisher and warming connections.
    pub wait_ready: String,
    /// Sender ready file written after publisher connection warmup.
    pub sender_ready_file: String,
    /// Connected file waited on before entering the steady-state hot window.
    pub wait_connected: String,
    /// Sent marker file written after committing the frame in the hot window.
    pub sent_file: String,
    /// Done file waited on before releasing the publisher.
    pub wait_done: String,
    /// Per-run 64-bit nonce.
    pub nonce: u64,
    /// Publish source topic fields.
    pub source: TopicFields,
    /// Wire encoding ID written into `UAttributes`.
    pub encoding_id: u16,
    /// Message TTL in milliseconds.
    pub ttl_ms: u32,
    /// Prefix used to build the fresh Protobuf `OwnedStatus` payload.
    pub status_prefix: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `safety-sender`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySenderReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured `TransportOrigin` raw value.
    pub origin: u32,
    /// Frames committed via `up_core::Tx` (`1` on success).
    pub committed: u32,
    /// Wire encoding ID sent.
    pub encoding: u16,
    /// Derived E2E `DataId` when in `e2e` mode.
    pub data_id: Option<u32>,
    /// Hex-encoded outer `UAttributes` metadata bytes sent.
    pub meta_hex: String,
    /// Hex-encoded SHM payload bytes sent.
    pub egress_hex: String,
    /// API-level `up_core::Tx` wrapper counters.
    pub tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured inside the connected `Tx` hot window.
    pub hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Sender counter before codec abort (`abort` mode).
    pub counter_before: Option<u64>,
    /// Sender counter after codec abort (`abort` mode).
    pub counter_after: Option<u64>,
    /// Immediate `/dev/shm` slot readback bytes (`abort` mode).
    pub readback_hex: Option<String>,
}

/// Operating mode and mode-specific parameters for `safety-receiver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReceiverMode {
    /// Unprotected plain Protobuf frame reception over `up_core::Rx`.
    Plain {
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
    },
    /// E2E Profile 1 protected frame admission bound to an independent route over `up_core::Rx`.
    E2e {
        nonce: u64,
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
        declared_data_id: Option<u32>,
        expect_bitflip: bool,
    },
    /// Single-slot SHM codec-abort zero-delivery verification over `up_core::Rx`.
    Abort {
        declared: TopicFields,
        abort_done_file: String,
    },
    /// `TraitPathRefusal` break-test: wraps the live `Iceoryx2ShmSubscriber` in
    /// `RefusingRx` after confirming inherent readiness (`update_connections`
    /// and `has_samples == true`), then invokes the generic `Rx` receive path.
    TraitRefusal { declared: TopicFields },
}

/// Typed invocation spec for `--internal-scenario-worker safety-receiver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyReceiverSpec {
    /// Mode-specific receiver parameters.
    pub mode: ReceiverMode,
    /// Distinct non-zero `TransportOrigin` for the receiver port.
    pub origin: u32,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Ready file published once the SHM subscriber is open.
    pub ready_file: String,
    /// Sender ready file waited on before calling subscriber `update_connections`.
    pub wait_sender_ready: String,
    /// Connected file published after subscriber connection warmup completes.
    pub connected_file: String,
    /// Sent marker file waited on before entering the connected `Rx` hot window.
    pub wait_sent: String,
    /// Done file published on completion or error.
    pub done_file: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `safety-receiver`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyReceiverReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured `TransportOrigin` raw value.
    pub origin: u32,
    /// Accepted delivery count (`1` on success, `0` on refusal).
    pub delivered: u32,
    /// Refusal tag (`"none"`, `"invalid_e2e_integrity"`, `"trait_path_refused"`, etc.).
    pub refusal: String,
    /// Admitted encoding ID, if accepted.
    pub encoding: Option<u16>,
    /// Admitted E2E `DataId`, if accepted.
    pub data_id: Option<u32>,
    /// Hex-encoded outer `UAttributes` metadata bytes observed.
    pub meta_hex: String,
    /// Hex-encoded SHM payload bytes observed.
    pub ingress_hex: String,
    /// Hex-encoded inner Protobuf payload bytes observed.
    pub inner_hex: String,
    /// API-level `up_core::Rx` wrapper counters.
    pub rx_counters: RxApiCounters,
    /// Rust `GlobalAlloc` calls measured inside the connected `Rx` hot window.
    pub hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Observed `Held` pointer identity (`Rx::payload` vs `Rx::lease_evidence`).
    pub held_pointer_identity: Option<PointerIdentityObservation>,
    /// Unexpected post-abort delivery count (`abort` mode).
    pub unexpected_deliveries: u32,
    /// Unexpected post-abort egress bytes (`abort` mode).
    pub unexpected_egress_bytes: usize,
    /// Count of successful inherent readiness checks (`trait_refusal` mode).
    pub inherent_ready_probes: u32,
    /// Exact `up_core::Rx` trait operation that failed (`trait_refusal` mode).
    pub refused_op: Option<TraitOp>,
    /// Typed refusal outcome observed on the generic `Rx` hot path (`trait_refusal` mode).
    pub refused_outcome: Option<TraitRefusalOutcome>,
    /// Configured non-OK raw `UStatusCode` injected on `Rx::poll` (`trait_refusal` mode).
    pub expected_refusal_status_code: i32,
    /// Raw non-OK `UStatusCode` returned by the refusing trait call (`trait_refusal` mode).
    pub refused_status_code: i32,
}

struct DoneFileGuard<'a> {
    path: &'a Path,
    pid: u32,
    written: bool,
}

impl<'a> DoneFileGuard<'a> {
    const fn new(path: &'a Path, pid: u32) -> Self {
        Self {
            path,
            pid,
            written: false,
        }
    }

    fn finish(mut self) -> Result<(), String> {
        self.written = true;
        write_ready_file_atomic(self.path, &format!("pid={}\n", self.pid))
    }
}

impl Drop for DoneFileGuard<'_> {
    fn drop(&mut self) {
        if !self.written {
            let _ = write_ready_file_atomic(self.path, &format!("pid={}\n", self.pid));
        }
    }
}

pub(crate) fn run_safety_sender(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: SafetySenderSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid sender spec: {err}"))?;
    if spec.origin == 0 {
        return Err("safety-sender requires non-zero TransportOrigin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let _ = wait_for_ready_file(Path::new(&spec.wait_ready), timeout)?;
    let pid = std::process::id();
    let topic = spec.source.to_uri()?;
    let encoding = EncodingId(spec.encoding_id);

    match spec.mode {
        SenderMode::Plain { uuid_msb, uuid_lsb } => {
            let attrs = build_publish_attributes(
                UUID::from_words(uuid_msb, uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let meta = encode_attributes_wire(&attrs)?;
            let payload = encode_plain_status_wire(&spec.status_prefix, spec.nonce)?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(plain) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &meta,
                &payload,
                None,
                timeout,
            )
        }
        SenderMode::E2e {
            uuid_msb,
            uuid_lsb,
            inject_bitflip,
        } => {
            let mut sealed = seal_protected_status_frame(
                &SealStatusRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: UUID::from_words(uuid_msb, uuid_lsb),
                    nonce: spec.nonce,
                    status_prefix: &spec.status_prefix,
                },
                "safety-sender-e2e",
            )?;
            if inject_bitflip {
                let target = sealed
                    .framed_payload
                    .get_mut(topic_payload_flip_offset())
                    .ok_or("bitflip offset out of bounds")?;
                *target ^= 0x01;
            }
            let attrs = build_publish_attributes(
                UUID::from_words(uuid_msb, uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&sealed.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(e2e) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &sealed.meta_bytes,
                &sealed.framed_payload,
                Some(sealed.data_id.raw),
                timeout,
            )
        }
        SenderMode::Abort { abort_done_file } => {
            let cfg = single_slot_shm_config(&spec.service, &spec.root);
            let mut tx = CountingTx::new(open_m03_publisher::<1>(
                &cfg,
                TransportOrigin(spec.origin),
                "safety-sender-abort",
            )?);
            let route = prepare_publish_tx_route(&mut tx, &topic, "safety-sender-abort")?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| tx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-sender-abort update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_connected), timeout)?;

            let abort_attrs = build_publish_attributes(
                fresh_uuid_v7(spec.nonce ^ 0xCAFE),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let encoded_meta = encode_attributes_wire(&abort_attrs)?;
            let frame_meta = FrameMeta::<0, 0>::for_len(
                &abort_attrs.as_attributes_ref(),
                Some(abort_canary_payload_len()),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::for_len(abort) failed: {code:?}"))?;
            let frame_meta_ref = frame_meta.as_frame_ref();

            let scrub = read_aborted_slot_over_tx(
                &mut tx,
                &AbortSlotRequest {
                    route,
                    meta_ref: &frame_meta_ref,
                    encoded_meta: &encoded_meta,
                    nonce: spec.nonce,
                    timeout,
                },
                |port| port.inner().next_frame_seq(),
                || trigger_undersized_attributes_codec_error(&abort_attrs),
            )?;
            tx.retire_tx(route)
                .map_err(|code| format!("safety-sender-abort Tx::retire_tx failed: {code:?}"))?;

            write_ready_file_atomic(Path::new(&abort_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_done), timeout)?;
            emit_worker_report(&SafetySenderReport {
                pid,
                origin: tx.inner().origin().0,
                encoding: spec.encoding_id,
                tx_counters: tx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                counter_before: Some(scrub.sender_counter_before),
                counter_after: Some(scrub.sender_counter_after),
                readback_hex: Some(encode_hex(&scrub.slot_bytes_readback)),
                ..Default::default()
            })?;
            drop(tx);
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_and_report_sender(
    spec: &SafetySenderSpec,
    pid: u32,
    topic: &up_core::UUri,
    frame_meta: &FrameMeta<0, 0>,
    meta: &[u8],
    payload: &[u8],
    data_id: Option<u32>,
    timeout: Duration,
) -> Result<(), String> {
    let cfg = default_shm_config(&spec.service, &spec.root);
    let mut tx = CountingTx::new(open_m03_publisher::<4>(
        &cfg,
        TransportOrigin(spec.origin),
        "safety-sender",
    )?);
    let route = prepare_publish_tx_route(&mut tx, topic, "safety-sender")?;
    let (warm_res, cold_alloc) = measure_cold_alloc_window(|| tx.inner().update_connections());
    warm_res.map_err(|err| format!("safety-sender update_connections: {err}"))?;

    write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
    let _ = wait_for_ready_file(Path::new(&spec.wait_connected), timeout)?;

    let frame_meta_ref = frame_meta.as_frame_ref();
    let hot_alloc = publish_over_tx_hot(
        &mut tx,
        route,
        &frame_meta_ref,
        Some(meta),
        payload,
        "safety-sender",
    )?;
    write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;

    let _ = wait_for_ready_file(Path::new(&spec.wait_done), timeout)?;
    tx.retire_tx(route)
        .map_err(|code| format!("safety-sender Tx::retire_tx failed: {code:?}"))?;

    emit_worker_report(&SafetySenderReport {
        pid,
        origin: tx.inner().origin().0,
        committed: 1,
        encoding: spec.encoding_id,
        data_id,
        meta_hex: encode_hex(meta),
        egress_hex: encode_hex(payload),
        tx_counters: tx.counters(),
        hot_alloc_calls: hot_alloc.alloc_calls,
        cold_alloc_calls: cold_alloc.alloc_calls,
        ..Default::default()
    })?;
    drop(tx);
    Ok(())
}

pub(crate) fn run_safety_receiver(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: SafetyReceiverSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid receiver spec: {err}"))?;
    if spec.origin == 0 {
        return Err("safety-receiver requires non-zero TransportOrigin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let pid = std::process::id();
    let done_guard = DoneFileGuard::new(Path::new(&spec.done_file), pid);

    match spec.mode {
        ReceiverMode::Plain {
            uuid_msb,
            uuid_lsb,
            declared,
            expected_encoding,
        } => {
            let expected_topic = declared.to_uri()?;
            let expected_enc = EncodingId(expected_encoding);
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-plain",
            )?);
            let route =
                prepare_publish_rx_route(&mut rx, &expected_topic, "safety-receiver-plain")?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_file(Path::new(&spec.wait_sender_ready), timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-plain update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_sent), timeout)?;

            let (frame, hot_alloc) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-plain {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-plain Rx::retire_rx failed: {code:?}"))?;

            let meta_slice = &frame.metadata[..frame.metadata_len];
            let payload_slice = &frame.payload[..frame.payload_len];
            let now = current_epoch_ms()?;
            let admission = admit_plain_publish_frame_at(
                &PlainRouteExpectation {
                    expected_uuid: UUID::from_words(uuid_msb, uuid_lsb),
                    expected_topic: &expected_topic,
                    expected_encoding: expected_enc,
                },
                meta_slice,
                payload_slice,
                now,
                "safety-receiver-plain",
            );
            let meta_hex = encode_hex(meta_slice);
            let payload_hex = encode_hex(payload_slice);
            match admission {
                Ok(()) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 1,
                        refusal: "none".to_owned(),
                        encoding: Some(expected_encoding),
                        meta_hex,
                        ingress_hex: payload_hex.clone(),
                        inner_hex: payload_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(PlainAdmissionError::ExpiredTtl { .. }) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: "expired_ttl".to_owned(),
                        encoding: None,
                        meta_hex,
                        ingress_hex: payload_hex,
                        inner_hex: String::new(),
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err) => Err(format!("safety-receiver-plain admission refused: {err}")),
            }
        }
        ReceiverMode::E2e {
            nonce,
            uuid_msb,
            uuid_lsb,
            declared,
            expected_encoding,
            declared_data_id,
            expect_bitflip,
        } => {
            let route_cfg = ProtectedRouteConfig::for_publish_topic(
                declared.to_uri()?,
                EncodingId(expected_encoding),
            )?;
            if let Some(expected_id) = declared_data_id
                && route_cfg.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route_cfg.declared_data_id.raw
                ));
            }
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-e2e",
            )?);
            let route = prepare_publish_rx_route(
                &mut rx,
                &route_cfg.declared_source,
                "safety-receiver-e2e",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_file(Path::new(&spec.wait_sender_ready), timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-e2e update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_sent), timeout)?;

            let (frame, hot_alloc) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-e2e {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-e2e Rx::retire_rx failed: {code:?}"))?;

            let meta_slice = &frame.metadata[..frame.metadata_len];
            let payload_slice = &frame.payload[..frame.payload_len];
            let meta_hex = encode_hex(meta_slice);
            let ingress_hex = encode_hex(payload_slice);
            let now = current_epoch_ms()?;
            let admission = admit_protected_publish_frame_at(
                &route_cfg,
                UUID::from_words(uuid_msb, uuid_lsb),
                e2e_stamp_for_nonce(nonce)?,
                meta_slice,
                payload_slice,
                now,
            );
            if expect_bitflip {
                let (delivered, refusal) = match admission {
                    Err(ProtectedAdmissionError::E2eVerify(code))
                        if code == UStatusCode::DATA_LOSS =>
                    {
                        (0_u32, "invalid_e2e_integrity".to_owned())
                    }
                    Err(ProtectedAdmissionError::E2eVerify(other)) => {
                        (0_u32, format!("unexpected_status_{}", other.raw_code()))
                    }
                    Err(err) => (0_u32, err.tag().to_owned()),
                    Ok(_) => (1_u32, "none".to_owned()),
                };
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered,
                    refusal,
                    meta_hex,
                    ingress_hex,
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame.pointer_identity),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            if let Err(ProtectedAdmissionError::ExpiredTtl { .. }) = admission {
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered: 0,
                    refusal: "expired_ttl".to_owned(),
                    encoding: None,
                    data_id: None,
                    meta_hex,
                    ingress_hex,
                    inner_hex: String::new(),
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame.pointer_identity),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            let admitted = admission.map_err(|err| {
                format!("safety-receiver admission refused ({}): {err}", err.tag())
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                delivered: 1,
                refusal: "none".to_owned(),
                encoding: Some(admitted.encoding.0),
                data_id: Some(admitted.data_id.raw),
                meta_hex,
                ingress_hex,
                inner_hex: encode_hex(&admitted.inner_bytes),
                rx_counters: rx.counters(),
                hot_alloc_calls: hot_alloc.alloc_calls,
                cold_alloc_calls: cold_alloc.alloc_calls,
                held_pointer_identity: Some(frame.pointer_identity),
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::Abort {
            declared,
            abort_done_file,
        } => {
            let expected_topic = declared.to_uri()?;
            let mut rx = CountingRx::new(open_m03_subscriber::<1>(
                &single_slot_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-abort",
            )?);
            let route =
                prepare_publish_rx_route(&mut rx, &expected_topic, "safety-receiver-abort")?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_file(Path::new(&spec.wait_sender_ready), timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-abort update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_file(Path::new(&abort_done_file), timeout)?;
            let (unexpected_deliveries, unexpected_egress_bytes) =
                drain_unexpected_over_rx(&mut rx, route, "safety-receiver-abort")?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-abort Rx::retire_rx failed: {code:?}"))?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                refusal: "none".to_owned(),
                rx_counters: rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                unexpected_deliveries,
                unexpected_egress_bytes,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::TraitRefusal { declared } => {
            let expected_topic = declared.to_uri()?;
            let subscriber = open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-trait-refusal",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut refusing_rx = CountingRx::new(RefusingRx::new(subscriber, injected_status));
            let route = prepare_publish_rx_route(
                &mut refusing_rx,
                &expected_topic,
                "safety-receiver-trait-refusal",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_file(Path::new(&spec.wait_sender_ready), timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| refusing_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("trait-refusal update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_sent), timeout)?;

            // Verify the shipping port's inherent readiness methods still work
            // and observe the live transmitted SHM frame waiting in the buffer.
            let deadline = Instant::now() + timeout;
            let mut inherent_ready_probes = 0_u32;
            while Instant::now() < deadline {
                let _ = refusing_rx.inner().inner().update_connections();
                if refusing_rx
                    .inner()
                    .inner()
                    .has_samples()
                    .map_err(|err| format!("trait-refusal has_samples failed: {err}"))?
                {
                    inherent_ready_probes = inherent_ready_probes.saturating_add(1);
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            if inherent_ready_probes == 0 {
                return Err(
                    "trait-refusal expected inherent has_samples() == true before invoking refusing Rx"
                        .to_owned(),
                );
            }

            // Invoke the exact same generic `receive_over_rx_hot<R: Rx>` path;
            // only an armed `Rx::poll` returning the injected error satisfies
            // `TraitPathRefusal` (pre-poll, empty-poll, and post-poll failures
            // are preserved with their exact op and outcome and fail closed).
            let expected_refusal = refusing_rx.inner().refusal();
            let (delivered, refusal, refused_op, refused_outcome, refused_status_code) =
                match receive_over_rx_hot(&mut refusing_rx, route) {
                    Ok(_) => (
                        1_u32,
                        "none".to_owned(),
                        None,
                        Some(TraitRefusalOutcome::UnexpectedDelivery),
                        0_i32,
                    ),
                    Err(err) => {
                        let tag = if err.op == TraitOp::Poll
                            && err.outcome == TraitRefusalOutcome::PollReturnedError
                            && err.status == expected_refusal
                        {
                            "trait_path_refused"
                        } else {
                            "trait_path_wrong_failure"
                        };
                        (
                            0_u32,
                            tag.to_owned(),
                            Some(err.op),
                            Some(err.outcome),
                            err.status.raw_code(),
                        )
                    }
                };
            let _ = refusing_rx.retire_rx(route);

            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: refusing_rx.inner().inner().origin().0,
                delivered,
                refusal,
                rx_counters: refusing_rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                inherent_ready_probes,
                refused_op,
                refused_outcome,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
                ..Default::default()
            })?;
            done_guard.finish()
        }
    }
}
