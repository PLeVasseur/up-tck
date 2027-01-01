// SPDX-License-Identifier: Apache-2.0

//! Safety-domain endpoint role executors (`safety-sender`, `safety-receiver`)
//! supporting plain Protobuf, E2E Profile 1 protected frames, 1-bit corruption
//! fault injection, and 1-slot SHM codec-abort scrub verification.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use up_core::{EncodingId, UMessageType, UStatusCode, UUID};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};

use crate::process_harness::{encode_hex, wait_for_ready_file, write_ready_file_atomic};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    default_shm_config, drain_unexpected_samples, publish_loaned_frame,
    read_aborted_slot_after_canary_drop, receive_calibration_publisher_id, receive_shm_frame,
    single_slot_shm_config,
};
use crate::wires::e2e::{
    ProtectedAdmissionError, ProtectedRouteConfig, SealStatusRequest,
    admit_protected_publish_frame, e2e_stamp_for_nonce, seal_protected_status_frame,
    topic_payload_flip_offset,
};
use crate::wires::protobuf::{
    TopicFields, build_publish_attributes, decode_and_verify_plain_status, decode_attributes_wire,
    encode_attributes_wire, encode_plain_status_wire, fresh_uuid_v7,
    trigger_undersized_attributes_codec_error,
};

/// Operating mode and mode-specific parameters for `safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SenderMode {
    /// Unprotected plain Protobuf frame exchange.
    Plain { uuid_msb: u64, uuid_lsb: u64 },
    /// E2E Profile 1 protected Protobuf frame exchange, with optional 1-bit flip.
    E2e {
        uuid_msb: u64,
        uuid_lsb: u64,
        inject_bitflip: bool,
    },
    /// Single-slot SHM codec-abort scrub calibration and drop verification.
    Abort {
        wait_cal_done: String,
        abort_done_file: String,
    },
}

/// Typed invocation spec for `--internal-scenario-worker safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySenderSpec {
    /// Mode-specific sender parameters.
    pub mode: SenderMode,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Ready file waited on before publishing.
    pub wait_ready: String,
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
    /// Subscribers notified by SHM send (`plain`/`e2e`).
    pub delivered: usize,
    /// Wire encoding ID sent.
    pub encoding: u16,
    /// Derived E2E `DataId` when in `e2e` mode.
    pub data_id: Option<u32>,
    /// Hex-encoded outer `UAttributes` metadata bytes sent.
    pub meta_hex: String,
    /// Hex-encoded SHM payload bytes sent.
    pub egress_hex: String,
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
    /// Unprotected plain Protobuf frame reception.
    Plain {
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
    },
    /// E2E Profile 1 protected frame admission bound to an independent route.
    E2e {
        nonce: u64,
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
        declared_data_id: Option<u32>,
        expect_bitflip: bool,
    },
    /// Single-slot SHM codec-abort calibration and zero-delivery check.
    Abort {
        cal_done_file: String,
        abort_done_file: String,
    },
}

/// Typed invocation spec for `--internal-scenario-worker safety-receiver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyReceiverSpec {
    /// Mode-specific receiver parameters.
    pub mode: ReceiverMode,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Ready file published once the SHM subscriber is open.
    pub ready_file: String,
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
    /// Accepted delivery count (`1` on success, `0` on refusal).
    pub delivered: u32,
    /// Refusal tag (`"none"`, `"invalid_e2e_integrity"`, etc.).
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
    /// Unexpected post-abort delivery count (`abort` mode).
    pub unexpected_deliveries: u32,
    /// Unexpected post-abort egress bytes (`abort` mode).
    pub unexpected_egress_bytes: usize,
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
    let spec: SafetySenderSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid sender spec: {err}"))?;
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
            publish_and_report_sender(&spec, pid, &meta, &payload, None, timeout)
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
            publish_and_report_sender(
                &spec,
                pid,
                &sealed.meta_bytes,
                &sealed.framed_payload,
                Some(sealed.data_id.raw),
                timeout,
            )
        }
        SenderMode::Abort {
            wait_cal_done,
            abort_done_file,
        } => {
            let cfg = single_slot_shm_config(&spec.service, &spec.root);
            let mut publisher = Iceoryx2ShmPublisher::open_or_create(&cfg)
                .map_err(|err| format!("safety-sender-abort open: {err}"))?;
            publisher
                .update_connections()
                .map_err(|err| format!("safety-sender-abort update_connections: {err}"))?;
            let cal_attrs = build_publish_attributes(
                fresh_uuid_v7(spec.nonce ^ 0xCAFE),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let cal = publisher
                .publish(
                    &encode_attributes_wire(&cal_attrs)?,
                    &encode_plain_status_wire(&spec.status_prefix, spec.nonce)?,
                )
                .map_err(|err| format!("safety-sender-abort calibration publish: {err}"))?;
            if cal.delivered_subscribers != 1 {
                return Err("safety-sender-abort calibration did not deliver to 1 sub".to_owned());
            }
            let pub_id: u128 = wait_for_ready_file(Path::new(&wait_cal_done), timeout)?
                .lines()
                .find_map(|l| l.strip_prefix("pub_id="))
                .ok_or("cal.done missing pub_id=")?
                .trim()
                .parse()
                .map_err(|err| format!("invalid pub_id: {err}"))?;
            let scrub = read_aborted_slot_after_canary_drop(
                &mut publisher,
                pub_id,
                spec.nonce,
                timeout,
                || trigger_undersized_attributes_codec_error(&cal_attrs),
            )?;
            write_ready_file_atomic(Path::new(&abort_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_file(Path::new(&spec.wait_done), timeout)?;
            emit_worker_report(&SafetySenderReport {
                pid,
                encoding: spec.encoding_id,
                counter_before: Some(scrub.sender_counter_before),
                counter_after: Some(scrub.sender_counter_after),
                readback_hex: Some(encode_hex(&scrub.slot_bytes_readback)),
                ..Default::default()
            })?;
            drop(publisher);
            Ok(())
        }
    }
}

fn publish_and_report_sender(
    spec: &SafetySenderSpec,
    pid: u32,
    meta: &[u8],
    payload: &[u8],
    data_id: Option<u32>,
    timeout: Duration,
) -> Result<(), String> {
    let cfg = default_shm_config(&spec.service, &spec.root);
    let (publisher, delivered, _) = publish_loaned_frame(&cfg, meta, payload, "safety-sender")?;
    emit_worker_report(&SafetySenderReport {
        pid,
        delivered,
        encoding: spec.encoding_id,
        data_id,
        meta_hex: encode_hex(meta),
        egress_hex: encode_hex(payload),
        ..Default::default()
    })?;
    let _ = wait_for_ready_file(Path::new(&spec.wait_done), timeout)?;
    drop(publisher);
    Ok(())
}

pub(crate) fn run_safety_receiver(spec_json: &str) -> Result<(), String> {
    let spec: SafetyReceiverSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid receiver spec: {err}"))?;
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
            let sub = Iceoryx2ShmSubscriber::open_or_create(&default_shm_config(
                &spec.service,
                &spec.root,
            ))
            .map_err(|err| format!("safety-receiver-plain open: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let frame = receive_shm_frame(&sub, timeout, "safety-receiver-plain")?;
            let decoded = decode_attributes_wire(&frame.metadata, "safety-receiver-plain")?;
            let attrs = decoded.as_attributes_ref();
            attrs
                .validate(true)
                .map_err(|err| format!("safety-receiver-plain attributes invalid: {err:?}"))?;
            if attrs.kind != Some(UMessageType::Publish)
                || attrs.id != Some(UUID::from_words(uuid_msb, uuid_lsb))
                || attrs.source != Some(&expected_topic)
                || attrs.encoding != Some(expected_enc)
            {
                return Err("safety-receiver-plain decoded UAttributes mismatch".to_owned());
            }
            decode_and_verify_plain_status(&frame.payload, "safety-receiver-plain")?;

            let payload_hex = encode_hex(&frame.payload);
            emit_worker_report(&SafetyReceiverReport {
                pid,
                delivered: 1,
                refusal: "none".to_owned(),
                encoding: Some(expected_encoding),
                meta_hex: encode_hex(&frame.metadata),
                ingress_hex: payload_hex.clone(),
                inner_hex: payload_hex,
                ..Default::default()
            })?;
            done_guard.finish()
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
            // Bind route identity strictly from independently configured setup
            // parameters before opening or receiving any untrusted SHM sample.
            let route = ProtectedRouteConfig::for_publish_topic(
                declared.to_uri()?,
                EncodingId(expected_encoding),
            )?;
            if let Some(expected_id) = declared_data_id
                && route.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route.declared_data_id.raw
                ));
            }
            let sub = Iceoryx2ShmSubscriber::open_or_create(&default_shm_config(
                &spec.service,
                &spec.root,
            ))
            .map_err(|err| format!("safety-receiver-e2e open: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let frame = receive_shm_frame(&sub, timeout, "safety-receiver-e2e")?;
            let meta_hex = encode_hex(&frame.metadata);
            let ingress_hex = encode_hex(&frame.payload);
            let admission = admit_protected_publish_frame(
                &route,
                UUID::from_words(uuid_msb, uuid_lsb),
                e2e_stamp_for_nonce(nonce)?,
                &frame.metadata,
                &frame.payload,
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
                    delivered,
                    refusal,
                    meta_hex,
                    ingress_hex,
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            let admitted = admission.map_err(|err| {
                format!("safety-receiver admission refused ({}): {err}", err.tag())
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                delivered: 1,
                refusal: "none".to_owned(),
                encoding: Some(admitted.encoding.0),
                data_id: Some(admitted.data_id.raw),
                meta_hex,
                ingress_hex,
                inner_hex: encode_hex(&admitted.inner_bytes),
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::Abort {
            cal_done_file,
            abort_done_file,
        } => {
            let sub = Iceoryx2ShmSubscriber::open_or_create(&single_slot_shm_config(
                &spec.service,
                &spec.root,
            ))
            .map_err(|err| format!("safety-receiver-abort open: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;
            let pub_id = receive_calibration_publisher_id(&sub, timeout, "safety-receiver-abort")?;
            write_ready_file_atomic(Path::new(&cal_done_file), &format!("pub_id={pub_id}\n"))?;
            let _ = wait_for_ready_file(Path::new(&abort_done_file), timeout)?;
            let (unexpected_deliveries, unexpected_egress_bytes) =
                drain_unexpected_samples(&sub, "safety-receiver-abort")?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                refusal: "none".to_owned(),
                unexpected_deliveries,
                unexpected_egress_bytes,
                ..Default::default()
            })?;
            done_guard.finish()
        }
    }
}
