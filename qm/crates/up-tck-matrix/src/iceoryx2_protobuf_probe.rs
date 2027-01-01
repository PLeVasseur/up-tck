// SPDX-License-Identifier: Apache-2.0

//! Live two-process (`TwoProc`) compatibility probe for matrix row `M03`:
//! `iceoryx2(no_std) -> Direct -> iceoryx2(no_std)`, Serialized (Protobuf)
//! Plain + E2E Profile 1 (safety, 0 `qm/`).
//!
//! Exercises real OS process boundaries (`pub_pid != sub_pid != harness_pid`)
//! over a private isolated shared-memory namespace created under
//! `std::env::temp_dir()` using 100% safe Rust (`unsafe_code = "forbid"`):
//! 1. Subcase `iceoryx2_protobuf_plain`: `up-core` `UAttributes` encoded via
//!    `ProtobufAttributesCodec` into SHM metadata (plain Protobuf encoding `2`)
//!    and fresh Protobuf `OwnedStatus` payload over `v0` SHM (`payload_alignment = 1`).
//! 2. Subcase `iceoryx2_protobuf_e2e`: `up-core` `UAttributes` metadata
//!    carrying the distinct deployment-assigned protected encoding ID
//!    (`0xF102`, private-use range `0xF000..=0xFFFE`) + independently
//!    configured route `DataId` + `E2eEnvelope` (Profile 1 CRC-64/XZ,
//!    `seq = 1`) wrapping a fresh Protobuf `OwnedStatus` payload across two OS
//!    processes.
//! 3. Planted Fault `CodecAbortAfterReserve`: 1-slot `Iceoryx2ShmPublisher` +
//!    `Iceoryx2ShmSubscriber` calibration send to obtain `origin_publisher_id`,
//!    canary write into loaned SHM verified live in `/dev/shm/*_<pub_id>.data`,
//!    codec abort before `send()` dropping `LoanedFrame` (volatile whole-slot
//!    scrub + sender-local counter `+1`), immediate `/dev/shm` slot readback
//!    before any subsequent loan, and cross-PID zero-delivery confirmation.
//! 4. Planted Fault `BitFlip`: 1-bit flip inside E2E-covered bytes on a
//!    protected (`0xF102`) frame transmitted across two OS processes, verified
//!    against the independently configured route and rejected by receiver
//!    `E2eEnvelope` verification with `UStatusCode::DATA_LOSS`
//!    (`RefusalCause::InvalidE2eIntegrity`) and zero deliveries.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use up_core::attributes::EncodingClass;
use up_core::wire::{WireCodec, decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, TopicAddress, UAttributes, UAttributesRef,
    UMessageType, UPriority, UStatusCode, UUID, UUri,
};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, TransportError};
use up_wire_e2e::{
    CanonicalEndpoint, DataId, E2eEnvelope, E2eProfile1, FrameKind, Incarnation, OriginKind,
    SequenceCounter, SequenceStamp, StartMillis,
};
use up_wire_protobuf_core::{OwnedStatus, ProtobufAttributesCodec, ProtobufStatusCodec};

use crate::model::{
    AbortScrubEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind, HopCopyCount,
    MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalCause, SubcaseObservation, VerificationTool,
};
use crate::process_harness::{
    ChildKillGuard, PrivateTempDir, decode_hex, encode_hex, next_fresh_nonce, parse_flag_value,
    parse_kv_line, parse_opt_flag_value, parse_opt_u8_dec_flag, parse_opt_u16_hex_flag,
    parse_opt_u32_hex_flag, parse_u64_dec_flag, parse_u64_hex_flag, require_kv,
    resolve_self_matrix_binary, wait_for_ready_file, wait_pair_bounded, write_ready_file_atomic,
};

pub(crate) const PROBE_AUTHORITY: &[u8] = b"veh.tck";
pub(crate) const PROBE_TYPE_ID: u16 = 0x10AB;
pub(crate) const PROBE_INSTANCE_ID: u16 = 1;
pub(crate) const PROBE_MAJOR_VERSION: u8 = 1;
pub(crate) const PROBE_TOPIC_RESOURCE: u16 = 0x8001;

/// Registry-assigned plain Protobuf payload encoding identifier (`2`,
/// `UPAYLOAD_FORMAT_PROTOBUF`, `UPProtocol.Wires.Protobuf.encodingId`),
/// used strictly for unprotected Protobuf payloads (`iceoryx2_protobuf_plain`).
pub const PROTOBUF_ENCODING: EncodingId = EncodingId(2);

/// Deployment-assigned private-use payload encoding identifier (`0xF102`,
/// within `0xF000..=0xFFFE`, `EncodingClass::PrivateUse`) for the serialized
/// Protobuf + E2E Profile 1 composition (`req~wire-e2e-serialized-distinct-encoding-id~1`,
/// `UPProtocol.Wires.Rpc.isPrivateId`, `UPProtocol.Wires.Serialized.structuralCheck`,
/// `UPProtocol.Safety.ProtectedTopic.protection`).
///
/// Strictly distinct from plain [`PROTOBUF_ENCODING`] (`2`) and losslessly
/// represented by `ProtobufAttributesCodec` (`0xF102 < 65536`).
pub const PROTOBUF_E2E_PROFILE1_ENCODING: EncodingId = EncodingId(0xF102);

const _: () = {
    assert!(PROTOBUF_E2E_PROFILE1_ENCODING.0 != PROTOBUF_ENCODING.0);
    assert!(matches!(
        PROTOBUF_E2E_PROFILE1_ENCODING.class(),
        EncodingClass::PrivateUse
    ));
};

const PROBE_TTL_MS: u32 = 5_000;
const PROBE_E2E_SEQ: u64 = 1;

pub(crate) use shm_v0::{
    PROBE_MAX_META, PROBE_MAX_PAYLOAD, default_shm_config, publish_loaned_v0_frame,
    receive_v0_sample,
};

const ABORT_META_LEN: usize = 32;
const ABORT_PAYLOAD_LEN: usize = 96;
const ABORT_CANARY_LEN: usize = ABORT_META_LEN + ABORT_PAYLOAD_LEN;

const WORKER_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_TIMEOUT_MS: u64 = 8_000;

/// Transport-only `v0` SHM framing helpers with zero wire-codec or E2E imports,
/// shared by both safety-domain workers and untrusted QM relay workers.
pub(crate) mod shm_v0 {
    use std::thread;
    use std::time::{Duration, Instant};

    use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, ShmServiceConfig};

    pub(crate) const PROBE_MAX_META: usize = 128;
    pub(crate) const PROBE_MAX_PAYLOAD: usize = 256;

    pub(crate) struct ReceivedV0Frame {
        pub(crate) metadata_len: u64,
        pub(crate) metadata: Vec<u8>,
        pub(crate) payload: Vec<u8>,
    }

    pub(crate) fn default_shm_config<'a>(service: &'a str, root: &'a str) -> ShmServiceConfig<'a> {
        ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
            .with_root_path(root)
            .with_max_publishers(1)
            .with_max_subscribers(1)
    }

    pub(crate) fn receive_v0_sample(
        subscriber: &Iceoryx2ShmSubscriber,
        timeout: Duration,
        label: &str,
    ) -> Result<ReceivedV0Frame, String> {
        let deadline = Instant::now() + timeout;
        let sample = loop {
            let _ = subscriber.update_connections();
            match subscriber.receive() {
                Ok(Some(sample)) => break sample,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(format!("{label} timed out waiting for SHM sample"));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(err) => return Err(format!("{label} receive failed: {err}")),
            }
        };

        let header = *sample.header();
        if header.version != 0
            || header.reserved != [0_u8; 7]
            || header.alignment != 1
            || header.payload_offset != header.metadata_len
        {
            return Err(format!("{label} invalid v0 header: {header:?}"));
        }

        Ok(ReceivedV0Frame {
            metadata_len: header.metadata_len,
            metadata: sample.metadata().to_vec(),
            payload: sample.payload().to_vec(),
        })
    }

    pub(crate) fn publish_loaned_v0_frame(
        cfg: &ShmServiceConfig<'_>,
        meta_bytes: &[u8],
        payload_bytes: &[u8],
        label: &str,
    ) -> Result<(Iceoryx2ShmPublisher, usize, u64), String> {
        let mut publisher = Iceoryx2ShmPublisher::open_or_create(cfg)
            .map_err(|err| format!("{label} open: {err}"))?;
        let (delivered, frame_seq) =
            publish_loaned_v0_frame_on(&mut publisher, meta_bytes, payload_bytes, label)?;
        Ok((publisher, delivered, frame_seq))
    }

    pub(crate) fn publish_loaned_v0_frame_on(
        publisher: &mut Iceoryx2ShmPublisher,
        meta_bytes: &[u8],
        payload_bytes: &[u8],
        label: &str,
    ) -> Result<(usize, u64), String> {
        publisher
            .update_connections()
            .map_err(|err| format!("{label} update_connections: {err}"))?;

        let mut loan = publisher
            .loan_frame(meta_bytes.len(), payload_bytes.len())
            .map_err(|err| format!("{label} loan_frame: {err}"))?;
        loan.metadata_mut().copy_from_slice(meta_bytes);
        loan.payload_mut().copy_from_slice(payload_bytes);
        let receipt = loan.send().map_err(|err| format!("{label} send: {err}"))?;

        if receipt.header.alignment != 1 || receipt.header.version != 0 {
            return Err(format!(
                "{label} unexpected v0 header: {:?}",
                receipt.header
            ));
        }

        Ok((receipt.delivered_subscribers, receipt.frame_seq))
    }
}

fn spawn_worker(worker_bin: &Path, mode: &str, args: &[String]) -> Result<ChildKillGuard, String> {
    let child = Command::new(worker_bin)
        .arg("--internal-shm-protobuf-worker")
        .arg(mode)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn shm-protobuf worker '{mode}': {err}"))?;
    Ok(ChildKillGuard::new(child))
}

struct WorkerPairSpec<'a> {
    sub_mode: &'a str,
    pub_mode: &'a str,
    sub_prefix: &'a str,
    pub_prefix: &'a str,
}

struct WorkerPairKv {
    sub_pid: u32,
    pub_kv: BTreeMap<String, String>,
    sub_kv: BTreeMap<String, String>,
}

fn run_verified_worker_pair(
    worker_bin: &Path,
    spec: &WorkerPairSpec<'_>,
    sub_args: &[String],
    pub_args: &[String],
) -> Result<WorkerPairKv, String> {
    let sub_guard = spawn_worker(worker_bin, spec.sub_mode, sub_args)?;
    let pub_guard = spawn_worker(worker_bin, spec.pub_mode, pub_args)?;
    let (sub_out, pub_out) = wait_pair_bounded(sub_guard, pub_guard, WORKER_TIMEOUT)?;

    if !sub_out.status.success() {
        return Err(format!(
            "{} pid={} failed ({}): {}",
            spec.sub_mode, sub_out.pid, sub_out.status, sub_out.stderr
        ));
    }
    if !pub_out.status.success() {
        return Err(format!(
            "{} pid={} failed ({}): {}",
            spec.pub_mode, pub_out.pid, pub_out.status, pub_out.stderr
        ));
    }

    let pub_kv = parse_kv_line(&pub_out.stdout, spec.pub_prefix)?;
    let sub_kv = parse_kv_line(&sub_out.stdout, spec.sub_prefix)?;
    let reported_pub_pid: u32 = require_kv(&pub_kv, "pid")?
        .parse()
        .map_err(|_| format!("invalid {} pid", spec.pub_mode))?;
    let reported_sub_pid: u32 = require_kv(&sub_kv, "pid")?
        .parse()
        .map_err(|_| format!("invalid {} pid", spec.sub_mode))?;
    let harness_pid = std::process::id();
    if reported_pub_pid != pub_out.pid
        || reported_sub_pid != sub_out.pid
        || reported_pub_pid == reported_sub_pid
        || reported_pub_pid == harness_pid
        || reported_sub_pid == harness_pid
    {
        return Err(format!("{} worker PID verification failed", spec.sub_mode));
    }

    Ok(WorkerPairKv {
        sub_pid: reported_sub_pid,
        pub_kv,
        sub_kv,
    })
}

pub(crate) fn fresh_uuid_v7(nonce: u64) -> UUID {
    let raw_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x0190_e4c3_1a2b_u64, |d| {
            u64::try_from(d.as_millis()).unwrap_or(0x0190_e4c3_1a2b_u64) & 0x0000_FFFF_FFFF_FFFF
        });
    let ts_ms = if raw_ms == 0 {
        0x0190_e4c3_1a2b_u64
    } else {
        raw_ms
    };
    let rand_a = (nonce >> 48) & 0x0FFF;
    let msb = (ts_ms << 16) | 0x7000 | rand_a;
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    UUID::from_words(msb, lsb)
}

pub(crate) fn build_topic_uri(
    authority: &[u8],
    type_id: u16,
    instance_id: u16,
    major_version: u8,
    resource_id: u16,
) -> Result<UUri, String> {
    let auth = AuthorityName::from_utf8_bytes(authority)
        .map_err(|err| format!("authority invalid: {err:?}"))?;
    UUri::new(
        auth,
        EntityId::from_parts(type_id, instance_id),
        major_version,
        resource_id,
    )
    .map_err(|err| format!("topic UUri invalid: {err:?}"))
}

pub(crate) fn probe_topic_uri() -> Result<UUri, String> {
    build_topic_uri(
        PROBE_AUTHORITY,
        PROBE_TYPE_ID,
        PROBE_INSTANCE_ID,
        PROBE_MAJOR_VERSION,
        PROBE_TOPIC_RESOURCE,
    )
}

pub(crate) fn derive_publish_data_id(uri: &UUri, route_resource: u16) -> Result<DataId, String> {
    let endpoint = CanonicalEndpoint {
        authority: uri.authority_bytes(),
        type_id: uri.uentity_type_id(),
        instance_id: uri.uentity_instance_id(),
        major_version: uri.uentity_major_version(),
        resource_id: uri.resource_id(),
    };
    DataId::derive_publish(endpoint, route_resource)
        .map_err(|err| format!("DataId::derive_publish failed: {err:?}"))
}

/// Independently configured protected Publish route identity bound at setup
/// time (`UPProtocol.Wires.E2E.configureRoute`, `UPProtocol.Safety.ProtectedTopic.Channel`).
///
/// Never derived from received untrusted frame metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedRouteConfig {
    pub(crate) expected_kind: UMessageType,
    pub(crate) declared_source: UUri,
    pub(crate) route_resource: u16,
    pub(crate) declared_data_id: DataId,
    pub(crate) protected_encoding: EncodingId,
}

impl ProtectedRouteConfig {
    pub(crate) fn for_publish_topic(
        declared_source: UUri,
        protected_encoding: EncodingId,
    ) -> Result<Self, String> {
        if protected_encoding.0 == PROTOBUF_ENCODING.0
            || !matches!(protected_encoding.class(), EncodingClass::PrivateUse)
        {
            return Err(format!(
                "protected encoding 0x{:04x} must be private-use (0xF000..=0xFFFE) and distinct from plain Protobuf encoding {}",
                protected_encoding.0, PROTOBUF_ENCODING.0
            ));
        }
        let _ = TopicAddress::new(&declared_source)
            .map_err(|err| format!("declared_source is not a valid Publish topic: {err:?}"))?;
        let route_resource = declared_source.resource_id();
        let declared_data_id = derive_publish_data_id(&declared_source, route_resource)?;
        Ok(Self {
            expected_kind: UMessageType::Publish,
            declared_source,
            route_resource,
            declared_data_id,
            protected_encoding,
        })
    }
}

pub(crate) fn probe_protected_route() -> Result<ProtectedRouteConfig, String> {
    ProtectedRouteConfig::for_publish_topic(probe_topic_uri()?, PROTOBUF_E2E_PROFILE1_ENCODING)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProtectedAdmissionError {
    MetadataDecode(UStatusCode),
    InvalidAttributes(String),
    WrongMessageKind(Option<UMessageType>),
    UuidMismatch,
    UndeclaredSource,
    UnprotectedEncoding {
        expected: EncodingId,
        observed: Option<EncodingId>,
    },
    DataIdDerivationMismatch {
        declared: DataId,
        derived: Option<DataId>,
    },
    E2eVerify(UStatusCode),
    VerifiedEnvelopeMismatch,
    InnerPayloadDecode(String),
}

impl ProtectedAdmissionError {
    pub(crate) const fn tag(&self) -> &'static str {
        match self {
            Self::MetadataDecode(_) => "metadata_decode",
            Self::InvalidAttributes(_) => "invalid_attributes",
            Self::WrongMessageKind(_) => "wrong_message_kind",
            Self::UuidMismatch => "uuid_mismatch",
            Self::UndeclaredSource => "undeclared_source",
            Self::UnprotectedEncoding { .. } => "unprotected_encoding",
            Self::DataIdDerivationMismatch { .. } => "data_id_mismatch",
            Self::E2eVerify(_) => "e2e_verify",
            Self::VerifiedEnvelopeMismatch => "verified_envelope_mismatch",
            Self::InnerPayloadDecode(_) => "inner_payload_decode",
        }
    }
}

impl fmt::Display for ProtectedAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataDecode(code) => {
                write!(f, "ProtobufAttributesCodec decode failed: {code:?}")
            }
            Self::InvalidAttributes(msg) => write!(f, "decoded UAttributes invalid: {msg}"),
            Self::WrongMessageKind(kind) => {
                write!(f, "expected Publish message kind, observed {kind:?}")
            }
            Self::UuidMismatch => write!(f, "decoded UUID did not match expected probe UUID"),
            Self::UndeclaredSource => {
                write!(f, "received source does not match configured route source")
            }
            Self::UnprotectedEncoding { expected, observed } => write!(
                f,
                "unprotected or unexpected encoding selector: expected 0x{:04x}, observed {:?}",
                expected.0, observed
            ),
            Self::DataIdDerivationMismatch { declared, derived } => write!(
                f,
                "derived Publish DataId {:?} disagrees with declared route DataId 0x{:08x}",
                derived, declared.raw
            ),
            Self::E2eVerify(code) => write!(f, "E2E Profile 1 verification failed: {code:?}"),
            Self::VerifiedEnvelopeMismatch => {
                write!(f, "verified E2E stamp or DataId mismatch")
            }
            Self::InnerPayloadDecode(msg) => write!(f, "inner Protobuf payload invalid: {msg}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedProtectedFrame {
    pub(crate) data_id: DataId,
    pub(crate) encoding: EncodingId,
    pub(crate) inner_bytes: Vec<u8>,
}

/// Fail-closed protected Publish frame admission shared by both the positive
/// E2E subscriber and the bit-flip fault subscriber:
/// 1. Decodes and validates `UAttributes` via `ProtobufAttributesCodec`.
/// 2. Requires `UMessageType::Publish`, expected UUID, and exact equality of
///    `attrs.source` against the independently configured `route.declared_source`.
/// 3. Enforces the distinct protected encoding ID (`route.protected_encoding`)
///    strictly BEFORE invoking E2E framing or CRC-64/XZ verification.
/// 4. Independently derives `DataId::derive_publish` against `route.route_resource`,
///    verifies equality with `route.declared_data_id`, and verifies the E2E
///    Profile 1 envelope strictly against the pre-declared `[route.declared_data_id]`
///    allowlist.
pub(crate) fn admit_protected_publish_frame(
    route: &ProtectedRouteConfig,
    expected_uuid: UUID,
    expected_stamp: SequenceStamp,
    metadata: &[u8],
    payload: &[u8],
) -> Result<AdmittedProtectedFrame, ProtectedAdmissionError> {
    let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(metadata, &mut decoded_attrs)
        .map_err(ProtectedAdmissionError::MetadataDecode)?;
    let attrs_ref = decoded_attrs.as_attributes_ref();
    attrs_ref
        .validate(true)
        .map_err(|err| ProtectedAdmissionError::InvalidAttributes(format!("{err:?}")))?;

    if attrs_ref.kind != Some(route.expected_kind) {
        return Err(ProtectedAdmissionError::WrongMessageKind(attrs_ref.kind));
    }
    if attrs_ref.id != Some(expected_uuid) {
        return Err(ProtectedAdmissionError::UuidMismatch);
    }
    let Some(source_uri) = attrs_ref.source else {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    };
    if source_uri != &route.declared_source {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    }

    // Refuse unprotected or mismatched encoding selectors strictly BEFORE E2E
    // framing / CRC-64/XZ verification (`req~wire-e2e-serialized-distinct-encoding-id~1`).
    if attrs_ref.encoding != Some(route.protected_encoding) {
        return Err(ProtectedAdmissionError::UnprotectedEncoding {
            expected: route.protected_encoding,
            observed: attrs_ref.encoding,
        });
    }

    let derived_data_id =
        derive_publish_data_id(source_uri, route.route_resource).map_err(|_| {
            ProtectedAdmissionError::DataIdDerivationMismatch {
                declared: route.declared_data_id,
                derived: None,
            }
        })?;
    if derived_data_id != route.declared_data_id {
        return Err(ProtectedAdmissionError::DataIdDerivationMismatch {
            declared: route.declared_data_id,
            derived: Some(derived_data_id),
        });
    }

    // Bind the declared sender allowlist strictly to the independently configured
    // route (`route.declared_data_id`), never from received untrusted metadata.
    let declared = [route.declared_data_id];
    let verified =
        E2eProfile1::verify_serialized(FrameKind::Topic, derived_data_id, &declared, payload)
            .map_err(|err| ProtectedAdmissionError::E2eVerify(err.to_status_code()))?;
    if verified.stamp() != expected_stamp || verified.data_id() != route.declared_data_id {
        return Err(ProtectedAdmissionError::VerifiedEnvelopeMismatch);
    }

    let envelope = E2eEnvelope::origin(
        OriginKind::Topic,
        route.declared_data_id,
        &declared,
        expected_stamp,
    );
    let mut decoded_status = OwnedStatus::<64>::EMPTY;
    decode_framed(
        &ProtobufStatusCodec::<64>,
        &envelope,
        payload,
        &mut decoded_status,
    )
    .map_err(|code| ProtectedAdmissionError::InnerPayloadDecode(format!("{code:?}")))?;
    if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
        return Err(ProtectedAdmissionError::InnerPayloadDecode(
            "decoded OwnedStatus unexpected".to_owned(),
        ));
    }

    Ok(AdmittedProtectedFrame {
        data_id: route.declared_data_id,
        encoding: route.protected_encoding,
        inner_bytes: verified.payload().to_vec(),
    })
}

pub(crate) fn build_publish_attributes_with_ttl(
    uuid: UUID,
    topic: &UUri,
    encoding: EncodingId,
    ttl_ms: u32,
) -> Result<UAttributes<0, 0>, String> {
    let topic_addr =
        TopicAddress::new(topic).map_err(|err| format!("TopicAddress::new failed: {err:?}"))?;
    let view = UAttributesRef::publish(uuid, topic_addr)
        .map_err(|err| format!("UAttributesRef::publish failed: {err:?}"))?
        .with_priority(UPriority::CS1)
        .with_ttl(ttl_ms)
        .with_encoding(encoding);
    view.validate(true)
        .map_err(|err| format!("UAttributesRef::validate failed: {err:?}"))?;
    let mut owned = UAttributes::<0, 0>::EMPTY;
    owned
        .copy_from_raw_ref(&view)
        .map_err(|err| format!("UAttributes::copy_from_raw_ref failed: {err:?}"))?;
    Ok(owned)
}

fn build_publish_attributes(
    uuid: UUID,
    topic: &UUri,
    encoding: EncodingId,
) -> Result<UAttributes<0, 0>, String> {
    build_publish_attributes_with_ttl(uuid, topic, encoding, PROBE_TTL_MS)
}

pub(crate) fn encode_attributes_wire(attrs: &UAttributes<0, 0>) -> Result<Vec<u8>, String> {
    let mut buf = [0_u8; PROBE_MAX_META];
    let len = encode_framed(
        &ProtobufAttributesCodec::<0, 0>::CURRENT,
        &NoEnvelope,
        attrs,
        &mut buf,
    )
    .map_err(|code| format!("encode_framed(ProtobufAttributesCodec) failed: {code:?}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "encoded attributes slice out of bounds".to_owned())
}

pub(crate) fn build_status_payload(prefix: &str, nonce: u64) -> Result<OwnedStatus<64>, String> {
    let text = format!("{prefix}-{nonce:016x}");
    OwnedStatus::<64>::with_message(UStatusCode::OK, Some(&text))
        .map_err(|code| format!("OwnedStatus::with_message failed: {code:?}"))
}

pub(crate) fn encode_plain_status_wire(prefix: &str, nonce: u64) -> Result<Vec<u8>, String> {
    let status = build_status_payload(prefix, nonce)?;
    let mut buf = [0_u8; PROBE_MAX_PAYLOAD];
    let len = encode_framed(&ProtobufStatusCodec::<64>, &NoEnvelope, &status, &mut buf)
        .map_err(|code| format!("encode_framed(ProtobufStatusCodec) failed: {code:?}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "encoded status slice out of bounds".to_owned())
}

pub(crate) fn e2e_stamp_for_nonce(nonce: u64) -> Result<SequenceStamp, String> {
    let start_ms = 10_000_u64.saturating_add(nonce & 0x00FF_FFFF);
    let entropy = u32::try_from((nonce >> 24) & 0xFFFF_FFFF)
        .map_err(|_| "incarnation entropy conversion failed".to_owned())?;
    let start =
        StartMillis::new(start_ms).map_err(|err| format!("StartMillis::new failed: {err:?}"))?;
    let incarnation = Incarnation::from_start(start, entropy);
    let counter = SequenceCounter::new(PROBE_E2E_SEQ)
        .map_err(|err| format!("SequenceCounter::new failed: {err:?}"))?;
    Ok(SequenceStamp::new(counter, incarnation))
}

pub(crate) fn push_declared_route_args(args: &mut Vec<String>, route: &ProtectedRouteConfig) {
    let authority = String::from_utf8_lossy(route.declared_source.authority_bytes()).into_owned();
    args.extend([
        "--declared-authority".to_owned(),
        authority,
        "--declared-type-id".to_owned(),
        format!("{:04x}", route.declared_source.uentity_type_id()),
        "--declared-instance-id".to_owned(),
        format!("{:04x}", route.declared_source.uentity_instance_id()),
        "--declared-major".to_owned(),
        route.declared_source.uentity_major_version().to_string(),
        "--declared-resource".to_owned(),
        format!("{:04x}", route.route_resource),
        "--protected-encoding".to_owned(),
        format!("{:04x}", route.protected_encoding.0),
        "--declared-data-id".to_owned(),
        format!("{:08x}", route.declared_data_id.raw),
    ]);
}

pub(crate) fn parse_declared_route_config(args: &[String]) -> Result<ProtectedRouteConfig, String> {
    let authority =
        parse_opt_flag_value(args, "--declared-authority")?.map_or(PROBE_AUTHORITY, str::as_bytes);
    let type_id = parse_opt_u16_hex_flag(args, "--declared-type-id")?.unwrap_or(PROBE_TYPE_ID);
    let instance_id =
        parse_opt_u16_hex_flag(args, "--declared-instance-id")?.unwrap_or(PROBE_INSTANCE_ID);
    let major = parse_opt_u8_dec_flag(args, "--declared-major")?.unwrap_or(PROBE_MAJOR_VERSION);
    let resource =
        parse_opt_u16_hex_flag(args, "--declared-resource")?.unwrap_or(PROBE_TOPIC_RESOURCE);
    let protected_encoding = EncodingId(
        parse_opt_u16_hex_flag(args, "--protected-encoding")?
            .unwrap_or(PROTOBUF_E2E_PROFILE1_ENCODING.0),
    );
    let declared_source = build_topic_uri(authority, type_id, instance_id, major, resource)?;
    let route = ProtectedRouteConfig::for_publish_topic(declared_source, protected_encoding)?;
    if let Some(expected_data_id) = parse_opt_u32_hex_flag(args, "--declared-data-id")?
        && route.declared_data_id.raw != expected_data_id
    {
        return Err(format!(
            "configured --declared-data-id 0x{expected_data_id:08x} disagrees with derived route DataId 0x{:08x}",
            route.declared_data_id.raw
        ));
    }
    Ok(route)
}

pub(crate) fn parse_pub_source_and_encoding(
    args: &[String],
    default_encoding: EncodingId,
) -> Result<(UUri, EncodingId), String> {
    let authority =
        parse_opt_flag_value(args, "--source-authority")?.map_or(PROBE_AUTHORITY, str::as_bytes);
    let type_id = parse_opt_u16_hex_flag(args, "--source-type-id")?.unwrap_or(PROBE_TYPE_ID);
    let instance_id =
        parse_opt_u16_hex_flag(args, "--source-instance-id")?.unwrap_or(PROBE_INSTANCE_ID);
    let major = parse_opt_u8_dec_flag(args, "--source-major")?.unwrap_or(PROBE_MAJOR_VERSION);
    let resource =
        parse_opt_u16_hex_flag(args, "--source-resource")?.unwrap_or(PROBE_TOPIC_RESOURCE);
    let encoding =
        EncodingId(parse_opt_u16_hex_flag(args, "--encoding-id")?.unwrap_or(default_encoding.0));
    let source = build_topic_uri(authority, type_id, instance_id, major, resource)?;
    Ok((source, encoding))
}

pub(crate) fn parse_uuid_flags(args: &[String]) -> Result<UUID, String> {
    Ok(UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    ))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_publisher_shm_data_file(pub_id: u128) -> Result<PathBuf, String> {
    let suffix = format!("_{pub_id}.data");
    let entries = fs::read_dir("/dev/shm").map_err(|err| format!("read_dir(/dev/shm): {err}"))?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(&suffix)
        {
            return Ok(entry.path());
        }
    }
    Err(format!(
        "publisher data segment ending with '{suffix}' not found in /dev/shm"
    ))
}

fn make_nonzero_abort_canary(
    nonce: u64,
) -> (
    [u8; ABORT_META_LEN],
    [u8; ABORT_PAYLOAD_LEN],
    [u8; ABORT_CANARY_LEN],
) {
    let seed = u8::try_from(nonce & 0x7F).unwrap_or(1) | 0x01;
    let mut meta = [0_u8; ABORT_META_LEN];
    for (idx, byte) in meta.iter_mut().enumerate() {
        let raw = u8::try_from(idx.wrapping_mul(7).wrapping_add(0x29) & 0xFF).unwrap_or(1);
        *byte = (raw ^ seed) | 0x01;
    }
    let mut payload = [0_u8; ABORT_PAYLOAD_LEN];
    for (idx, byte) in payload.iter_mut().enumerate() {
        let tag = if idx < 32 { 0x53_u8 } else { 0xA9_u8 };
        let raw =
            u8::try_from(idx.wrapping_mul(11).wrapping_add(usize::from(tag)) & 0xFF).unwrap_or(1);
        *byte = (raw ^ seed) | 0x01;
    }
    let mut combined = [0_u8; ABORT_CANARY_LEN];
    if let Some((m, p)) = combined.split_at_mut_checked(ABORT_META_LEN) {
        m.copy_from_slice(&meta);
        p.copy_from_slice(&payload);
    }
    (meta, payload, combined)
}

pub(crate) fn prepare_shm_subdir(
    tmp: &PrivateTempDir,
    name: &str,
) -> Result<(String, PathBuf), String> {
    let shm_dir = tmp.path().join("shm").join(name);
    let sync_dir = tmp.path().join("sync").join(name);
    fs::create_dir_all(&shm_dir).map_err(|err| format!("create shm dir failed: {err}"))?;
    fs::create_dir_all(&sync_dir).map_err(|err| format!("create sync dir failed: {err}"))?;
    let shm_str = shm_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 temp shm directory path".to_owned())?
        .to_owned();
    Ok((shm_str, sync_dir))
}

fn build_standard_pair_args(
    shm_root: &str,
    service: &str,
    sync_dir: &Path,
    uuid: UUID,
    pub_nonce: u64,
) -> (Vec<String>, Vec<String>) {
    let ready = sync_dir.join("sub.ready").display().to_string();
    let done = sync_dir.join("sub.done").display().to_string();
    let uuid_msb = format!("{:016x}", uuid.msb());
    let uuid_lsb = format!("{:016x}", uuid.lsb());
    let timeout = WORKER_TIMEOUT_MS.to_string();

    let sub_args = vec![
        "--root".to_owned(),
        shm_root.to_owned(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        ready.clone(),
        "--done-file".to_owned(),
        done.clone(),
        "--uuid-msb".to_owned(),
        uuid_msb.clone(),
        "--uuid-lsb".to_owned(),
        uuid_lsb.clone(),
        "--timeout-ms".to_owned(),
        timeout.clone(),
    ];
    let pub_args = vec![
        "--root".to_owned(),
        shm_root.to_owned(),
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        ready,
        "--wait-done".to_owned(),
        done,
        "--nonce".to_owned(),
        format!("{pub_nonce:016x}"),
        "--uuid-msb".to_owned(),
        uuid_msb,
        "--uuid-lsb".to_owned(),
        uuid_lsb,
        "--timeout-ms".to_owned(),
        timeout,
    ];
    (sub_args, pub_args)
}

fn run_plain_subcase(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
) -> Result<SubcaseObservation, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "plain")?;
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/plain";
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let expected_payload_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-plain", nonce)?;
    let (sub_args, pub_args) = build_standard_pair_args(&shm_root, service, &sync_dir, uuid, nonce);

    let pair = run_verified_worker_pair(
        worker_bin,
        &WorkerPairSpec {
            sub_mode: "plain-sub",
            pub_mode: "plain-pub",
            sub_prefix: "SHM_PROTOBUF_PLAIN_SUB ",
            pub_prefix: "SHM_PROTOBUF_PLAIN_PUB ",
        },
        &sub_args,
        &pub_args,
    )?;
    if require_kv(&pair.pub_kv, "delivered")? != "1" {
        return Err("plain-pub did not deliver to 1 subscriber".to_owned());
    }

    let observed_payload_bytes = decode_hex(require_kv(&pair.sub_kv, "payload_hex")?)?;
    Ok(SubcaseObservation {
        subcase_id: "iceoryx2_protobuf_plain".to_owned(),
        observed_sent: 1,
        expected_payload_bytes: expected_payload_bytes.clone(),
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{}", pair.sub_pid),
            observed_payload_bytes,
        }],
        declared_hop_copies: vec![HopCopyCount {
            hop_id: "iceoryx2_direct_shm".to_owned(),
            declared_copies: 1,
        }],
        observed_egress_bytes: expected_payload_bytes.len(),
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    })
}

fn run_e2e_subcase(worker_bin: &Path, tmp: &PrivateTempDir) -> Result<SubcaseObservation, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "e2e")?;
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/e2e";
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let expected_inner_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-e2e", nonce)?;
    let (mut sub_args, pub_args) =
        build_standard_pair_args(&shm_root, service, &sync_dir, uuid, nonce);
    sub_args.extend(["--nonce".to_owned(), format!("{nonce:016x}")]);
    push_declared_route_args(&mut sub_args, &route);

    let pair = run_verified_worker_pair(
        worker_bin,
        &WorkerPairSpec {
            sub_mode: "e2e-sub",
            pub_mode: "e2e-pub",
            sub_prefix: "SHM_PROTOBUF_E2E_SUB ",
            pub_prefix: "SHM_PROTOBUF_E2E_PUB ",
        },
        &sub_args,
        &pub_args,
    )?;
    if require_kv(&pair.pub_kv, "delivered")? != "1" {
        return Err("e2e-pub did not deliver to 1 subscriber".to_owned());
    }
    let expected_encoding_hex = format!("{:04x}", route.protected_encoding.0);
    let expected_data_id_hex = format!("{:08x}", route.declared_data_id.raw);
    if require_kv(&pair.pub_kv, "encoding")? != expected_encoding_hex
        || require_kv(&pair.sub_kv, "encoding")? != expected_encoding_hex
        || require_kv(&pair.pub_kv, "data_id")? != expected_data_id_hex
        || require_kv(&pair.sub_kv, "data_id")? != expected_data_id_hex
    {
        return Err(
            "e2e worker protected encoding or declared DataId verification failed".to_owned(),
        );
    }

    let observed_inner_bytes = decode_hex(require_kv(&pair.sub_kv, "inner_hex")?)?;
    Ok(SubcaseObservation {
        subcase_id: "iceoryx2_protobuf_e2e".to_owned(),
        observed_sent: 1,
        expected_payload_bytes: expected_inner_bytes.clone(),
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{}", pair.sub_pid),
            observed_payload_bytes: observed_inner_bytes,
        }],
        declared_hop_copies: vec![HopCopyCount {
            hop_id: "iceoryx2_direct_shm".to_owned(),
            declared_copies: 1,
        }],
        observed_egress_bytes: expected_inner_bytes.len(),
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    })
}

fn run_abort_scrub_fault(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
) -> Result<FaultCheckEvidence, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "abort")?;
    let sub_ready = sync_dir.join("sub.ready").display().to_string();
    let cal_done = sync_dir.join("cal.done").display().to_string();
    let abort_done = sync_dir.join("abort.done").display().to_string();
    let sub_done = sync_dir.join("sub.done").display().to_string();
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/abort";
    let nonce = next_fresh_nonce();

    let sub_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        sub_ready.clone(),
        "--cal-done-file".to_owned(),
        cal_done.clone(),
        "--abort-done-file".to_owned(),
        abort_done.clone(),
        "--done-file".to_owned(),
        sub_done.clone(),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];
    let pub_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        sub_ready,
        "--wait-cal-done".to_owned(),
        cal_done,
        "--abort-done-file".to_owned(),
        abort_done,
        "--wait-done".to_owned(),
        sub_done,
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];

    let pair = run_verified_worker_pair(
        worker_bin,
        &WorkerPairSpec {
            sub_mode: "abort-sub",
            pub_mode: "abort-pub",
            sub_prefix: "SHM_PROTOBUF_ABORT_SUB ",
            pub_prefix: "SHM_PROTOBUF_ABORT_PUB ",
        },
        &sub_args,
        &pub_args,
    )?;

    let sender_counter_before: u64 = require_kv(&pair.pub_kv, "counter_before")?
        .parse()
        .map_err(|_| "invalid counter_before".to_owned())?;
    let sender_counter_after: u64 = require_kv(&pair.pub_kv, "counter_after")?
        .parse()
        .map_err(|_| "invalid counter_after".to_owned())?;
    let slot_bytes_readback = decode_hex(require_kv(&pair.pub_kv, "readback_hex")?)?;
    let observed_deliveries: u32 = require_kv(&pair.sub_kv, "unexpected_deliveries")?
        .parse()
        .map_err(|_| "invalid unexpected_deliveries".to_owned())?;
    let observed_egress_bytes: usize = require_kv(&pair.sub_kv, "unexpected_egress_bytes")?
        .parse()
        .map_err(|_| "invalid unexpected_egress_bytes".to_owned())?;

    let scrub_confirmed = observed_deliveries == 0
        && observed_egress_bytes == 0
        && !slot_bytes_readback.is_empty()
        && slot_bytes_readback.iter().all(|&b| b == 0)
        && sender_counter_before.checked_add(1) == Some(sender_counter_after);

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::CodecAbortAfterReserve,
        injected_events: 1,
        observed_deliveries,
        observed_egress_bytes,
        observed_refusal_cause: scrub_confirmed.then_some(RefusalCause::CodecAbortScrubbed),
        abort_scrub: Some(AbortScrubEvidence {
            slot_bytes_readback,
            sender_counter_before,
            sender_counter_after,
        }),
        detail: "1-slot SHM codec abort scrubbed in /dev/shm and advanced sender counter"
            .to_owned(),
    })
}

fn run_bitflip_fault(
    worker_bin: &Path,
    tmp: &PrivateTempDir,
) -> Result<FaultCheckEvidence, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "bitflip")?;
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/bitflip";
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let (mut sub_args, pub_args) =
        build_standard_pair_args(&shm_root, service, &sync_dir, uuid, nonce);
    sub_args.extend(["--nonce".to_owned(), format!("{nonce:016x}")]);
    push_declared_route_args(&mut sub_args, &route);

    let pair = run_verified_worker_pair(
        worker_bin,
        &WorkerPairSpec {
            sub_mode: "bitflip-sub",
            pub_mode: "bitflip-pub",
            sub_prefix: "SHM_PROTOBUF_BITFLIP_SUB ",
            pub_prefix: "SHM_PROTOBUF_BITFLIP_PUB ",
        },
        &sub_args,
        &pub_args,
    )?;

    let expected_encoding_hex = format!("{:04x}", route.protected_encoding.0);
    if require_kv(&pair.pub_kv, "encoding")? != expected_encoding_hex {
        return Err("bitflip-pub protected encoding verification failed".to_owned());
    }

    let observed_deliveries: u32 = require_kv(&pair.sub_kv, "delivered")?
        .parse()
        .map_err(|_| "invalid bitflip delivered count".to_owned())?;
    let observed_egress_bytes: usize = require_kv(&pair.sub_kv, "rx_bytes")?
        .parse()
        .map_err(|_| "invalid bitflip rx_bytes".to_owned())?;
    let refusal = require_kv(&pair.sub_kv, "refusal")?;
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
        detail: format!("E2E Profile 1 1-bit flip receiver refusal={refusal}"),
    })
}

pub(crate) fn failed_subcase(subcase_id: &str) -> SubcaseObservation {
    SubcaseObservation {
        subcase_id: subcase_id.to_owned(),
        observed_sent: 1,
        expected_payload_bytes: Vec::new(),
        deliveries: Vec::new(),
        declared_hop_copies: Vec::new(),
        observed_egress_bytes: 0,
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    }
}

pub(crate) fn failed_fault(fault: FaultInjectionKind, err: String) -> FaultCheckEvidence {
    FaultCheckEvidence {
        fault,
        injected_events: 1,
        observed_deliveries: 0,
        observed_egress_bytes: 0,
        observed_refusal_cause: None,
        abort_scrub: None,
        detail: err.replace('!', ""),
    }
}

/// Executes the live two-process (`TwoProc`) `M03` compatibility probe by
/// spawning child `up-tck-matrix` worker processes across a private isolated
/// shared-memory root under `std::env::temp_dir()`.
///
/// Never panics on I/O, spawn, timeout, or verification errors; instead returns
/// observed failure evidence so the evaluator scores `M03` fail-closed.
#[must_use]
pub fn run_iceoryx2_protobuf_probe(spec: &MatrixRowSpec) -> ProbeOutcome {
    match resolve_self_matrix_binary() {
        Ok(worker_bin) => run_iceoryx2_protobuf_probe_with_worker_bin(spec, &worker_bin),
        Err(_err) => ProbeOutcome::Executed(ProbeEvidence {
            subcases: Vec::new(),
            planted_fault_checks: Vec::new(),
            executed_tools: Vec::new(),
        }),
    }
}

/// Executes the live two-process (`TwoProc`) `M03` compatibility probe using
/// an explicit `up-tck-matrix` worker executable path.
#[must_use]
pub fn run_iceoryx2_protobuf_probe_with_worker_bin(
    spec: &MatrixRowSpec,
    worker_bin: &Path,
) -> ProbeOutcome {
    if spec.id != "M03" {
        return ProbeOutcome::NotRun {
            reason: spec.unwired_not_run_reason.to_owned(),
        };
    }

    let tmp = match PrivateTempDir::new("iceoryx2-protobuf") {
        Ok(dir) => dir,
        Err(_err) => {
            return ProbeOutcome::Executed(ProbeEvidence {
                subcases: Vec::new(),
                planted_fault_checks: Vec::new(),
                executed_tools: Vec::new(),
            });
        }
    };

    let plain_obs = run_plain_subcase(worker_bin, &tmp)
        .unwrap_or_else(|_| failed_subcase("iceoryx2_protobuf_plain"));
    let e2e_obs = run_e2e_subcase(worker_bin, &tmp)
        .unwrap_or_else(|_| failed_subcase("iceoryx2_protobuf_e2e"));
    let abort_fault = run_abort_scrub_fault(worker_bin, &tmp)
        .unwrap_or_else(|err| failed_fault(FaultInjectionKind::CodecAbortAfterReserve, err));
    let bitflip_fault = run_bitflip_fault(worker_bin, &tmp)
        .unwrap_or_else(|err| failed_fault(FaultInjectionKind::BitFlip, err));

    ProbeOutcome::Executed(ProbeEvidence {
        subcases: vec![plain_obs, e2e_obs],
        planted_fault_checks: vec![abort_fault, bitflip_fault],
        executed_tools: vec![VerificationTool::TwoProc],
    })
}

/// Internal child-process worker dispatcher invoked via
/// `up-tck-matrix --internal-shm-protobuf-worker <mode> ...`.
///
/// # Errors
///
/// Returns a plain-text error description on invalid flags, transport failure,
/// codec failure, or timeout.
pub fn run_internal_shm_protobuf_worker(mode: &str, args: &[String]) -> Result<(), String> {
    match mode {
        "plain-pub" => worker_plain_pub(args),
        "plain-sub" => worker_plain_sub(args),
        "e2e-pub" => worker_e2e_pub(args),
        "e2e-sub" => worker_e2e_sub(args),
        "abort-pub" => worker_abort_pub(args),
        "abort-sub" => worker_abort_sub(args),
        "bitflip-pub" => worker_bitflip_pub(args),
        "bitflip-sub" => worker_bitflip_sub(args),
        other => Err(format!("unknown shm-protobuf worker mode '{other}'")),
    }
}

pub(crate) struct SealedE2eWireFrame {
    pub(crate) meta_bytes: Vec<u8>,
    pub(crate) framed_payload: Vec<u8>,
    pub(crate) data_id: DataId,
    pub(crate) encoding: EncodingId,
    pub(crate) stamp: SequenceStamp,
}

pub(crate) fn build_e2e_wire_frame_with_ttl(
    args: &[String],
    uuid: UUID,
    nonce: u64,
    ttl_ms: u32,
    status_prefix: &str,
    label: &str,
) -> Result<SealedE2eWireFrame, String> {
    let (source_topic, encoding) =
        parse_pub_source_and_encoding(args, PROTOBUF_E2E_PROFILE1_ENCODING)?;
    let attrs = build_publish_attributes_with_ttl(uuid, &source_topic, encoding, ttl_ms)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let data_id = derive_publish_data_id(&source_topic, source_topic.resource_id())?;
    let declared = [data_id];
    let stamp = e2e_stamp_for_nonce(nonce)?;
    let envelope = E2eEnvelope::origin(OriginKind::Topic, data_id, &declared, stamp);
    let status = build_status_payload(status_prefix, nonce)?;

    let mut framed = [0_u8; PROBE_MAX_PAYLOAD];
    let framed_len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
        .map_err(|code| format!("{label} encode_framed failed: {code:?}"))?;
    let framed_payload = framed
        .get(..framed_len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("{label} framed slice bounds"))?;

    Ok(SealedE2eWireFrame {
        meta_bytes,
        framed_payload,
        data_id,
        encoding,
        stamp,
    })
}

fn build_e2e_wire_frame(
    args: &[String],
    uuid: UUID,
    nonce: u64,
    status_prefix: &str,
    label: &str,
) -> Result<SealedE2eWireFrame, String> {
    build_e2e_wire_frame_with_ttl(args, uuid, nonce, PROBE_TTL_MS, status_prefix, label)
}

fn worker_plain_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let wait_ready = Path::new(parse_flag_value(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag_value(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let _ = wait_for_ready_file(wait_ready, timeout)?;

    let cfg = default_shm_config(service, root);
    let topic = probe_topic_uri()?;
    let attrs = build_publish_attributes(uuid, &topic, PROTOBUF_ENCODING)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let payload_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-plain", nonce)?;
    let (publisher, delivered, seq) =
        publish_loaned_v0_frame(&cfg, &meta_bytes, &payload_bytes, "plain-pub")?;

    println!(
        "SHM_PROTOBUF_PLAIN_PUB pid={} delivered={delivered} seq={seq} meta_len={} payload_len={}",
        std::process::id(),
        meta_bytes.len(),
        payload_bytes.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_ready_file(wait_done, timeout)?;
    drop(publisher);
    Ok(())
}

fn worker_plain_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let ready_file = Path::new(parse_flag_value(args, "--ready-file")?);
    let done_file = Path::new(parse_flag_value(args, "--done-file")?);
    let expected_uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let cfg = default_shm_config(service, root);
    let subscriber =
        Iceoryx2ShmSubscriber::open_or_create(&cfg).map_err(|err| format!("sub open: {err}"))?;

    let pid = std::process::id();
    write_ready_file_atomic(ready_file, &format!("pid={pid}\n"))?;

    let frame = receive_v0_sample(&subscriber, timeout, "plain-sub")?;

    let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(&frame.metadata, &mut decoded_attrs)
        .map_err(|code| format!("plain-sub ProtobufAttributesCodec decode failed: {code:?}"))?;
    let attrs_ref = decoded_attrs.as_attributes_ref();
    attrs_ref
        .validate(true)
        .map_err(|err| format!("plain-sub decoded attributes invalid: {err:?}"))?;
    let expected_topic = probe_topic_uri()?;
    if attrs_ref.kind != Some(UMessageType::Publish)
        || attrs_ref.id != Some(expected_uuid)
        || attrs_ref.source != Some(&expected_topic)
        || attrs_ref.encoding != Some(PROTOBUF_ENCODING)
    {
        return Err("plain-sub decoded UAttributes mismatch".to_owned());
    }

    let mut decoded_status = OwnedStatus::<64>::EMPTY;
    decode_framed(
        &ProtobufStatusCodec::<64>,
        &NoEnvelope,
        &frame.payload,
        &mut decoded_status,
    )
    .map_err(|code| format!("plain-sub ProtobufStatusCodec decode failed: {code:?}"))?;
    if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
        return Err("plain-sub decoded OwnedStatus unexpected".to_owned());
    }

    println!(
        "SHM_PROTOBUF_PLAIN_SUB pid={pid} meta_len={} payload_len={} payload_hex={}",
        frame.metadata_len,
        frame.payload.len(),
        encode_hex(&frame.payload),
    );
    let _ = std::io::stdout().flush();

    write_ready_file_atomic(done_file, &format!("pid={pid}\n"))?;
    Ok(())
}

fn worker_e2e_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let wait_ready = Path::new(parse_flag_value(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag_value(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let _ = wait_for_ready_file(wait_ready, timeout)?;

    let cfg = default_shm_config(service, root);
    let sealed =
        build_e2e_wire_frame(args, uuid, nonce, "up-tck-iceoryx2-protobuf-e2e", "e2e-pub")?;
    let (publisher, delivered, _seq) =
        publish_loaned_v0_frame(&cfg, &sealed.meta_bytes, &sealed.framed_payload, "e2e-pub")?;

    println!(
        "SHM_PROTOBUF_E2E_PUB pid={} delivered={delivered} data_id={:08x} encoding={:04x} seq={} meta_len={} e2e_len={}",
        std::process::id(),
        sealed.data_id.raw,
        sealed.encoding.0,
        sealed.stamp.counter.get(),
        sealed.meta_bytes.len(),
        sealed.framed_payload.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_ready_file(wait_done, timeout)?;
    drop(publisher);
    Ok(())
}

fn worker_e2e_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let ready_file = Path::new(parse_flag_value(args, "--ready-file")?);
    let done_file = Path::new(parse_flag_value(args, "--done-file")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let expected_uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);
    // Bind route identity strictly from independently configured route parameters
    // before receiving any untrusted SHM sample.
    let route = parse_declared_route_config(args)?;

    let cfg = default_shm_config(service, root);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("e2e-sub open: {err}"))?;

    let pid = std::process::id();
    write_ready_file_atomic(ready_file, &format!("pid={pid}\n"))?;

    let frame = match receive_v0_sample(&subscriber, timeout, "e2e-sub") {
        Ok(frame) => frame,
        Err(err) => {
            let _ = write_ready_file_atomic(done_file, &format!("pid={pid}\n"));
            return Err(err);
        }
    };

    let expected_stamp = e2e_stamp_for_nonce(nonce)?;
    match admit_protected_publish_frame(
        &route,
        expected_uuid,
        expected_stamp,
        &frame.metadata,
        &frame.payload,
    ) {
        Ok(admitted) => {
            println!(
                "SHM_PROTOBUF_E2E_SUB pid={pid} data_id={:08x} encoding={:04x} seq={} inner_len={} inner_hex={}",
                admitted.data_id.raw,
                admitted.encoding.0,
                expected_stamp.counter.get(),
                admitted.inner_bytes.len(),
                encode_hex(&admitted.inner_bytes),
            );
            let _ = std::io::stdout().flush();
            write_ready_file_atomic(done_file, &format!("pid={pid}\n"))?;
            Ok(())
        }
        Err(err) => {
            let _ = write_ready_file_atomic(done_file, &format!("pid={pid}\n"));
            Err(format!("e2e-sub admission refused ({}): {err}", err.tag()))
        }
    }
}

fn worker_abort_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let wait_ready = Path::new(parse_flag_value(args, "--wait-ready")?);
    let wait_cal_done = Path::new(parse_flag_value(args, "--wait-cal-done")?);
    let abort_done_file = Path::new(parse_flag_value(args, "--abort-done-file")?);
    let wait_done = Path::new(parse_flag_value(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let _ = wait_for_ready_file(wait_ready, timeout)?;

    let cfg = default_shm_config(service, root)
        .with_max_loaned_samples(1)
        .with_subscriber_max_buffer_size(1)
        .with_subscriber_max_borrowed_samples(1);
    let mut publisher = Iceoryx2ShmPublisher::open_or_create(&cfg)
        .map_err(|err| format!("abort-pub open: {err}"))?;
    publisher
        .update_connections()
        .map_err(|err| format!("abort-pub update_connections: {err}"))?;

    // Calibration send so subscriber reports the exact 128-bit origin_publisher_id
    // and proves live cross-PID delivery before the codec abort fault.
    let cal_topic = probe_topic_uri()?;
    let cal_attrs =
        build_publish_attributes(fresh_uuid_v7(nonce ^ 0xCAFE), &cal_topic, PROTOBUF_ENCODING)?;
    let cal_meta = encode_attributes_wire(&cal_attrs)?;
    let cal_payload = encode_plain_status_wire("up-tck-iceoryx2-protobuf-cal", nonce)?;
    let cal_receipt = publisher
        .publish(&cal_meta, &cal_payload)
        .map_err(|err| format!("abort-pub calibration publish: {err}"))?;
    if cal_receipt.delivered_subscribers != 1 {
        return Err("abort-pub calibration did not deliver to 1 subscriber".to_owned());
    }

    let cal_marker = wait_for_ready_file(wait_cal_done, timeout)?;
    let pub_id: u128 = cal_marker
        .lines()
        .find_map(|line| line.strip_prefix("pub_id="))
        .ok_or_else(|| "cal.done missing pub_id=".to_owned())?
        .trim()
        .parse()
        .map_err(|err| format!("invalid pub_id in cal.done: {err}"))?;

    let shm_path = find_publisher_shm_data_file(pub_id)?;
    let (canary_meta, canary_payload, full_canary) = make_nonzero_abort_canary(nonce);

    let sender_counter_before = publisher.next_frame_seq();
    let canary_offset: usize;
    {
        let deadline = Instant::now() + timeout;
        let mut unsent = loop {
            let _ = publisher.update_connections();
            match publisher.loan_frame(ABORT_META_LEN, ABORT_PAYLOAD_LEN) {
                Ok(loan) => break loan,
                Err(TransportError::LoanFailed) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(err) => return Err(format!("abort-pub loan_frame failed: {err}")),
            }
        };

        unsent.metadata_mut().copy_from_slice(&canary_meta);
        unsent.payload_mut().copy_from_slice(&canary_payload);

        // Verify the non-zero canary is genuinely visible in `/dev/shm` BEFORE abort drop.
        let shm_before =
            fs::read(&shm_path).map_err(|err| format!("read shm before drop: {err}"))?;
        canary_offset = find_subslice(&shm_before, &full_canary)
            .ok_or_else(|| "canary not visible in /dev/shm before abort drop".to_owned())?;

        // Trigger a real codec error after slot reservation and abort without calling `send()`.
        let mut undersized = [0_u8; 4];
        let codec_res =
            ProtobufAttributesCodec::<0, 0>::CURRENT.encode(&cal_attrs, &mut undersized);
        if codec_res.is_ok() {
            return Err("expected codec error on undersized buffer during abort fault".to_owned());
        }
        // `unsent` drops here without `send()`, invoking `LoanedFrame::drop` volatile scrub.
    }

    let sender_counter_after = publisher.next_frame_seq();

    // Read back the exact `/dev/shm` slot slice IMMEDIATELY after drop, BEFORE any subsequent loan.
    let shm_after = fs::read(&shm_path).map_err(|err| format!("read shm after drop: {err}"))?;
    let slot_bytes_readback = shm_after
        .get(canary_offset..canary_offset.saturating_add(ABORT_CANARY_LEN))
        .ok_or_else(|| "canary_offset out of range after abort drop".to_owned())?
        .to_vec();

    let pid = std::process::id();
    write_ready_file_atomic(abort_done_file, &format!("pid={pid}\n"))?;
    let _ = wait_for_ready_file(wait_done, timeout)?;

    println!(
        "SHM_PROTOBUF_ABORT_PUB pid={pid} pub_id={pub_id} counter_before={sender_counter_before} counter_after={sender_counter_after} readback_hex={}",
        encode_hex(&slot_bytes_readback),
    );
    let _ = std::io::stdout().flush();
    Ok(())
}

fn worker_abort_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let ready_file = Path::new(parse_flag_value(args, "--ready-file")?);
    let cal_done_file = Path::new(parse_flag_value(args, "--cal-done-file")?);
    let abort_done_file = Path::new(parse_flag_value(args, "--abort-done-file")?);
    let done_file = Path::new(parse_flag_value(args, "--done-file")?);
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let cfg = default_shm_config(service, root)
        .with_max_loaned_samples(1)
        .with_subscriber_max_buffer_size(1)
        .with_subscriber_max_borrowed_samples(1);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("abort-sub open: {err}"))?;

    let pid = std::process::id();
    write_ready_file_atomic(ready_file, &format!("pid={pid}\n"))?;

    // Receive and drop the calibration frame so the 1-slot pool returns to idle.
    let deadline = Instant::now() + timeout;
    let pub_id = loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => {
                let id = sample.origin_publisher_id();
                drop(sample);
                break id;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err("abort-sub timed out waiting for calibration sample".to_owned());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("abort-sub calibration receive failed: {err}")),
        }
    };

    write_ready_file_atomic(cal_done_file, &format!("pub_id={pub_id}\n"))?;
    let _ = wait_for_ready_file(abort_done_file, timeout)?;

    let mut unexpected_deliveries = 0_u32;
    let mut unexpected_egress_bytes = 0_usize;
    for _ in 0..10_usize {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => {
                unexpected_deliveries = unexpected_deliveries.saturating_add(1);
                unexpected_egress_bytes =
                    unexpected_egress_bytes.saturating_add(sample.frame_bytes().len());
            }
            Ok(None) => thread::sleep(Duration::from_millis(2)),
            Err(err) => return Err(format!("abort-sub post-abort receive error: {err}")),
        }
    }

    println!(
        "SHM_PROTOBUF_ABORT_SUB pid={pid} pub_id={pub_id} unexpected_deliveries={unexpected_deliveries} unexpected_egress_bytes={unexpected_egress_bytes}"
    );
    let _ = std::io::stdout().flush();

    write_ready_file_atomic(done_file, &format!("pid={pid}\n"))?;
    Ok(())
}

fn worker_bitflip_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let wait_ready = Path::new(parse_flag_value(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag_value(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);

    let _ = wait_for_ready_file(wait_ready, timeout)?;

    let cfg = default_shm_config(service, root);
    let mut sealed = build_e2e_wire_frame(
        args,
        uuid,
        nonce,
        "up-tck-iceoryx2-protobuf-flip",
        "bitflip-pub",
    )?;

    // Planted 1-bit flip inside the E2E-covered Protobuf payload bytes.
    let flip_offset = FrameKind::Topic.header_size();
    let target = sealed
        .framed_payload
        .get_mut(flip_offset)
        .ok_or_else(|| "bitflip offset out of bounds".to_owned())?;
    *target ^= 0x01;

    let (publisher, delivered, _seq) = publish_loaned_v0_frame(
        &cfg,
        &sealed.meta_bytes,
        &sealed.framed_payload,
        "bitflip-pub",
    )?;

    println!(
        "SHM_PROTOBUF_BITFLIP_PUB pid={} delivered={delivered} encoding={:04x} flipped_offset={flip_offset} frame_len={}",
        std::process::id(),
        sealed.encoding.0,
        sealed.framed_payload.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_ready_file(wait_done, timeout)?;
    drop(publisher);
    Ok(())
}

fn worker_bitflip_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag_value(args, "--root")?;
    let service = parse_flag_value(args, "--service")?;
    let ready_file = Path::new(parse_flag_value(args, "--ready-file")?);
    let done_file = Path::new(parse_flag_value(args, "--done-file")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let expected_uuid = parse_uuid_flags(args)?;
    let timeout =
        Duration::from_millis(parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?);
    // Bind route identity strictly from independently configured route parameters
    // before receiving any untrusted SHM sample.
    let route = parse_declared_route_config(args)?;

    let cfg = default_shm_config(service, root);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("bitflip-sub open: {err}"))?;

    let pid = std::process::id();
    write_ready_file_atomic(ready_file, &format!("pid={pid}\n"))?;

    let frame = match receive_v0_sample(&subscriber, timeout, "bitflip-sub") {
        Ok(frame) => frame,
        Err(err) => {
            let _ = write_ready_file_atomic(done_file, &format!("pid={pid}\n"));
            return Err(err);
        }
    };

    let expected_stamp = e2e_stamp_for_nonce(nonce)?;
    let rx_bytes = frame.payload.len();
    let admission = admit_protected_publish_frame(
        &route,
        expected_uuid,
        expected_stamp,
        &frame.metadata,
        &frame.payload,
    );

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
        "SHM_PROTOBUF_BITFLIP_SUB pid={pid} delivered={delivered} refusal={refusal} rx_bytes={rx_bytes}"
    );
    let _ = std::io::stdout().flush();

    write_ready_file_atomic(done_file, &format!("pid={pid}\n"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::ReplyAddress;

    fn seal_publish_frame(
        source: &UUri,
        encoding: EncodingId,
        seal_data_id: DataId,
        uuid: UUID,
        nonce: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let attrs = build_publish_attributes(uuid, source, encoding).expect("publish attrs");
        let meta = encode_attributes_wire(&attrs).expect("encode attrs");
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");
        let declared = [seal_data_id];
        let envelope = E2eEnvelope::origin(OriginKind::Topic, seal_data_id, &declared, stamp);
        let status = build_status_payload("up-tck-unit-e2e", nonce).expect("status");
        let mut framed = [0_u8; PROBE_MAX_PAYLOAD];
        let len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
            .expect("encode_framed");
        (meta, framed[..len].to_vec())
    }

    #[test]
    fn protected_route_config_enforces_private_use_distinct_encoding_and_codec_roundtrip() {
        let topic = probe_topic_uri().expect("probe topic");

        // Plain Protobuf encoding (2), contract (0), and reserved IDs must be rejected for protected routes.
        for rejected in [
            PROTOBUF_ENCODING,
            EncodingId::CONTRACT,
            EncodingId(0xE000),
            EncodingId(0xFFFF),
        ] {
            assert!(
                ProtectedRouteConfig::for_publish_topic(topic.clone(), rejected).is_err(),
                "protected route must reject encoding 0x{:04x}",
                rejected.0
            );
        }

        // Distinct deployment-assigned private-use ID (0xF102) is accepted and round-trips losslessly.
        let route = probe_protected_route().expect("valid protected route");
        assert_eq!(route.protected_encoding, PROTOBUF_E2E_PROFILE1_ENCODING);
        assert_ne!(route.protected_encoding, PROTOBUF_ENCODING);
        assert_eq!(route.protected_encoding.class(), EncodingClass::PrivateUse);

        let uuid = fresh_uuid_v7(0x101);
        let attrs = build_publish_attributes(uuid, &topic, PROTOBUF_E2E_PROFILE1_ENCODING)
            .expect("attrs with 0xF102");
        let wire = encode_attributes_wire(&attrs).expect("encode 0xF102 attrs");
        let mut decoded = UAttributes::<0, 0>::EMPTY;
        ProtobufAttributesCodec::<0, 0>::CURRENT
            .decode_into(&wire, &mut decoded)
            .expect("decode 0xF102 attrs");
        assert_eq!(
            decoded.as_attributes_ref().encoding,
            Some(PROTOBUF_E2E_PROFILE1_ENCODING)
        );
    }

    #[test]
    fn retagged_plain_encoding_frame_is_rejected_before_crc_verification() {
        let route = probe_protected_route().expect("route");
        let nonce = 0x0022_3344_u64;
        let uuid = fresh_uuid_v7(nonce);
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");

        // 1. Validly sealed E2E frame with correct source and DataId, retagged with plain encoding 2.
        let (retagged_meta, valid_e2e_payload) = seal_publish_frame(
            &route.declared_source,
            PROTOBUF_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        let err_valid =
            admit_protected_publish_frame(&route, uuid, stamp, &retagged_meta, &valid_e2e_payload)
                .expect_err("retagged plain-encoding frame must be rejected");
        assert_eq!(
            err_valid,
            ProtectedAdmissionError::UnprotectedEncoding {
                expected: PROTOBUF_E2E_PROFILE1_ENCODING,
                observed: Some(PROTOBUF_ENCODING),
            }
        );

        // 2. Corrupt (1-bit flipped) E2E payload ALSO retagged with plain encoding 2:
        //    must still fail with UnprotectedEncoding (never E2eVerify(DATA_LOSS)),
        //    proving selector refusal executes strictly before CRC verification.
        let mut corrupt_payload = valid_e2e_payload.clone();
        corrupt_payload[FrameKind::Topic.header_size()] ^= 0x01;
        let err_corrupt_retagged =
            admit_protected_publish_frame(&route, uuid, stamp, &retagged_meta, &corrupt_payload)
                .expect_err("retagged corrupt frame must fail on selector before CRC");
        assert_eq!(
            err_corrupt_retagged,
            ProtectedAdmissionError::UnprotectedEncoding {
                expected: PROTOBUF_E2E_PROFILE1_ENCODING,
                observed: Some(PROTOBUF_ENCODING),
            }
        );

        // 3. Same 1-bit corruption on a correctly tagged protected (0xF102) frame yields DATA_LOSS.
        let (protected_meta, _) = seal_publish_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        let err_bitflip =
            admit_protected_publish_frame(&route, uuid, stamp, &protected_meta, &corrupt_payload)
                .expect_err("correctly tagged 1-bit flip must fail with DATA_LOSS");
        assert_eq!(
            err_bitflip,
            ProtectedAdmissionError::E2eVerify(UStatusCode::DATA_LOSS)
        );

        // 4. Clean protected (0xF102) frame from the declared source is admitted.
        let ok =
            admit_protected_publish_frame(&route, uuid, stamp, &protected_meta, &valid_e2e_payload)
                .expect("valid protected frame must be admitted");
        assert_eq!(ok.encoding, PROTOBUF_E2E_PROFILE1_ENCODING);
        assert_eq!(ok.data_id, route.declared_data_id);
        assert!(!ok.inner_bytes.is_empty());
    }

    #[test]
    fn validly_sealed_off_topic_and_different_authority_senders_are_rejected() {
        let route = probe_protected_route().expect("route");
        let nonce = 0x0055_6677_u64;
        let uuid = fresh_uuid_v7(nonce);
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");

        // 1. Different authority sealing with its own self-consistent DataId, same UUID, valid stamp & CRC.
        let other_auth_source = build_topic_uri(
            b"veh.offtopic",
            PROBE_TYPE_ID,
            PROBE_INSTANCE_ID,
            PROBE_MAJOR_VERSION,
            PROBE_TOPIC_RESOURCE,
        )
        .expect("other authority UUri");
        let other_auth_data_id =
            derive_publish_data_id(&other_auth_source, other_auth_source.resource_id())
                .expect("other authority DataId");
        assert_ne!(other_auth_data_id, route.declared_data_id);

        let (other_meta, other_payload) = seal_publish_frame(
            &other_auth_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_auth_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame(&route, uuid, stamp, &other_meta, &other_payload),
            Err(ProtectedAdmissionError::UndeclaredSource)
        );

        // 2. Same authority but different topic resource sealing with its own matching DataId.
        let other_res_source = build_topic_uri(
            PROBE_AUTHORITY,
            PROBE_TYPE_ID,
            PROBE_INSTANCE_ID,
            PROBE_MAJOR_VERSION,
            0x8002,
        )
        .expect("other resource UUri");
        let other_res_data_id =
            derive_publish_data_id(&other_res_source, other_res_source.resource_id())
                .expect("other resource DataId");
        let (other_res_meta, other_res_payload) = seal_publish_frame(
            &other_res_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_res_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame(&route, uuid, stamp, &other_res_meta, &other_res_payload),
            Err(ProtectedAdmissionError::UndeclaredSource)
        );

        // 3. Declared source in metadata, but wire E2E DataId sealed for another sender (valid CRC).
        let (spoofed_meta, foreign_sealed_payload) = seal_publish_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_auth_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame(
                &route,
                uuid,
                stamp,
                &spoofed_meta,
                &foreign_sealed_payload,
            ),
            Err(ProtectedAdmissionError::E2eVerify(
                UStatusCode::PERMISSION_DENIED
            ))
        );

        // 4. Non-Publish message kind (Notification) from the same source topic is rejected.
        let sink_uri = build_topic_uri(
            PROBE_AUTHORITY,
            PROBE_TYPE_ID,
            PROBE_INSTANCE_ID,
            PROBE_MAJOR_VERSION,
            0,
        )
        .expect("reply sink UUri");
        let notif_view = UAttributesRef::notification(
            uuid,
            TopicAddress::new(&route.declared_source).expect("topic addr"),
            ReplyAddress::new(&sink_uri).expect("reply addr"),
        )
        .expect("notification attrs")
        .with_encoding(PROTOBUF_E2E_PROFILE1_ENCODING);
        let mut notif_owned = UAttributes::<0, 0>::EMPTY;
        notif_owned
            .copy_from_raw_ref(&notif_view)
            .expect("copy notification");
        let notif_meta = encode_attributes_wire(&notif_owned).expect("encode notification");
        let (_, valid_payload) = seal_publish_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame(&route, uuid, stamp, &notif_meta, &valid_payload),
            Err(ProtectedAdmissionError::WrongMessageKind(Some(
                UMessageType::Notification
            )))
        );
    }
}
