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
use std::env;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use up_core::attributes::EncodingClass;
use up_core::wire::{WireCodec, decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, TopicAddress, UAttributes, UAttributesRef,
    UMessageType, UPriority, UStatusCode, UUID, UUri,
};
use up_transport_iceoryx2::{
    Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, ShmServiceConfig, TransportError,
};
use up_wire_e2e::{
    CanonicalEndpoint, DataId, E2eEnvelope, E2eProfile1, FrameKind, Incarnation, OriginKind,
    SequenceCounter, SequenceStamp, StartMillis,
};
use up_wire_protobuf_core::{OwnedStatus, ProtobufAttributesCodec, ProtobufStatusCodec};

use crate::ipc_smoke::{ExclusiveTempDir, MAX_CHILD_OUTPUT_BYTES, validate_executable_binary};
use crate::model::{
    AbortScrubEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind, HopCopyCount,
    MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalCause, SubcaseObservation, VerificationTool,
};

const PROBE_AUTHORITY: &[u8] = b"veh.tck";
const PROBE_TYPE_ID: u16 = 0x10AB;
const PROBE_INSTANCE_ID: u16 = 1;
const PROBE_MAJOR_VERSION: u8 = 1;
const PROBE_TOPIC_RESOURCE: u16 = 0x8001;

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

const PROBE_MAX_META: usize = 128;
const PROBE_MAX_PAYLOAD: usize = 256;
const ABORT_META_LEN: usize = 32;
const ABORT_PAYLOAD_LEN: usize = 96;
const ABORT_CANARY_LEN: usize = ABORT_META_LEN + ABORT_PAYLOAD_LEN;

const WORKER_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_TIMEOUT_MS: u64 = 8_000;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(5);

static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct BoundedPipeRead {
    bytes: Vec<u8>,
    truncated: bool,
}

fn spawn_bounded_reader<R: Read + Send + 'static>(pipe: R) -> JoinHandle<BoundedPipeRead> {
    thread::spawn(move || {
        let cap_plus_one = (MAX_CHILD_OUTPUT_BYTES + 1) as u64;
        let mut buf = Vec::new();
        let _ = pipe.take(cap_plus_one).read_to_end(&mut buf);
        let truncated = buf.len() > MAX_CHILD_OUTPUT_BYTES;
        if truncated {
            buf.truncate(MAX_CHILD_OUTPUT_BYTES);
        }
        BoundedPipeRead {
            bytes: buf,
            truncated,
        }
    })
}

fn format_bounded_pipe(read: BoundedPipeRead) -> String {
    let mut text = String::from_utf8_lossy(&read.bytes).trim().to_owned();
    if read.truncated {
        text.push_str(" [truncated at 64 KiB]");
    }
    text
}

#[derive(Debug)]
struct BoundedWorkerOutput {
    pid: u32,
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// RAII guard for spawned shm-protobuf worker processes guaranteeing kill + reap on
/// timeout, error, or early drop with bounded stdout/stderr capture.
struct ChildKillGuard {
    child: Option<Child>,
    pid: u32,
    stdout_reader: Option<JoinHandle<BoundedPipeRead>>,
    stderr_reader: Option<JoinHandle<BoundedPipeRead>>,
}

impl ChildKillGuard {
    fn new(mut child: Child) -> Self {
        let pid = child.id();
        let stdout_reader = child.stdout.take().map(spawn_bounded_reader);
        let stderr_reader = child.stderr.take().map(spawn_bounded_reader);
        Self {
            child: Some(child),
            pid,
            stdout_reader,
            stderr_reader,
        }
    }

    const fn pid(&self) -> u32 {
        self.pid
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn join_readers(&mut self) -> (String, String) {
        let stdout = self
            .stdout_reader
            .take()
            .and_then(|h| h.join().ok())
            .map(format_bounded_pipe)
            .unwrap_or_default();
        let stderr = self
            .stderr_reader
            .take()
            .and_then(|h| h.join().ok())
            .map(format_bounded_pipe)
            .unwrap_or_default();
        (stdout, stderr)
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Result<BoundedWorkerOutput, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let Some(child) = self.child.as_mut() else {
                return Err(format!("worker pid={} already reaped", self.pid));
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    let (stdout, stderr) = self.join_readers();
                    return Ok(BoundedWorkerOutput {
                        pid: self.pid,
                        status,
                        stdout,
                        stderr,
                    });
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        self.kill_and_reap();
                        let (_stdout, stderr) = self.join_readers();
                        return Err(format!(
                            "worker pid={} exceeded timeout ({} ms) and was killed (stderr='{}')",
                            self.pid,
                            timeout.as_millis(),
                            stderr.trim()
                        ));
                    }
                    thread::sleep(CHILD_POLL_INTERVAL);
                }
                Err(err) => {
                    self.kill_and_reap();
                    let _ = self.join_readers();
                    return Err(format!("worker pid={} try_wait failed: {err}", self.pid));
                }
            }
        }
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
        let _ = self.join_readers();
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

fn wait_pair_bounded(
    mut sub: ChildKillGuard,
    mut pub_child: ChildKillGuard,
    timeout: Duration,
) -> Result<(BoundedWorkerOutput, BoundedWorkerOutput), String> {
    let deadline = Instant::now() + timeout;
    let sub_pid = sub.pid();
    let pub_pid = pub_child.pid();
    let harness_pid = std::process::id();
    if pub_pid == sub_pid || pub_pid == harness_pid || sub_pid == harness_pid {
        sub.kill_and_reap();
        pub_child.kill_and_reap();
        return Err(format!(
            "distinct OS PID invariant violated: harness={harness_pid}, pub={pub_pid}, sub={sub_pid}"
        ));
    }

    let remaining_for_sub = deadline.saturating_duration_since(Instant::now());
    let sub_out = match sub.wait_bounded(remaining_for_sub) {
        Ok(out) => out,
        Err(err) => {
            pub_child.kill_and_reap();
            return Err(format!("subscriber wait failed: {err}"));
        }
    };
    let remaining_for_pub = deadline.saturating_duration_since(Instant::now());
    let pub_out = pub_child
        .wait_bounded(remaining_for_pub)
        .map_err(|err| format!("publisher wait failed: {err}"))?;

    Ok((sub_out, pub_out))
}

fn next_fresh_nonce() -> u64 {
    let seq = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| u64::from(d.subsec_nanos()));
    (pid << 32) ^ (nanos << 8) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn fresh_uuid_v7(nonce: u64) -> UUID {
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

fn build_topic_uri(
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

fn probe_topic_uri() -> Result<UUri, String> {
    build_topic_uri(
        PROBE_AUTHORITY,
        PROBE_TYPE_ID,
        PROBE_INSTANCE_ID,
        PROBE_MAJOR_VERSION,
        PROBE_TOPIC_RESOURCE,
    )
}

fn derive_publish_data_id(uri: &UUri, route_resource: u16) -> Result<DataId, String> {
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
struct ProtectedRouteConfig {
    expected_kind: UMessageType,
    declared_source: UUri,
    route_resource: u16,
    declared_data_id: DataId,
    protected_encoding: EncodingId,
}

impl ProtectedRouteConfig {
    fn for_publish_topic(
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

fn probe_protected_route() -> Result<ProtectedRouteConfig, String> {
    ProtectedRouteConfig::for_publish_topic(probe_topic_uri()?, PROTOBUF_E2E_PROFILE1_ENCODING)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProtectedAdmissionError {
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
    const fn tag(&self) -> &'static str {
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
struct AdmittedProtectedFrame {
    data_id: DataId,
    encoding: EncodingId,
    inner_bytes: Vec<u8>,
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
fn admit_protected_publish_frame(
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

fn build_publish_attributes(
    uuid: UUID,
    topic: &UUri,
    encoding: EncodingId,
) -> Result<UAttributes<0, 0>, String> {
    let topic_addr =
        TopicAddress::new(topic).map_err(|err| format!("TopicAddress::new failed: {err:?}"))?;
    let view = UAttributesRef::publish(uuid, topic_addr)
        .map_err(|err| format!("UAttributesRef::publish failed: {err:?}"))?
        .with_priority(UPriority::CS1)
        .with_ttl(PROBE_TTL_MS)
        .with_encoding(encoding);
    view.validate(true)
        .map_err(|err| format!("UAttributesRef::validate failed: {err:?}"))?;
    let mut owned = UAttributes::<0, 0>::EMPTY;
    owned
        .copy_from_raw_ref(&view)
        .map_err(|err| format!("UAttributes::copy_from_raw_ref failed: {err:?}"))?;
    Ok(owned)
}

fn encode_attributes_wire(attrs: &UAttributes<0, 0>) -> Result<Vec<u8>, String> {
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

fn build_status_payload(prefix: &str, nonce: u64) -> Result<OwnedStatus<64>, String> {
    let text = format!("{prefix}-{nonce:016x}");
    OwnedStatus::<64>::with_message(UStatusCode::OK, Some(&text))
        .map_err(|code| format!("OwnedStatus::with_message failed: {code:?}"))
}

fn encode_plain_status_wire(prefix: &str, nonce: u64) -> Result<Vec<u8>, String> {
    let status = build_status_payload(prefix, nonce)?;
    let mut buf = [0_u8; PROBE_MAX_PAYLOAD];
    let len = encode_framed(&ProtobufStatusCodec::<64>, &NoEnvelope, &status, &mut buf)
        .map_err(|code| format!("encode_framed(ProtobufStatusCodec) failed: {code:?}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "encoded status slice out of bounds".to_owned())
}

fn e2e_stamp_for_nonce(nonce: u64) -> Result<SequenceStamp, String> {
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

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(format!("odd hex string length {}", raw.len()));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = raw
            .get(idx)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| format!("invalid hex character at offset {idx}"))?;
        let lo = raw
            .get(idx + 1)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| format!("invalid hex character at offset {}", idx + 1))?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_kv_line(stdout: &str, prefix: &str) -> Result<BTreeMap<String, String>, String> {
    let line = stdout
        .lines()
        .find(|line| line.starts_with(prefix))
        .ok_or_else(|| format!("missing '{prefix}' line in worker output"))?;
    let mut map = BTreeMap::new();
    for token in line.split_whitespace().skip(1) {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(map)
}

fn require_kv<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing key '{key}' in worker output"))
}

fn parse_flag<'a>(args: &'a [String], key: &str) -> Result<&'a str, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == key {
            return iter
                .next()
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {key}"));
        }
    }
    Err(format!("missing required flag {key}"))
}

fn parse_u64_hex_flag(args: &[String], key: &str) -> Result<u64, String> {
    let raw = parse_flag(args, key)?;
    u64::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u64 for {key}: {err}"))
}

fn parse_opt_flag<'a>(args: &'a [String], key: &str) -> Result<Option<&'a str>, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == key {
            let val = iter
                .next()
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {key}"))?;
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn parse_opt_u16_hex_flag(args: &[String], key: &str) -> Result<Option<u16>, String> {
    parse_opt_flag(args, key)?
        .map(|raw| {
            u16::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u16 for {key}: {err}"))
        })
        .transpose()
}

fn parse_opt_u32_hex_flag(args: &[String], key: &str) -> Result<Option<u32>, String> {
    parse_opt_flag(args, key)?
        .map(|raw| {
            u32::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u32 for {key}: {err}"))
        })
        .transpose()
}

fn parse_opt_u8_dec_flag(args: &[String], key: &str) -> Result<Option<u8>, String> {
    parse_opt_flag(args, key)?
        .map(|raw| {
            raw.parse::<u8>()
                .map_err(|err| format!("invalid u8 for {key}: {err}"))
        })
        .transpose()
}

fn push_declared_route_args(args: &mut Vec<String>, route: &ProtectedRouteConfig) {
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

fn parse_declared_route_config(args: &[String]) -> Result<ProtectedRouteConfig, String> {
    let authority =
        parse_opt_flag(args, "--declared-authority")?.map_or(PROBE_AUTHORITY, str::as_bytes);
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

fn parse_pub_source_and_encoding(
    args: &[String],
    default_encoding: EncodingId,
) -> Result<(UUri, EncodingId), String> {
    let authority =
        parse_opt_flag(args, "--source-authority")?.map_or(PROBE_AUTHORITY, str::as_bytes);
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

fn parse_u64_dec_flag(args: &[String], key: &str, default: u64) -> Result<u64, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == key {
            let val = iter
                .next()
                .ok_or_else(|| format!("missing value for {key}"))?;
            return val
                .parse::<u64>()
                .map_err(|err| format!("invalid u64 for {key}: {err}"));
        }
    }
    Ok(default)
}

fn write_marker_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create_dir_all failed: {err}"))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content).map_err(|err| format!("write marker failed: {err}"))?;
    fs::rename(&tmp, path).map_err(|err| format!("rename marker failed: {err}"))?;
    Ok(())
}

fn wait_for_marker(path: &Path, timeout_ms: u64) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            return Ok(content);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for marker file '{}'",
                path.display()
            ));
        }
        thread::sleep(Duration::from_millis(2));
    }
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

fn resolve_matrix_worker_binary() -> Result<PathBuf, String> {
    for env_key in ["UP_TCK_MATRIX_BIN", "CARGO_BIN_EXE_up-tck-matrix"] {
        if let Some(override_path) = env::var_os(env_key).filter(|v| !v.is_empty()) {
            return validate_executable_binary(Path::new(&override_path))
                .map_err(|err| err.to_string());
        }
    }
    let current = env::current_exe()
        .map_err(|err| format!("unable to resolve current executable path: {err}"))?;
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "up-tck-matrix")
    {
        return validate_executable_binary(&current).map_err(|err| err.to_string());
    }
    for ancestor in current.ancestors().skip(1).take(6) {
        let candidate = ancestor.join("up-tck-matrix");
        if candidate.is_file() {
            return validate_executable_binary(&candidate).map_err(|err| err.to_string());
        }
    }
    Err(format!(
        "could not locate up-tck-matrix executable near '{}' for two-process shm-protobuf workers",
        current.display()
    ))
}

fn prepare_shm_subdir(tmp: &ExclusiveTempDir, name: &str) -> Result<(String, PathBuf), String> {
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

fn run_plain_subcase(
    worker_bin: &Path,
    tmp: &ExclusiveTempDir,
) -> Result<SubcaseObservation, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "plain")?;
    let ready = sync_dir.join("sub.ready");
    let done = sync_dir.join("sub.done");
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/plain";
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let expected_payload_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-plain", nonce)?;

    let sub_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        ready.display().to_string(),
        "--done-file".to_owned(),
        done.display().to_string(),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];
    let pub_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        ready.display().to_string(),
        "--wait-done".to_owned(),
        done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];

    let sub_guard = spawn_worker(worker_bin, "plain-sub", &sub_args)?;
    let pub_guard = spawn_worker(worker_bin, "plain-pub", &pub_args)?;
    let (sub_out, pub_out) = wait_pair_bounded(sub_guard, pub_guard, WORKER_TIMEOUT)?;

    if !sub_out.status.success() {
        return Err(format!(
            "plain-sub pid={} failed ({}): {}",
            sub_out.pid, sub_out.status, sub_out.stderr
        ));
    }
    if !pub_out.status.success() {
        return Err(format!(
            "plain-pub pid={} failed ({}): {}",
            pub_out.pid, pub_out.status, pub_out.stderr
        ));
    }

    let pub_kv = parse_kv_line(&pub_out.stdout, "SHM_PROTOBUF_PLAIN_PUB ")?;
    let sub_kv = parse_kv_line(&sub_out.stdout, "SHM_PROTOBUF_PLAIN_SUB ")?;
    let reported_pub_pid: u32 = require_kv(&pub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid plain-pub pid".to_owned())?;
    let reported_sub_pid: u32 = require_kv(&sub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid plain-sub pid".to_owned())?;
    let harness_pid = std::process::id();
    if reported_pub_pid != pub_out.pid
        || reported_sub_pid != sub_out.pid
        || reported_pub_pid == reported_sub_pid
        || reported_pub_pid == harness_pid
        || reported_sub_pid == harness_pid
    {
        return Err("plain worker PID verification failed".to_owned());
    }
    if require_kv(&pub_kv, "delivered")? != "1" {
        return Err("plain-pub did not deliver to 1 subscriber".to_owned());
    }

    let observed_payload_bytes = decode_hex(require_kv(&sub_kv, "payload_hex")?)?;
    Ok(SubcaseObservation {
        subcase_id: "iceoryx2_protobuf_plain".to_owned(),
        observed_sent: 1,
        expected_payload_bytes: expected_payload_bytes.clone(),
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{reported_sub_pid}"),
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

fn run_e2e_subcase(
    worker_bin: &Path,
    tmp: &ExclusiveTempDir,
) -> Result<SubcaseObservation, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "e2e")?;
    let ready = sync_dir.join("sub.ready");
    let done = sync_dir.join("sub.done");
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/e2e";
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let expected_inner_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-e2e", nonce)?;

    let mut sub_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        ready.display().to_string(),
        "--done-file".to_owned(),
        done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];
    push_declared_route_args(&mut sub_args, &route);
    let pub_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        ready.display().to_string(),
        "--wait-done".to_owned(),
        done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];

    let sub_guard = spawn_worker(worker_bin, "e2e-sub", &sub_args)?;
    let pub_guard = spawn_worker(worker_bin, "e2e-pub", &pub_args)?;
    let (sub_out, pub_out) = wait_pair_bounded(sub_guard, pub_guard, WORKER_TIMEOUT)?;

    if !sub_out.status.success() {
        return Err(format!(
            "e2e-sub pid={} failed ({}): {}",
            sub_out.pid, sub_out.status, sub_out.stderr
        ));
    }
    if !pub_out.status.success() {
        return Err(format!(
            "e2e-pub pid={} failed ({}): {}",
            pub_out.pid, pub_out.status, pub_out.stderr
        ));
    }

    let pub_kv = parse_kv_line(&pub_out.stdout, "SHM_PROTOBUF_E2E_PUB ")?;
    let sub_kv = parse_kv_line(&sub_out.stdout, "SHM_PROTOBUF_E2E_SUB ")?;
    let reported_pub_pid: u32 = require_kv(&pub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid e2e-pub pid".to_owned())?;
    let reported_sub_pid: u32 = require_kv(&sub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid e2e-sub pid".to_owned())?;
    let harness_pid = std::process::id();
    if reported_pub_pid != pub_out.pid
        || reported_sub_pid != sub_out.pid
        || reported_pub_pid == reported_sub_pid
        || reported_pub_pid == harness_pid
        || reported_sub_pid == harness_pid
    {
        return Err("e2e worker PID verification failed".to_owned());
    }
    if require_kv(&pub_kv, "delivered")? != "1" {
        return Err("e2e-pub did not deliver to 1 subscriber".to_owned());
    }
    let expected_encoding_hex = format!("{:04x}", route.protected_encoding.0);
    let expected_data_id_hex = format!("{:08x}", route.declared_data_id.raw);
    if require_kv(&pub_kv, "encoding")? != expected_encoding_hex
        || require_kv(&sub_kv, "encoding")? != expected_encoding_hex
        || require_kv(&pub_kv, "data_id")? != expected_data_id_hex
        || require_kv(&sub_kv, "data_id")? != expected_data_id_hex
    {
        return Err(
            "e2e worker protected encoding or declared DataId verification failed".to_owned(),
        );
    }

    let observed_inner_bytes = decode_hex(require_kv(&sub_kv, "inner_hex")?)?;
    Ok(SubcaseObservation {
        subcase_id: "iceoryx2_protobuf_e2e".to_owned(),
        observed_sent: 1,
        expected_payload_bytes: expected_inner_bytes.clone(),
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{reported_sub_pid}"),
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
    tmp: &ExclusiveTempDir,
) -> Result<FaultCheckEvidence, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "abort")?;
    let sub_ready = sync_dir.join("sub.ready");
    let cal_done = sync_dir.join("cal.done");
    let abort_done = sync_dir.join("abort.done");
    let sub_done = sync_dir.join("sub.done");
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/abort";
    let nonce = next_fresh_nonce();

    let sub_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        sub_ready.display().to_string(),
        "--cal-done-file".to_owned(),
        cal_done.display().to_string(),
        "--abort-done-file".to_owned(),
        abort_done.display().to_string(),
        "--done-file".to_owned(),
        sub_done.display().to_string(),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];
    let pub_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        sub_ready.display().to_string(),
        "--wait-cal-done".to_owned(),
        cal_done.display().to_string(),
        "--abort-done-file".to_owned(),
        abort_done.display().to_string(),
        "--wait-done".to_owned(),
        sub_done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];

    let sub_guard = spawn_worker(worker_bin, "abort-sub", &sub_args)?;
    let pub_guard = spawn_worker(worker_bin, "abort-pub", &pub_args)?;
    let (sub_out, pub_out) = wait_pair_bounded(sub_guard, pub_guard, WORKER_TIMEOUT)?;

    if !sub_out.status.success() {
        return Err(format!(
            "abort-sub pid={} failed ({}): {}",
            sub_out.pid, sub_out.status, sub_out.stderr
        ));
    }
    if !pub_out.status.success() {
        return Err(format!(
            "abort-pub pid={} failed ({}): {}",
            pub_out.pid, pub_out.status, pub_out.stderr
        ));
    }

    let pub_kv = parse_kv_line(&pub_out.stdout, "SHM_PROTOBUF_ABORT_PUB ")?;
    let sub_kv = parse_kv_line(&sub_out.stdout, "SHM_PROTOBUF_ABORT_SUB ")?;
    let reported_pub_pid: u32 = require_kv(&pub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid abort-pub pid".to_owned())?;
    let reported_sub_pid: u32 = require_kv(&sub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid abort-sub pid".to_owned())?;
    let harness_pid = std::process::id();
    if reported_pub_pid != pub_out.pid
        || reported_sub_pid != sub_out.pid
        || reported_pub_pid == reported_sub_pid
        || reported_pub_pid == harness_pid
        || reported_sub_pid == harness_pid
    {
        return Err("abort worker PID verification failed".to_owned());
    }

    let sender_counter_before: u64 = require_kv(&pub_kv, "counter_before")?
        .parse()
        .map_err(|_| "invalid counter_before".to_owned())?;
    let sender_counter_after: u64 = require_kv(&pub_kv, "counter_after")?
        .parse()
        .map_err(|_| "invalid counter_after".to_owned())?;
    let slot_bytes_readback = decode_hex(require_kv(&pub_kv, "readback_hex")?)?;
    let observed_deliveries: u32 = require_kv(&sub_kv, "unexpected_deliveries")?
        .parse()
        .map_err(|_| "invalid unexpected_deliveries".to_owned())?;
    let observed_egress_bytes: usize = require_kv(&sub_kv, "unexpected_egress_bytes")?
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
    tmp: &ExclusiveTempDir,
) -> Result<FaultCheckEvidence, String> {
    let (shm_root, sync_dir) = prepare_shm_subdir(tmp, "bitflip")?;
    let ready = sync_dir.join("sub.ready");
    let done = sync_dir.join("sub.done");
    let service = "uprotocol/v0/tck/iceoryx2_protobuf/bitflip";
    let route = probe_protected_route()?;
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);

    let mut sub_args = vec![
        "--root".to_owned(),
        shm_root.clone(),
        "--service".to_owned(),
        service.to_owned(),
        "--ready-file".to_owned(),
        ready.display().to_string(),
        "--done-file".to_owned(),
        done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];
    push_declared_route_args(&mut sub_args, &route);
    let pub_args = vec![
        "--root".to_owned(),
        shm_root,
        "--service".to_owned(),
        service.to_owned(),
        "--wait-ready".to_owned(),
        ready.display().to_string(),
        "--wait-done".to_owned(),
        done.display().to_string(),
        "--nonce".to_owned(),
        format!("{nonce:016x}"),
        "--uuid-msb".to_owned(),
        format!("{:016x}", uuid.msb()),
        "--uuid-lsb".to_owned(),
        format!("{:016x}", uuid.lsb()),
        "--timeout-ms".to_owned(),
        WORKER_TIMEOUT_MS.to_string(),
    ];

    let sub_guard = spawn_worker(worker_bin, "bitflip-sub", &sub_args)?;
    let pub_guard = spawn_worker(worker_bin, "bitflip-pub", &pub_args)?;
    let (sub_out, pub_out) = wait_pair_bounded(sub_guard, pub_guard, WORKER_TIMEOUT)?;

    if !sub_out.status.success() {
        return Err(format!(
            "bitflip-sub pid={} failed ({}): {}",
            sub_out.pid, sub_out.status, sub_out.stderr
        ));
    }
    if !pub_out.status.success() {
        return Err(format!(
            "bitflip-pub pid={} failed ({}): {}",
            pub_out.pid, pub_out.status, pub_out.stderr
        ));
    }

    let pub_kv = parse_kv_line(&pub_out.stdout, "SHM_PROTOBUF_BITFLIP_PUB ")?;
    let sub_kv = parse_kv_line(&sub_out.stdout, "SHM_PROTOBUF_BITFLIP_SUB ")?;
    let reported_pub_pid: u32 = require_kv(&pub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid bitflip-pub pid".to_owned())?;
    let reported_sub_pid: u32 = require_kv(&sub_kv, "pid")?
        .parse()
        .map_err(|_| "invalid bitflip-sub pid".to_owned())?;
    let harness_pid = std::process::id();
    if reported_pub_pid != pub_out.pid
        || reported_sub_pid != sub_out.pid
        || reported_pub_pid == reported_sub_pid
        || reported_pub_pid == harness_pid
        || reported_sub_pid == harness_pid
    {
        return Err("bitflip worker PID verification failed".to_owned());
    }

    let expected_encoding_hex = format!("{:04x}", route.protected_encoding.0);
    if require_kv(&pub_kv, "encoding")? != expected_encoding_hex {
        return Err("bitflip-pub protected encoding verification failed".to_owned());
    }

    let observed_deliveries: u32 = require_kv(&sub_kv, "delivered")?
        .parse()
        .map_err(|_| "invalid bitflip delivered count".to_owned())?;
    let observed_egress_bytes: usize = require_kv(&sub_kv, "rx_bytes")?
        .parse()
        .map_err(|_| "invalid bitflip rx_bytes".to_owned())?;
    let refusal = require_kv(&sub_kv, "refusal")?;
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

fn failed_subcase(subcase_id: &str) -> SubcaseObservation {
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

fn failed_fault(fault: FaultInjectionKind, err: String) -> FaultCheckEvidence {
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
    match resolve_matrix_worker_binary() {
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

    let tmp = match ExclusiveTempDir::new("iceoryx2-protobuf") {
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

fn worker_plain_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let wait_ready = Path::new(parse_flag(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let _ = wait_for_marker(wait_ready, timeout_ms)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let mut publisher =
        Iceoryx2ShmPublisher::open_or_create(&cfg).map_err(|err| format!("pub open: {err}"))?;
    publisher
        .update_connections()
        .map_err(|err| format!("pub update_connections: {err}"))?;

    let topic = probe_topic_uri()?;
    let attrs = build_publish_attributes(uuid, &topic, PROTOBUF_ENCODING)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let payload_bytes = encode_plain_status_wire("up-tck-iceoryx2-protobuf-plain", nonce)?;

    let mut loan = publisher
        .loan_frame(meta_bytes.len(), payload_bytes.len())
        .map_err(|err| format!("pub loan_frame: {err}"))?;
    loan.metadata_mut().copy_from_slice(&meta_bytes);
    loan.payload_mut().copy_from_slice(&payload_bytes);
    let receipt = loan.send().map_err(|err| format!("pub send: {err}"))?;

    if receipt.header.alignment != 1 || receipt.header.version != 0 {
        return Err(format!("unexpected v0 header: {:?}", receipt.header));
    }

    println!(
        "SHM_PROTOBUF_PLAIN_PUB pid={} delivered={} seq={} meta_len={} payload_len={}",
        std::process::id(),
        receipt.delivered_subscribers,
        receipt.frame_seq,
        meta_bytes.len(),
        payload_bytes.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_marker(wait_done, timeout_ms)?;
    Ok(())
}

fn worker_plain_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let ready_file = Path::new(parse_flag(args, "--ready-file")?);
    let done_file = Path::new(parse_flag(args, "--done-file")?);
    let expected_uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let subscriber =
        Iceoryx2ShmSubscriber::open_or_create(&cfg).map_err(|err| format!("sub open: {err}"))?;

    let pid = std::process::id();
    write_marker_atomic(ready_file, &format!("pid={pid}\n"))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let sample = loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => break sample,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err("plain-sub timed out waiting for SHM sample".to_owned());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("plain-sub receive failed: {err}")),
        }
    };

    let header = *sample.header();
    if header.version != 0
        || header.reserved != [0_u8; 7]
        || header.alignment != 1
        || header.payload_offset != header.metadata_len
    {
        return Err(format!("plain-sub invalid v0 header: {header:?}"));
    }

    let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(sample.metadata(), &mut decoded_attrs)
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
        sample.payload(),
        &mut decoded_status,
    )
    .map_err(|code| format!("plain-sub ProtobufStatusCodec decode failed: {code:?}"))?;
    if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
        return Err("plain-sub decoded OwnedStatus unexpected".to_owned());
    }

    let observed_payload = sample.payload().to_vec();
    drop(sample);

    println!(
        "SHM_PROTOBUF_PLAIN_SUB pid={pid} meta_len={} payload_len={} payload_hex={}",
        header.metadata_len,
        observed_payload.len(),
        encode_hex(&observed_payload),
    );
    let _ = std::io::stdout().flush();

    write_marker_atomic(done_file, &format!("pid={pid}\n"))?;
    Ok(())
}

fn worker_e2e_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let wait_ready = Path::new(parse_flag(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let _ = wait_for_marker(wait_ready, timeout_ms)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let mut publisher =
        Iceoryx2ShmPublisher::open_or_create(&cfg).map_err(|err| format!("e2e-pub open: {err}"))?;
    publisher
        .update_connections()
        .map_err(|err| format!("e2e-pub update_connections: {err}"))?;

    let (source_topic, encoding) =
        parse_pub_source_and_encoding(args, PROTOBUF_E2E_PROFILE1_ENCODING)?;
    let attrs = build_publish_attributes(uuid, &source_topic, encoding)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let data_id = derive_publish_data_id(&source_topic, source_topic.resource_id())?;
    let declared = [data_id];
    let stamp = e2e_stamp_for_nonce(nonce)?;
    let envelope = E2eEnvelope::origin(OriginKind::Topic, data_id, &declared, stamp);
    let status = build_status_payload("up-tck-iceoryx2-protobuf-e2e", nonce)?;

    let mut framed = [0_u8; PROBE_MAX_PAYLOAD];
    let framed_len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
        .map_err(|code| format!("e2e-pub encode_framed failed: {code:?}"))?;
    let framed_slice = framed
        .get(..framed_len)
        .ok_or_else(|| "e2e-pub framed slice bounds".to_owned())?;

    let mut loan = publisher
        .loan_frame(meta_bytes.len(), framed_slice.len())
        .map_err(|err| format!("e2e-pub loan_frame: {err}"))?;
    loan.metadata_mut().copy_from_slice(&meta_bytes);
    loan.payload_mut().copy_from_slice(framed_slice);
    let receipt = loan.send().map_err(|err| format!("e2e-pub send: {err}"))?;

    println!(
        "SHM_PROTOBUF_E2E_PUB pid={} delivered={} data_id={:08x} encoding={:04x} seq={} meta_len={} e2e_len={}",
        std::process::id(),
        receipt.delivered_subscribers,
        data_id.raw,
        encoding.0,
        stamp.counter.get(),
        meta_bytes.len(),
        framed_slice.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_marker(wait_done, timeout_ms)?;
    Ok(())
}

fn worker_e2e_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let ready_file = Path::new(parse_flag(args, "--ready-file")?);
    let done_file = Path::new(parse_flag(args, "--done-file")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let expected_uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;
    // Bind route identity strictly from independently configured route parameters
    // before receiving any untrusted SHM sample.
    let route = parse_declared_route_config(args)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("e2e-sub open: {err}"))?;

    let pid = std::process::id();
    write_marker_atomic(ready_file, &format!("pid={pid}\n"))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let sample = loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => break sample,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err("e2e-sub timed out waiting for SHM sample".to_owned());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("e2e-sub receive failed: {err}")),
        }
    };

    let header = *sample.header();
    if header.version != 0
        || header.reserved != [0_u8; 7]
        || header.alignment != 1
        || header.payload_offset != header.metadata_len
    {
        drop(sample);
        let _ = write_marker_atomic(done_file, &format!("pid={pid}\n"));
        return Err(format!("e2e-sub invalid v0 header: {header:?}"));
    }

    let expected_stamp = e2e_stamp_for_nonce(nonce)?;
    let admission = admit_protected_publish_frame(
        &route,
        expected_uuid,
        expected_stamp,
        sample.metadata(),
        sample.payload(),
    );
    drop(sample);

    match admission {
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
            write_marker_atomic(done_file, &format!("pid={pid}\n"))?;
            Ok(())
        }
        Err(err) => {
            let _ = write_marker_atomic(done_file, &format!("pid={pid}\n"));
            Err(format!("e2e-sub admission refused ({}): {err}", err.tag()))
        }
    }
}

fn worker_abort_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let wait_ready = Path::new(parse_flag(args, "--wait-ready")?);
    let wait_cal_done = Path::new(parse_flag(args, "--wait-cal-done")?);
    let abort_done_file = Path::new(parse_flag(args, "--abort-done-file")?);
    let wait_done = Path::new(parse_flag(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let _ = wait_for_marker(wait_ready, timeout_ms)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1)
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

    let cal_marker = wait_for_marker(wait_cal_done, timeout_ms)?;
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
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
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
    write_marker_atomic(abort_done_file, &format!("pid={pid}\n"))?;
    let _ = wait_for_marker(wait_done, timeout_ms)?;

    println!(
        "SHM_PROTOBUF_ABORT_PUB pid={pid} pub_id={pub_id} counter_before={sender_counter_before} counter_after={sender_counter_after} readback_hex={}",
        encode_hex(&slot_bytes_readback),
    );
    let _ = std::io::stdout().flush();
    Ok(())
}

fn worker_abort_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let ready_file = Path::new(parse_flag(args, "--ready-file")?);
    let cal_done_file = Path::new(parse_flag(args, "--cal-done-file")?);
    let abort_done_file = Path::new(parse_flag(args, "--abort-done-file")?);
    let done_file = Path::new(parse_flag(args, "--done-file")?);
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1)
        .with_max_loaned_samples(1)
        .with_subscriber_max_buffer_size(1)
        .with_subscriber_max_borrowed_samples(1);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("abort-sub open: {err}"))?;

    let pid = std::process::id();
    write_marker_atomic(ready_file, &format!("pid={pid}\n"))?;

    // Receive and drop the calibration frame so the 1-slot pool returns to idle.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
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

    write_marker_atomic(cal_done_file, &format!("pub_id={pub_id}\n"))?;
    let _ = wait_for_marker(abort_done_file, timeout_ms)?;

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

    write_marker_atomic(done_file, &format!("pid={pid}\n"))?;
    Ok(())
}

fn worker_bitflip_pub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let wait_ready = Path::new(parse_flag(args, "--wait-ready")?);
    let wait_done = Path::new(parse_flag(args, "--wait-done")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;

    let _ = wait_for_marker(wait_ready, timeout_ms)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let mut publisher = Iceoryx2ShmPublisher::open_or_create(&cfg)
        .map_err(|err| format!("bitflip-pub open: {err}"))?;
    publisher
        .update_connections()
        .map_err(|err| format!("bitflip-pub update_connections: {err}"))?;

    let (source_topic, encoding) =
        parse_pub_source_and_encoding(args, PROTOBUF_E2E_PROFILE1_ENCODING)?;
    let attrs = build_publish_attributes(uuid, &source_topic, encoding)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let data_id = derive_publish_data_id(&source_topic, source_topic.resource_id())?;
    let declared = [data_id];
    let stamp = e2e_stamp_for_nonce(nonce)?;
    let envelope = E2eEnvelope::origin(OriginKind::Topic, data_id, &declared, stamp);
    let status = build_status_payload("up-tck-iceoryx2-protobuf-flip", nonce)?;

    let mut framed = [0_u8; PROBE_MAX_PAYLOAD];
    let framed_len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
        .map_err(|code| format!("bitflip-pub encode_framed failed: {code:?}"))?;

    // Planted 1-bit flip inside the E2E-covered Protobuf payload bytes.
    let flip_offset = FrameKind::Topic.header_size();
    let target = framed
        .get_mut(flip_offset)
        .ok_or_else(|| "bitflip offset out of bounds".to_owned())?;
    *target ^= 0x01;

    let framed_slice = framed
        .get(..framed_len)
        .ok_or_else(|| "bitflip framed slice out of bounds".to_owned())?;

    let mut loan = publisher
        .loan_frame(meta_bytes.len(), framed_slice.len())
        .map_err(|err| format!("bitflip-pub loan_frame: {err}"))?;
    loan.metadata_mut().copy_from_slice(&meta_bytes);
    loan.payload_mut().copy_from_slice(framed_slice);
    let receipt = loan
        .send()
        .map_err(|err| format!("bitflip-pub send: {err}"))?;

    println!(
        "SHM_PROTOBUF_BITFLIP_PUB pid={} delivered={} encoding={:04x} flipped_offset={} frame_len={}",
        std::process::id(),
        receipt.delivered_subscribers,
        encoding.0,
        flip_offset,
        framed_slice.len(),
    );
    let _ = std::io::stdout().flush();

    let _ = wait_for_marker(wait_done, timeout_ms)?;
    Ok(())
}

fn worker_bitflip_sub(args: &[String]) -> Result<(), String> {
    let root = parse_flag(args, "--root")?;
    let service = parse_flag(args, "--service")?;
    let ready_file = Path::new(parse_flag(args, "--ready-file")?);
    let done_file = Path::new(parse_flag(args, "--done-file")?);
    let nonce = parse_u64_hex_flag(args, "--nonce")?;
    let expected_uuid = UUID::from_words(
        parse_u64_hex_flag(args, "--uuid-msb")?,
        parse_u64_hex_flag(args, "--uuid-lsb")?,
    );
    let timeout_ms = parse_u64_dec_flag(args, "--timeout-ms", WORKER_TIMEOUT_MS)?;
    // Bind route identity strictly from independently configured route parameters
    // before receiving any untrusted SHM sample.
    let route = parse_declared_route_config(args)?;

    let cfg = ShmServiceConfig::new(service, PROBE_MAX_META, PROBE_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1);
    let subscriber = Iceoryx2ShmSubscriber::open_or_create(&cfg)
        .map_err(|err| format!("bitflip-sub open: {err}"))?;

    let pid = std::process::id();
    write_marker_atomic(ready_file, &format!("pid={pid}\n"))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let sample = loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => break sample,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err("bitflip-sub timed out waiting for SHM sample".to_owned());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("bitflip-sub receive failed: {err}")),
        }
    };

    let header = *sample.header();
    if header.version != 0
        || header.reserved != [0_u8; 7]
        || header.alignment != 1
        || header.payload_offset != header.metadata_len
    {
        drop(sample);
        let _ = write_marker_atomic(done_file, &format!("pid={pid}\n"));
        return Err(format!("bitflip-sub invalid v0 header: {header:?}"));
    }

    let expected_stamp = e2e_stamp_for_nonce(nonce)?;
    let rx_bytes = sample.payload().len();
    let admission = admit_protected_publish_frame(
        &route,
        expected_uuid,
        expected_stamp,
        sample.metadata(),
        sample.payload(),
    );
    drop(sample);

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

    write_marker_atomic(done_file, &format!("pid={pid}\n"))?;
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
