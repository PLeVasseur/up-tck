// SPDX-License-Identifier: Apache-2.0

//! Live QM Zenoh transport backend for `up-tck-agent` backed strictly by
//! `Arc<dyn up_rust::UTransport>` (`up_transport_zenoh::ZenohTransport`) and
//! `Arc<dyn up_rust::AttributesCodec>` (`up_wire_protobuf::ProtobufAttributesCodec`).
//!
//! Enforces:
//! - `#![forbid(unsafe_code)]` (crate-wide).
//! - Deterministic explicit-TCP Zenoh configuration (multicast/gossip scouting disabled).
//! - Strict fail-closed JSON validation for URIs, attributes, payloads, and options.
//! - Complete RAII `ListenerGuard` tracking keyed by registration handle and filter key,
//!   explicitly unregistering and dropping **all** guards held for a registration on
//!   `unregisterlistener` (refcounted RAII teardown semantics).
//! - Pass-through of `MessageFilter::new` validation (`INVALID_ARGUMENT` for
//!   concrete-topic source with authority-only sink).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::pin::{Pin, pin};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use up_core::{
    AuthorityName, EncodingId, EntityId, UAttributesRef, UCode as CoreUCode, UMessageType,
    UPriority, UStatusCode, UUID, UUri,
};
use up_rust::platform::{EntropySource, SystemWallClock};
use up_rust::{
    AttributesCodec, AuthToken, BoxFuture, CommitError, Exposure, ListenerGuard, LocalAuthority,
    MessageFilter, SendFuture, UAttributes, UListener, UMessage, UStatus, UTransport,
    UuidGenerator,
};
use up_transport_zenoh::{ZenohTransport, ZenohTransportConfig};
use up_wire_protobuf::ProtobufAttributesCodec;

use crate::cli::TransportKind;
use crate::json::{JsonMap, JsonValue};
use crate::protocol::{
    ListenerHandle, Status, TransportBackend, UCode, UnwiredBackend, resolve_aliased_field,
};

/// Default timeout applied to bounded async transport calls (`send`, `register_listener`,
/// `unregister`).
pub const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum buffered inbound messages retained in the listener queue before dropping
/// newest messages fail-closed to bound memory.
const MAX_INBOUND_QUEUE: usize = 256;

#[derive(Debug)]
struct OsEntropySource {
    urandom: Mutex<Option<File>>,
}

impl OsEntropySource {
    fn new() -> Self {
        Self {
            urandom: Mutex::new(None),
        }
    }
}

impl EntropySource for OsEntropySource {
    fn fill_u64(&self) -> Result<u64, UStatus> {
        let mut guard = self
            .urandom
            .lock()
            .map_err(|_| UStatus::fail(CoreUCode::Internal, "OS entropy source mutex poisoned"))?;
        let file = match guard.as_mut() {
            Some(file) => file,
            None => {
                let opened = File::open("/dev/urandom").map_err(|err| {
                    UStatus::fail(
                        CoreUCode::Unavailable,
                        format!("failed opening /dev/urandom for UUIDv7 entropy: {err}"),
                    )
                })?;
                guard.insert(opened)
            }
        };
        let mut buf = [0_u8; 8];
        file.read_exact(&mut buf).map_err(|err| {
            UStatus::fail(
                CoreUCode::Unavailable,
                format!("failed reading 8 entropy bytes from /dev/urandom: {err}"),
            )
        })?;
        Ok(u64::from_be_bytes(buf))
    }
}

fn new_agent_uuid_generator() -> UuidGenerator {
    UuidGenerator::with_providers(Arc::new(SystemWallClock), Arc::new(OsEntropySource::new()))
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_timeout<F: Future>(future: F, timeout: Duration) -> Result<F::Output, Status> {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(future);
    let deadline = Instant::now() + timeout;
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return Ok(out),
            Poll::Pending => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(Status::error(
                        UCode::DeadlineExceeded,
                        format!(
                            "transport operation timed out after {} ms",
                            timeout.as_millis()
                        ),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::park_timeout(remaining.min(Duration::from_millis(20)));
            }
        }
    }
}

fn block_on_send_timeout(mut send_fut: SendFuture<'_>, timeout: Duration) -> Status {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + timeout;
    loop {
        match Pin::new(&mut send_fut).poll(&mut cx) {
            Poll::Ready(Ok(())) => return Status::ok(),
            Poll::Ready(Err(err)) => return map_commit_error(&err),
            Poll::Pending => {
                let now = Instant::now();
                if now >= deadline {
                    return match send_fut.cancel() {
                        Exposure::NotExposed => Status::error(
                            UCode::DeadlineExceeded,
                            format!(
                                "transport send timed out before exposure after {} ms",
                                timeout.as_millis()
                            ),
                        ),
                        Exposure::Uncertain => Status::error(
                            UCode::Unknown,
                            format!(
                                "transport send timed out with uncertain exposure after {} ms",
                                timeout.as_millis()
                            ),
                        ),
                    };
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::park_timeout(remaining.min(Duration::from_millis(20)));
            }
        }
    }
}

fn map_core_code(code: CoreUCode) -> UCode {
    match code {
        CoreUCode::Ok => UCode::Ok,
        CoreUCode::Cancelled => UCode::Cancelled,
        CoreUCode::Unknown => UCode::Unknown,
        CoreUCode::InvalidArgument => UCode::InvalidArgument,
        CoreUCode::DeadlineExceeded => UCode::DeadlineExceeded,
        CoreUCode::NotFound => UCode::NotFound,
        CoreUCode::AlreadyExists => UCode::AlreadyExists,
        CoreUCode::PermissionDenied => UCode::PermissionDenied,
        CoreUCode::ResourceExhausted => UCode::ResourceExhausted,
        CoreUCode::FailedPrecondition => UCode::FailedPrecondition,
        CoreUCode::Aborted => UCode::Aborted,
        CoreUCode::OutOfRange => UCode::OutOfRange,
        CoreUCode::Unimplemented => UCode::Unimplemented,
        CoreUCode::Internal => UCode::Internal,
        CoreUCode::Unavailable => UCode::Unavailable,
        CoreUCode::DataLoss => UCode::DataLoss,
        CoreUCode::Unauthenticated => UCode::Unauthenticated,
    }
}

fn map_ustatus(status: &UStatus) -> Status {
    let code = status
        .canonical_code()
        .map_or(UCode::Unknown, map_core_code);
    let message = status
        .message()
        .map_or_else(|| status.to_string(), str::to_owned);
    Status::error(code, message)
}

fn map_commit_error(err: &CommitError) -> Status {
    let base = map_ustatus(err.status());
    match err.exposure() {
        Exposure::NotExposed => base,
        Exposure::Uncertain => Status::error(
            UCode::Unknown,
            format!(
                "uncertain send exposure ({}): {}",
                base.code.as_str(),
                base.message
            ),
        ),
    }
}

fn parse_u64_flexible(val: &JsonValue, field: &str) -> Result<u64, Status> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return s.parse::<u64>().map_err(|_| {
            Status::error(
                UCode::InvalidArgument,
                format!("'{field}' must be an unsigned 64-bit integer or decimal string"),
            )
        });
    }
    Err(Status::error(
        UCode::InvalidArgument,
        format!("'{field}' must be an unsigned 64-bit integer or decimal string"),
    ))
}

fn parse_u32_field(val: &JsonValue, field: &str) -> Result<u32, Status> {
    let raw = parse_u64_flexible(val, field)?;
    u32::try_from(raw).map_err(|_| {
        Status::error(
            UCode::InvalidArgument,
            format!("'{field}' value {raw} exceeds u32 range"),
        )
    })
}

fn parse_u16_field(val: &JsonValue, field: &str) -> Result<u16, Status> {
    let raw = parse_u64_flexible(val, field)?;
    u16::try_from(raw).map_err(|_| {
        Status::error(
            UCode::InvalidArgument,
            format!("'{field}' value {raw} exceeds u16 range"),
        )
    })
}

fn parse_u8_field(val: &JsonValue, field: &str) -> Result<u8, Status> {
    let raw = parse_u64_flexible(val, field)?;
    u8::try_from(raw).map_err(|_| {
        Status::error(
            UCode::InvalidArgument,
            format!("'{field}' value {raw} exceeds u8 range"),
        )
    })
}

fn parse_uuid_value(val: &JsonValue) -> Result<UUID, Status> {
    if let Some(s) = val.as_str() {
        return s.parse::<UUID>().map_err(|err| {
            Status::error(UCode::InvalidArgument, format!("invalid UUID '{s}': {err}"))
        });
    }
    let Some(obj) = val.as_object() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "UUID must be a hyphenated string or {msb, lsb} object",
        ));
    };
    for key in obj.keys() {
        if key != "msb" && key != "lsb" {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("unknown UUID field '{key}'"),
            ));
        }
    }
    let msb = parse_u64_flexible(
        obj.get("msb")
            .ok_or_else(|| Status::error(UCode::InvalidArgument, "UUID missing 'msb'"))?,
        "msb",
    )?;
    let lsb = parse_u64_flexible(
        obj.get("lsb")
            .ok_or_else(|| Status::error(UCode::InvalidArgument, "UUID missing 'lsb'"))?,
        "lsb",
    )?;
    Ok(UUID::from_words(msb, lsb))
}

fn parse_uuri_value(val: &JsonValue) -> Result<UUri, Status> {
    if let Some(s) = val.as_str() {
        return UUri::parse(s.as_bytes()).map_err(|err| {
            Status::error(
                UCode::InvalidArgument,
                format!("invalid UUri '{s}': {err:?}"),
            )
        });
    }
    let Some(obj) = val.as_object() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "UUri must be a URI string or JSON object",
        ));
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "authority_name"
                | "ue_id"
                | "ue_type_id"
                | "ue_instance_id"
                | "ue_version_major"
                | "resource_id"
        ) {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("unknown UUri field '{key}'"),
            ));
        }
    }
    let authority_str = match obj.get("authority_name") {
        None | Some(JsonValue::Null) => "",
        Some(JsonValue::String(s)) => s.as_str(),
        Some(_) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "UUri 'authority_name' must be a string",
            ));
        }
    };
    let authority = AuthorityName::from_utf8_bytes(authority_str.as_bytes()).map_err(|err| {
        Status::error(
            UCode::InvalidArgument,
            format!("invalid UUri authority_name '{authority_str}': {err:?}"),
        )
    })?;

    let ue_id_val = obj.get("ue_id").filter(|v| !v.is_null());
    let ue_type_val = obj.get("ue_type_id").filter(|v| !v.is_null());
    let ue_instance_val = obj.get("ue_instance_id").filter(|v| !v.is_null());
    let entity_id = match (ue_id_val, ue_type_val, ue_instance_val) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "specify either 'ue_id' or ('ue_type_id', 'ue_instance_id'), not both",
            ));
        }
        (Some(packed_val), None, None) => {
            let packed = parse_u32_field(packed_val, "ue_id")?;
            let type_id = u16::try_from(packed & 0xFFFF).unwrap_or(0);
            let instance_id = u16::try_from((packed >> 16) & 0xFFFF).unwrap_or(0);
            EntityId::from_parts(type_id, instance_id)
        }
        (None, Some(type_val), Some(instance_val)) => {
            let type_id = parse_u16_field(type_val, "ue_type_id")?;
            let instance_id = parse_u16_field(instance_val, "ue_instance_id")?;
            EntityId::from_parts(type_id, instance_id)
        }
        (None, Some(_), None) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "missing 'ue_instance_id'",
            ));
        }
        (None, None, Some(_)) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "missing 'ue_type_id'",
            ));
        }
        (None, None, None) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "UUri object requires 'ue_id' or ('ue_type_id', 'ue_instance_id')",
            ));
        }
    };

    let major_version = parse_u8_field(
        obj.get("ue_version_major").ok_or_else(|| {
            Status::error(UCode::InvalidArgument, "UUri missing 'ue_version_major'")
        })?,
        "ue_version_major",
    )?;
    let resource_id = parse_u16_field(
        obj.get("resource_id")
            .ok_or_else(|| Status::error(UCode::InvalidArgument, "UUri missing 'resource_id'"))?,
        "resource_id",
    )?;

    UUri::new(authority, entity_id, major_version, resource_id).map_err(|err| {
        Status::error(
            UCode::InvalidArgument,
            format!("invalid UUri fields: {err:?}"),
        )
    })
}

fn parse_message_type(val: &JsonValue) -> Result<UMessageType, Status> {
    if let Some(s) = val.as_str() {
        return match s {
            "UMESSAGE_TYPE_PUBLISH" | "PUBLISH" => Ok(UMessageType::Publish),
            "UMESSAGE_TYPE_NOTIFICATION" | "NOTIFICATION" => Ok(UMessageType::Notification),
            "UMESSAGE_TYPE_REQUEST" | "REQUEST" => Ok(UMessageType::Request),
            "UMESSAGE_TYPE_RESPONSE" | "RESPONSE" => Ok(UMessageType::Response),
            other => Err(Status::error(
                UCode::InvalidArgument,
                format!("unsupported message type '{other}'"),
            )),
        };
    }
    if let Some(n) = val.as_i64() {
        let raw = i32::try_from(n).map_err(|_| {
            Status::error(
                UCode::InvalidArgument,
                format!("unsupported message type integer {n}"),
            )
        })?;
        return match UMessageType::from_i32(raw) {
            Ok(Some(kind)) => Ok(kind),
            Ok(None) | Err(_) => Err(Status::error(
                UCode::InvalidArgument,
                format!("unsupported message type integer {n}"),
            )),
        };
    }
    Err(Status::error(
        UCode::InvalidArgument,
        "attributes 'type' must be a canonical UMessageType string or integer 1..=4",
    ))
}

fn parse_priority(val: &JsonValue) -> Result<i32, Status> {
    if let Some(s) = val.as_str() {
        let p = match s {
            "UPRIORITY_CS0" | "CS0" => UPriority::CS0,
            "UPRIORITY_CS1" | "CS1" => UPriority::CS1,
            "UPRIORITY_CS2" | "CS2" => UPriority::CS2,
            "UPRIORITY_CS3" | "CS3" => UPriority::CS3,
            "UPRIORITY_CS4" | "CS4" => UPriority::CS4,
            "UPRIORITY_CS5" | "CS5" => UPriority::CS5,
            "UPRIORITY_CS6" | "CS6" => UPriority::CS6,
            other => {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    format!("unsupported priority '{other}'"),
                ));
            }
        };
        return Ok(p.to_i32());
    }
    if let Some(n) = val.as_i64() {
        let n_i32 = i32::try_from(n).map_err(|_| {
            Status::error(
                UCode::InvalidArgument,
                format!("priority {n} out of i32 range"),
            )
        })?;
        return match UPriority::from_i32(n_i32) {
            Ok(Some(p)) => Ok(p.to_i32()),
            Ok(None) | Err(_) => Err(Status::error(
                UCode::InvalidArgument,
                format!("unsupported priority integer {n}"),
            )),
        };
    }
    Err(Status::error(
        UCode::InvalidArgument,
        "attributes 'priority' must be a UPriority string or integer",
    ))
}

fn parse_encoding(val: &JsonValue) -> Result<EncodingId, Status> {
    if let Some(s) = val.as_str() {
        return match s {
            "UPAYLOAD_FORMAT_UNSPECIFIED" => Ok(EncodingId(0)),
            "UPAYLOAD_FORMAT_PROTOBUF_WRAPPED_IN_ANY" => Ok(EncodingId(1)),
            "UPAYLOAD_FORMAT_PROTOBUF" => Ok(EncodingId(2)),
            "UPAYLOAD_FORMAT_JSON" => Ok(EncodingId(3)),
            "UPAYLOAD_FORMAT_SOMEIP" => Ok(EncodingId(4)),
            "UPAYLOAD_FORMAT_SOMEIP_TLV" => Ok(EncodingId(5)),
            "UPAYLOAD_FORMAT_RAW" => Ok(EncodingId(6)),
            "UPAYLOAD_FORMAT_TEXT" => Ok(EncodingId(7)),
            "UPAYLOAD_FORMAT_SHM" => Ok(EncodingId(8)),
            other => Err(Status::error(
                UCode::InvalidArgument,
                format!("unsupported payload_format/encoding '{other}'"),
            )),
        };
    }
    let id = parse_u16_field(val, "encoding")?;
    Ok(EncodingId(id))
}

fn parse_commstatus(val: &JsonValue) -> Result<UStatusCode, Status> {
    if let Some(n) = val.as_i64() {
        let raw = i32::try_from(n).map_err(|_| {
            Status::error(
                UCode::InvalidArgument,
                format!("commstatus {n} out of i32 range"),
            )
        })?;
        return Ok(UStatusCode::from_raw(raw));
    }
    if let Some(s) = val.as_str() {
        let code = match s {
            "OK" => CoreUCode::Ok,
            "CANCELLED" => CoreUCode::Cancelled,
            "UNKNOWN" => CoreUCode::Unknown,
            "INVALID_ARGUMENT" => CoreUCode::InvalidArgument,
            "DEADLINE_EXCEEDED" => CoreUCode::DeadlineExceeded,
            "NOT_FOUND" => CoreUCode::NotFound,
            "ALREADY_EXISTS" => CoreUCode::AlreadyExists,
            "PERMISSION_DENIED" => CoreUCode::PermissionDenied,
            "RESOURCE_EXHAUSTED" => CoreUCode::ResourceExhausted,
            "FAILED_PRECONDITION" => CoreUCode::FailedPrecondition,
            "ABORTED" => CoreUCode::Aborted,
            "OUT_OF_RANGE" => CoreUCode::OutOfRange,
            "UNIMPLEMENTED" => CoreUCode::Unimplemented,
            "INTERNAL" => CoreUCode::Internal,
            "UNAVAILABLE" => CoreUCode::Unavailable,
            "DATA_LOSS" => CoreUCode::DataLoss,
            "UNAUTHENTICATED" => CoreUCode::Unauthenticated,
            other => {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    format!("unsupported commstatus '{other}'"),
                ));
            }
        };
        return Ok(UStatusCode::from(code));
    }
    Err(Status::error(
        UCode::InvalidArgument,
        "attributes 'commstatus' must be a UCode string or integer",
    ))
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, Status> {
    if !hex.len().is_multiple_of(2) {
        return Err(Status::error(
            UCode::InvalidArgument,
            "HEX payload must contain an even number of hexadecimal digits",
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let (chunks, _) = bytes.as_chunks::<2>();
    for &[hi_byte, lo_byte] in chunks {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, Status> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Status::error(
            UCode::InvalidArgument,
            format!("invalid hex byte 0x{b:02x}"),
        )),
    }
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn parse_payload_value(payload: Option<&JsonValue>) -> Result<Option<Vec<u8>>, Status> {
    match payload {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => {
            if let Some(hex) = s.strip_prefix("HEX:") {
                Ok(Some(decode_hex_bytes(hex)?))
            } else if let Some(rest) = s.strip_prefix("BYTES:") {
                Ok(Some(rest.as_bytes().to_vec()))
            } else {
                Ok(Some(s.as_bytes().to_vec()))
            }
        }
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let b = parse_u8_field(item, "payload[]")?;
                out.push(b);
            }
            Ok(Some(out))
        }
        Some(_) => Err(Status::error(
            UCode::InvalidArgument,
            "payload must be a string ('HEX:...', 'BYTES:...', or UTF-8) or byte array",
        )),
    }
}

fn parse_string_list(val: &JsonValue, field: &str) -> Result<Vec<String>, Status> {
    let Some(arr) = val.as_array() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            format!("'{field}' must be an array of TCP endpoint strings"),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("'{field}' entries must be strings"),
            ));
        };
        if s.trim().is_empty() {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("'{field}' must not contain empty strings"),
            ));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_zenoh_config(data: &JsonValue) -> Result<ZenohTransportConfig, Status> {
    match data {
        JsonValue::String(raw_uri) => {
            let uri = UUri::parse(raw_uri.as_bytes()).map_err(|err| {
                Status::error(
                    UCode::InvalidArgument,
                    format!("invalid initialize_transport URI '{raw_uri}': {err:?}"),
                )
            })?;
            let auth = std::str::from_utf8(uri.authority_bytes()).map_err(|_| {
                Status::error(UCode::InvalidArgument, "URI authority is not valid UTF-8")
            })?;
            if auth.is_empty() || auth == "*" {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    "initialize_transport URI must specify a concrete non-empty authority",
                ));
            }
            Ok(ZenohTransportConfig::tcp_listener(auth, "tcp/127.0.0.1:0"))
        }
        JsonValue::Object(map) => {
            for key in map.keys() {
                if !matches!(
                    key.as_str(),
                    "authority_name"
                        | "authority"
                        | "ue_id"
                        | "ue_version_major"
                        | "resource_id"
                        | "uri"
                        | "listen_endpoints"
                        | "connect_endpoints"
                        | "connect_timeout_ms"
                ) {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        format!("unknown initialize_transport option '{key}'"),
                    ));
                }
            }
            let direct_authority = resolve_aliased_field(
                map.get("authority_name"),
                map.get("authority"),
                "authority_name",
                "authority",
            )?;
            let uri_val = map.get("uri").filter(|v| !v.is_null());
            let auth = match (direct_authority, uri_val) {
                (Some(_), Some(_)) => {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        "specify either 'authority_name'/'authority' or 'uri', not both",
                    ));
                }
                (Some(v), None) => {
                    let Some(s) = v.as_str() else {
                        return Err(Status::error(
                            UCode::InvalidArgument,
                            "'authority_name'/'authority' must be a string",
                        ));
                    };
                    s.to_owned()
                }
                (None, Some(v)) => {
                    let Some(s) = v.as_str() else {
                        return Err(Status::error(
                            UCode::InvalidArgument,
                            "'uri' must be a string",
                        ));
                    };
                    let parsed = UUri::parse(s.as_bytes()).map_err(|err| {
                        Status::error(UCode::InvalidArgument, format!("invalid 'uri': {err:?}"))
                    })?;
                    std::str::from_utf8(parsed.authority_bytes())
                        .map_err(|_| {
                            Status::error(
                                UCode::InvalidArgument,
                                "URI authority is not valid UTF-8",
                            )
                        })?
                        .to_owned()
                }
                (None, None) => {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        "initialize_transport object requires 'authority_name' (or 'uri')",
                    ));
                }
            };
            if auth.is_empty() || auth == "*" {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    "initialize_transport requires a concrete non-empty authority_name",
                ));
            }

            let mut listen_endpoints = match map.get("listen_endpoints") {
                Some(v) => parse_string_list(v, "listen_endpoints")?,
                None => Vec::new(),
            };
            let connect_endpoints = match map.get("connect_endpoints") {
                Some(v) => parse_string_list(v, "connect_endpoints")?,
                None => Vec::new(),
            };
            if listen_endpoints.is_empty() && connect_endpoints.is_empty() {
                listen_endpoints.push("tcp/127.0.0.1:0".to_owned());
            }

            let mut cfg = ZenohTransportConfig::tcp_peer(auth, listen_endpoints, connect_endpoints);
            if let Some(timeout_val) = map.get("connect_timeout_ms") {
                let Some(ms) = timeout_val.as_i64() else {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        "'connect_timeout_ms' must be an integer >= -1",
                    ));
                };
                if ms < -1 {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        "'connect_timeout_ms' must be >= -1",
                    ));
                }
                cfg.connect_timeout_ms = ms;
            }
            Ok(cfg)
        }
        _ => Err(Status::error(
            UCode::InvalidArgument,
            "initialize_transport 'data' must be a URI string or JSON object",
        )),
    }
}

fn parse_listener_filter(data: &JsonValue) -> Result<(UUri, Option<UUri>), Status> {
    let Some(map) = data.as_object() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "listener filter 'data' must be a JSON object",
        ));
    };
    let has_nested = map.contains_key("source")
        || map.contains_key("sink")
        || map.contains_key("source_filter")
        || map.contains_key("sink_filter");
    if has_nested {
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "source" | "sink" | "source_filter" | "sink_filter"
            ) {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    format!("unknown nested listener filter field '{key}'"),
                ));
            }
        }
        let source_val = resolve_aliased_field(
            map.get("source"),
            map.get("source_filter"),
            "source",
            "source_filter",
        )?
        .ok_or_else(|| {
            Status::error(
                UCode::InvalidArgument,
                "listener filter requires 'source' (or 'source_filter')",
            )
        })?;
        let source = parse_uuri_value(source_val)?;
        let sink = match resolve_aliased_field(
            map.get("sink"),
            map.get("sink_filter"),
            "sink",
            "sink_filter",
        )? {
            None => None,
            Some(v) => Some(parse_uuri_value(v)?),
        };
        Ok((source, sink))
    } else {
        let source = parse_uuri_value(data)?;
        Ok((source, None))
    }
}

fn parse_send_message(
    data: &JsonValue,
    payload: Option<&JsonValue>,
    uuid_generator: &UuidGenerator,
) -> Result<UMessage, Status> {
    let Some(root) = data.as_object() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "send 'data' must be a JSON object",
        ));
    };
    for key in root.keys() {
        if key != "attributes" && key != "payload" {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("unknown send data field '{key}'"),
            ));
        }
    }
    let Some(attrs_obj) = root.get("attributes").and_then(JsonValue::as_object) else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "send 'data' requires an 'attributes' JSON object",
        ));
    };
    for key in attrs_obj.keys() {
        if !matches!(
            key.as_str(),
            "id" | "type"
                | "source"
                | "sink"
                | "priority"
                | "ttl"
                | "permission_level"
                | "token"
                | "reqid"
                | "commstatus"
                | "traceparent"
                | "payload_format"
                | "encoding"
        ) {
            return Err(Status::error(
                UCode::InvalidArgument,
                format!("unknown attributes field '{key}'"),
            ));
        }
    }

    let kind = parse_message_type(
        attrs_obj
            .get("type")
            .ok_or_else(|| Status::error(UCode::InvalidArgument, "attributes missing 'type'"))?,
    )?;
    let id = match attrs_obj.get("id") {
        None | Some(JsonValue::Null) => {
            uuid_generator.generate().map_err(|err| map_ustatus(&err))?
        }
        Some(v) => parse_uuid_value(v)?,
    };
    let source =
        parse_uuri_value(attrs_obj.get("source").ok_or_else(|| {
            Status::error(UCode::InvalidArgument, "attributes missing 'source'")
        })?)?;
    let sink = match attrs_obj.get("sink") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_uuri_value(v)?),
    };
    let default_priority = match kind {
        UMessageType::Request | UMessageType::Response => UPriority::CS4.to_i32(),
        UMessageType::Publish | UMessageType::Notification => UPriority::CS1.to_i32(),
    };
    let priority = match attrs_obj.get("priority") {
        None | Some(JsonValue::Null) => default_priority,
        Some(v) => parse_priority(v)?,
    };
    let ttl = match attrs_obj.get("ttl") {
        None | Some(JsonValue::Null) => 0,
        Some(v) => parse_u32_field(v, "ttl")?,
    };
    let permission_level = match attrs_obj.get("permission_level") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_u32_field(v, "permission_level")?),
    };
    let token_bytes = match attrs_obj.get("token") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => {
            // Pre-validate through AuthToken so invalid credentials fail closed immediately.
            let _ = AuthToken::try_new(s.as_bytes()).map_err(|err| {
                Status::error(UCode::InvalidArgument, format!("invalid token: {err}"))
            })?;
            Some(s.as_bytes())
        }
        Some(_) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "attributes 'token' must be a string",
            ));
        }
    };
    let request_id = match attrs_obj.get("reqid") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_uuid_value(v)?),
    };
    let commstatus = match attrs_obj.get("commstatus") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(parse_commstatus(v)?),
    };
    let traceparent = match attrs_obj.get("traceparent") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.as_bytes()),
        Some(_) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "attributes 'traceparent' must be a string",
            ));
        }
    };

    let payload_bytes = parse_payload_value(payload)?;
    let explicit_encoding = match resolve_aliased_field(
        attrs_obj.get("encoding"),
        attrs_obj.get("payload_format"),
        "encoding",
        "payload_format",
    )? {
        None => None,
        Some(v) => Some(parse_encoding(v)?),
    };
    let encoding = match (&payload_bytes, explicit_encoding) {
        (Some(_), Some(enc)) => Some(enc),
        (Some(_), None) => Some(EncodingId(6)), // UPAYLOAD_FORMAT_RAW default when payload present
        (None, Some(_)) => {
            return Err(Status::error(
                UCode::InvalidArgument,
                "attributes specifies 'encoding'/'payload_format' without a payload",
            ));
        }
        (None, None) => None,
    };

    let view = UAttributesRef {
        kind: Some(kind),
        id: Some(id),
        source: Some(&source),
        sink: sink.as_ref(),
        priority,
        ttl,
        permission_level,
        token: token_bytes,
        request_id,
        commstatus,
        traceparent,
        encoding,
    };
    let attrs = UAttributes::try_from(&view).map_err(|err| {
        Status::error(
            UCode::InvalidArgument,
            format!("invalid uProtocol UAttributes: {err}"),
        )
    })?;
    UMessage::from_parts(attrs, payload_bytes).map_err(|err| {
        Status::error(
            UCode::InvalidArgument,
            format!("invalid uProtocol UMessage: {err}"),
        )
    })
}

fn uuri_to_json(uri: &UUri) -> JsonValue {
    let mut map = JsonMap::new();
    let auth = std::str::from_utf8(uri.authority_bytes()).unwrap_or_default();
    let packed_ue_id =
        (u32::from(uri.uentity_instance_id()) << 16) | u32::from(uri.uentity_type_id());
    map.insert("authority_name".to_owned(), JsonValue::from(auth));
    map.insert("ue_id".to_owned(), JsonValue::from(packed_ue_id));
    map.insert(
        "ue_version_major".to_owned(),
        JsonValue::from(uri.uentity_major_version()),
    );
    map.insert("resource_id".to_owned(), JsonValue::from(uri.resource_id()));
    JsonValue::Object(map)
}

fn message_type_str(kind: UMessageType) -> &'static str {
    match kind {
        UMessageType::Publish => "UMESSAGE_TYPE_PUBLISH",
        UMessageType::Notification => "UMESSAGE_TYPE_NOTIFICATION",
        UMessageType::Request => "UMESSAGE_TYPE_REQUEST",
        UMessageType::Response => "UMESSAGE_TYPE_RESPONSE",
    }
}

fn umessage_to_onreceive_json(msg: &UMessage) -> JsonValue {
    let attrs = msg.attributes();
    let mut id_map = JsonMap::new();
    id_map.insert(
        "msb".to_owned(),
        JsonValue::from(attrs.id().msb().to_string()),
    );
    id_map.insert(
        "lsb".to_owned(),
        JsonValue::from(attrs.id().lsb().to_string()),
    );

    let mut attrs_map = JsonMap::new();
    attrs_map.insert("id".to_owned(), JsonValue::Object(id_map));
    attrs_map.insert(
        "type".to_owned(),
        JsonValue::from(message_type_str(attrs.kind())),
    );
    attrs_map.insert("source".to_owned(), uuri_to_json(attrs.source()));
    if let Some(sink) = attrs.sink() {
        attrs_map.insert("sink".to_owned(), uuri_to_json(sink));
    }
    attrs_map.insert("priority".to_owned(), JsonValue::from(attrs.priority()));
    if attrs.ttl() != 0 {
        attrs_map.insert("ttl".to_owned(), JsonValue::from(attrs.ttl()));
    }
    if let Some(perm) = attrs.permission_level() {
        attrs_map.insert("permission_level".to_owned(), JsonValue::from(perm));
    }
    if let Some(trace) = attrs.traceparent() {
        let trace_str = match std::str::from_utf8(trace) {
            Ok(text) => text.to_owned(),
            Err(_) => format!("HEX:{}", encode_hex_bytes(trace)),
        };
        attrs_map.insert("traceparent".to_owned(), JsonValue::from(trace_str));
    }
    if let Some(enc) = attrs.encoding() {
        attrs_map.insert("encoding".to_owned(), JsonValue::from(enc.0));
    }
    if let Some(reqid) = attrs.request_id() {
        let mut req_map = JsonMap::new();
        req_map.insert("msb".to_owned(), JsonValue::from(reqid.msb().to_string()));
        req_map.insert("lsb".to_owned(), JsonValue::from(reqid.lsb().to_string()));
        attrs_map.insert("reqid".to_owned(), JsonValue::Object(req_map));
    }
    if let Some(cs) = attrs.commstatus() {
        attrs_map.insert("commstatus".to_owned(), JsonValue::from(cs.raw_code()));
    }

    let mut data_map = JsonMap::new();
    data_map.insert("attributes".to_owned(), JsonValue::Object(attrs_map));
    if let Ok(Some(bytes)) = msg.try_payload() {
        data_map.insert(
            "payload".to_owned(),
            JsonValue::from(format!("HEX:{}", encode_hex_bytes(bytes))),
        );
    }
    JsonValue::Object(data_map)
}

type NormalizedUriKey = (String, u16, u16, u8, u16);
type NormalizedFilterKey = (NormalizedUriKey, Option<NormalizedUriKey>);

fn resolve_uri_for_authority(uri: &UUri, local: &LocalAuthority) -> UUri {
    if uri.has_unnamed_authority() {
        UUri::from_packed_fields(
            local.as_authority().clone(),
            uri.entity_id(),
            uri.uentity_major_version(),
            uri.resource_id(),
        )
    } else {
        uri.clone()
    }
}

fn uri_tuple(uri: &UUri) -> NormalizedUriKey {
    (
        uri.authority().as_str().to_owned(),
        uri.uentity_type_id(),
        uri.uentity_instance_id(),
        uri.uentity_major_version(),
        uri.resource_id(),
    )
}

fn format_canonical_uri(uri: &UUri) -> String {
    format!(
        "//{}/{:X}/{:X}/{:X}/{:X}",
        uri.authority().as_str(),
        uri.uentity_type_id(),
        uri.uentity_instance_id(),
        uri.uentity_major_version(),
        uri.resource_id()
    )
}

struct NormalizedFilter {
    source: UUri,
    sink: Option<UUri>,
    key: NormalizedFilterKey,
    display_key: String,
}

fn normalize_resolved_filter(
    data: &JsonValue,
    local: &LocalAuthority,
) -> Result<NormalizedFilter, Status> {
    let (source, sink) = parse_listener_filter(data)?;
    let _validated = MessageFilter::new(&source, sink.as_ref()).map_err(|err| {
        Status::error(
            UCode::InvalidArgument,
            format!("invalid listener filter: {err}"),
        )
    })?;
    let resolved_source = resolve_uri_for_authority(&source, local);
    let resolved_sink = sink.as_ref().map(|s| resolve_uri_for_authority(s, local));
    let key = (
        uri_tuple(&resolved_source),
        resolved_sink.as_ref().map(uri_tuple),
    );
    let display_key = match &resolved_sink {
        Some(snk) => format!(
            "source={},sink={}",
            format_canonical_uri(&resolved_source),
            format_canonical_uri(snk)
        ),
        None => format!("source={}", format_canonical_uri(&resolved_source)),
    };
    Ok(NormalizedFilter {
        source,
        sink,
        key,
        display_key,
    })
}

/// Snapshot of one inbound message received through a live Zenoh `UListener`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// Canonical normalized registration filter key that received the message.
    pub filter_key: String,
    /// Decoded uProtocol attributes.
    pub attributes: UAttributes,
    /// Decoded payload bytes, if present.
    pub payload: Option<Vec<u8>>,
    /// Wire-ready `onreceive` `data` JSON object.
    pub onreceive_data: JsonValue,
}

#[derive(Debug)]
struct InboundEntry {
    registration_id: u64,
    message: ReceivedMessage,
}

#[derive(Debug, Default)]
struct InboundQueueState {
    active_generation: u64,
    active_registrations: BTreeSet<u64>,
    messages: VecDeque<InboundEntry>,
    dropped_full: u64,
}

#[derive(Debug)]
struct InboundMailbox {
    state: Mutex<InboundQueueState>,
    ready: Condvar,
}

impl InboundMailbox {
    fn new() -> Self {
        Self {
            state: Mutex::new(InboundQueueState::default()),
            ready: Condvar::new(),
        }
    }

    fn advance_generation(&self, new_generation: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.active_generation = new_generation;
            guard.active_registrations.clear();
            guard.messages.clear();
        }
    }

    fn activate_registration(&self, generation: u64, registration_id: u64) {
        if let Ok(mut guard) = self.state.lock()
            && guard.active_generation == generation
        {
            guard.active_registrations.insert(registration_id);
        }
    }

    fn retire_registration(&self, registration_id: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.active_registrations.remove(&registration_id);
            guard
                .messages
                .retain(|entry| entry.registration_id != registration_id);
        }
    }

    fn push(&self, generation: u64, registration_id: u64, item: ReceivedMessage) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.active_generation != generation
                || !guard.active_registrations.contains(&registration_id)
            {
                return;
            }
            if guard.messages.len() >= MAX_INBOUND_QUEUE {
                guard.dropped_full = guard.dropped_full.saturating_add(1);
            } else {
                guard.messages.push_back(InboundEntry {
                    registration_id,
                    message: item,
                });
                self.ready.notify_all();
            }
        }
    }

    fn try_pop(&self) -> Option<ReceivedMessage> {
        let mut guard = self.state.lock().ok()?;
        guard.messages.pop_front().map(|entry| entry.message)
    }

    fn pop_timeout(&self, timeout: Duration) -> Option<ReceivedMessage> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.state.lock().ok()?;
        loop {
            if let Some(entry) = guard.messages.pop_front() {
                return Some(entry.message);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline.saturating_duration_since(now);
            let Ok((next_guard, _)) = self.ready.wait_timeout(guard, remaining) else {
                return None;
            };
            guard = next_guard;
        }
    }

    fn has_pending(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|guard| !guard.messages.is_empty())
    }
}

struct QueueingListener {
    generation: u64,
    registration_id: u64,
    filter_key: String,
    mailbox: Arc<InboundMailbox>,
}

impl QueueingListener {
    fn enqueue(&self, message: UMessage) {
        let attributes = message.attributes().clone();
        let payload = message.try_payload().ok().flatten().map(<[u8]>::to_vec);
        let onreceive_data = umessage_to_onreceive_json(&message);
        self.mailbox.push(
            self.generation,
            self.registration_id,
            ReceivedMessage {
                filter_key: self.filter_key.clone(),
                attributes,
                payload,
                onreceive_data,
            },
        );
    }
}

impl UListener for QueueingListener {
    fn on_receive(&self, message: UMessage) -> BoxFuture<'_, ()> {
        self.enqueue(message);
        Box::pin(async {})
    }

    fn try_on_receive(&self, message: UMessage) -> Result<(), UMessage> {
        self.enqueue(message);
        Ok(())
    }
}

struct ActiveRegistration {
    handle: ListenerHandle,
    guards: Vec<ListenerGuard>,
}

struct LiveZenohHandle {
    /// Trait-object handle used for all `UTransport` operations (`send`, `register_listener`).
    transport: Arc<dyn UTransport>,
    /// Concrete handle retained strictly for deterministic locator discovery, readiness
    /// checks, local authority normalization, and explicit session close on teardown.
    concrete: Arc<ZenohTransport>,
}

/// Live Zenoh `Arc<dyn UTransport>` backend for `up-tck-agent`.
pub struct ZenohBackend {
    live: Option<LiveZenohHandle>,
    generation: u64,
    next_handle: u64,
    registrations: BTreeMap<NormalizedFilterKey, ActiveRegistration>,
    mailbox: Arc<InboundMailbox>,
    uuid_generator: Box<UuidGenerator>,
    op_timeout: Duration,
}

impl fmt::Debug for ZenohBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZenohBackend")
            .field("initialized", &self.live.is_some())
            .field("generation", &self.generation)
            .field("active_registrations", &self.registrations.len())
            .field("active_guards", &self.active_guard_count())
            .field("op_timeout", &self.op_timeout)
            .finish()
    }
}

impl Default for ZenohBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ZenohBackend {
    /// Creates an uninitialized Zenoh backend. Call `initialize_transport` before
    /// `send`, `register_listener`, or `unregister_listener`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            live: None,
            generation: 0,
            next_handle: 1,
            registrations: BTreeMap::new(),
            mailbox: Arc::new(InboundMailbox::new()),
            uuid_generator: Box::new(new_agent_uuid_generator()),
            op_timeout: DEFAULT_OP_TIMEOUT,
        }
    }

    /// Returns the total number of retained [`ListenerGuard`] instances across all
    /// active registrations.
    #[must_use]
    pub fn active_guard_count(&self) -> usize {
        self.registrations
            .values()
            .map(|reg| reg.guards.len())
            .sum()
    }

    /// Returns the live listening TCP locators bound by the initialized Zenoh session.
    ///
    /// # Errors
    ///
    /// Returns `FAILED_PRECONDITION` when not initialized or `INTERNAL` on query error.
    pub fn listening_locators(&self) -> Result<Vec<String>, Status> {
        let Some(live) = &self.live else {
            return Err(Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized",
            ));
        };
        live.concrete
            .listening_locators()
            .map_err(|err| Status::error(UCode::Internal, format!("listening_locators: {err}")))
    }

    /// Waits up to `timeout` for Zenoh routing to match a subscriber for `(kind, source, sink)`.
    ///
    /// # Errors
    ///
    /// Returns `FAILED_PRECONDITION` when not initialized or `INTERNAL` on Zenoh error.
    pub fn wait_for_matching_subscriber(
        &self,
        kind: UMessageType,
        source: &UUri,
        sink: Option<&UUri>,
        timeout: Duration,
    ) -> Result<bool, Status> {
        let Some(live) = &self.live else {
            return Err(Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized",
            ));
        };
        live.concrete
            .wait_for_matching_subscriber(kind, source, sink, timeout)
            .map_err(|err| {
                Status::error(
                    UCode::Internal,
                    format!("wait_for_matching_subscriber failed: {err}"),
                )
            })
    }

    /// Blocks up to `timeout` for the next received message delivered through any
    /// active `UListener` registered on this backend.
    #[must_use]
    pub fn recv_message_timeout(&self, timeout: Duration) -> Option<ReceivedMessage> {
        self.mailbox.pop_timeout(timeout)
    }

    fn teardown_guards(guards: Vec<ListenerGuard>, timeout: Duration) -> Status {
        let mut first_error: Option<Status> = None;
        for guard in guards {
            let res = match block_on_timeout(guard.unregister(), timeout) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(status)) if status.canonical_code() == Some(CoreUCode::NotFound) => Ok(()),
                Ok(Err(status)) => Err(map_ustatus(&status)),
                Err(timeout_status) => {
                    let _ = guard.revoke();
                    Err(timeout_status)
                }
            };
            drop(guard);
            if let Err(err) = res
                && first_error.is_none()
            {
                first_error = Some(err);
            }
        }
        first_error.unwrap_or_else(Status::ok)
    }

    fn close_live(&mut self) {
        let all_guards: Vec<ListenerGuard> = std::mem::take(&mut self.registrations)
            .into_values()
            .flat_map(|reg| reg.guards)
            .collect();
        let _ = Self::teardown_guards(all_guards, self.op_timeout);
        if let Some(live) = self.live.take() {
            drop(live.transport);
            if let Ok(owned) = Arc::try_unwrap(live.concrete) {
                let _ = owned.close();
            }
        }
    }
}

impl Drop for ZenohBackend {
    fn drop(&mut self) {
        let retired = self.generation.saturating_add(1);
        self.generation = retired;
        self.mailbox.advance_generation(retired);
        self.close_live();
    }
}

impl TransportBackend for ZenohBackend {
    fn transport_kind(&self) -> TransportKind {
        TransportKind::Zenoh
    }

    fn initialize_transport(&mut self, data: &JsonValue) -> Status {
        let cfg = match parse_zenoh_config(data) {
            Ok(cfg) => cfg,
            Err(status) => return status,
        };
        let codec: Arc<dyn AttributesCodec> = Arc::new(ProtobufAttributesCodec::CURRENT);
        let concrete = match ZenohTransport::open_with_codec(cfg, codec) {
            Ok(t) => Arc::new(t),
            Err(err) => {
                return Status::error(
                    UCode::Internal,
                    format!("ZenohTransport::open_with_codec failed: {err}"),
                );
            }
        };
        let locators = concrete.listening_locators().unwrap_or_default();
        let transport: Arc<dyn UTransport> = Arc::clone(&concrete) as Arc<dyn UTransport>;

        // Atomically retire the previous transport generation: advance the
        // mailbox generation (blocking racing callbacks and discarding all
        // stale queued events), drop all prior guards, clear the listener
        // table, close the old session, and perform a final mailbox sweep.
        let next_gen = self.generation.saturating_add(1);
        self.generation = next_gen;
        self.mailbox.advance_generation(next_gen);
        self.close_live();
        self.mailbox.advance_generation(next_gen);
        self.live = Some(LiveZenohHandle {
            transport,
            concrete,
        });

        if locators.is_empty() {
            Status::ok()
        } else {
            Status {
                code: UCode::Ok,
                message: format!("listening={}", locators.join(",")),
            }
        }
    }

    fn send(&mut self, data: &JsonValue, payload: Option<&JsonValue>) -> Status {
        let Some(live) = &self.live else {
            return Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized; call initialize_transport first",
            );
        };
        let message = match parse_send_message(data, payload, &self.uuid_generator) {
            Ok(msg) => msg,
            Err(status) => return status,
        };
        block_on_send_timeout(live.transport.send(message), self.op_timeout)
    }

    fn register_listener(&mut self, data: &JsonValue) -> Result<ListenerHandle, Status> {
        let Some(live) = &self.live else {
            return Err(Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized; call initialize_transport first",
            ));
        };
        let normalized = normalize_resolved_filter(data, live.concrete.local_authority_name())?;
        if self.registrations.contains_key(&normalized.key) {
            return Err(Status::error(
                UCode::AlreadyExists,
                format!("listener already registered for {}", normalized.display_key),
            ));
        }

        let handle_id = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.mailbox
            .activate_registration(self.generation, handle_id);

        let listener: Arc<dyn UListener> = Arc::new(QueueingListener {
            generation: self.generation,
            registration_id: handle_id,
            filter_key: normalized.display_key.clone(),
            mailbox: Arc::clone(&self.mailbox),
        });
        let reg_res = block_on_timeout(
            live.transport.register_listener(
                &normalized.source,
                normalized.sink.as_ref(),
                listener,
            ),
            self.op_timeout,
        );
        let guard = match reg_res {
            Ok(Ok(guard)) => guard,
            Ok(Err(err)) => {
                self.mailbox.retire_registration(handle_id);
                return Err(map_ustatus(&err));
            }
            Err(timeout_status) => {
                self.mailbox.retire_registration(handle_id);
                return Err(timeout_status);
            }
        };

        let handle = ListenerHandle(handle_id);
        self.registrations.insert(
            normalized.key,
            ActiveRegistration {
                handle,
                guards: vec![guard],
            },
        );
        Ok(handle)
    }

    fn unregister_listener(&mut self, data: &JsonValue) -> Status {
        let Some(live) = &self.live else {
            return Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized; call initialize_transport first",
            );
        };
        // Validate and normalize the resolved filter strictly BEFORE lookup so
        // invalid URIs always return `INVALID_ARGUMENT` rather than `NOT_FOUND`.
        let normalized = match normalize_resolved_filter(data, live.concrete.local_authority_name())
        {
            Ok(n) => n,
            Err(status) => return status,
        };
        // Remove from the local table BEFORE teardown so even a failing backend
        // teardown never leaves a desynchronized stale entry behind.
        let Some(reg) = self.registrations.remove(&normalized.key) else {
            return Status::error(
                UCode::NotFound,
                format!("no active listener found for {}", normalized.display_key),
            );
        };
        self.mailbox.retire_registration(reg.handle.0);
        let status = Self::teardown_guards(reg.guards, self.op_timeout);
        self.mailbox.retire_registration(reg.handle.0);
        status
    }

    fn active_listener_count(&self) -> usize {
        self.registrations.len()
    }

    fn try_recv_onreceive(&mut self) -> Option<JsonValue> {
        self.mailbox.try_pop().map(|msg| msg.onreceive_data)
    }

    fn has_live_listeners(&self) -> bool {
        self.active_guard_count() > 0 || self.mailbox.has_pending()
    }
}

/// Top-level transport backend dispatcher for the `up-tck-agent` CLI binary.
///
/// Wires [`TransportKind::Zenoh`] to [`ZenohBackend`] over real
/// `Arc<dyn up_rust::UTransport>`, while keeping unwired transports fail-closed
/// (`UNIMPLEMENTED`).
#[derive(Debug)]
pub enum AgentBackend {
    /// Live Zenoh `Arc<dyn UTransport>` + `ProtobufAttributesCodec` backend.
    Zenoh(ZenohBackend),
    /// Fail-closed unwired placeholder for transports not yet wired into `up-tck-agent`.
    Unwired(UnwiredBackend),
}

impl AgentBackend {
    /// Constructs the backend for `kind`.
    #[must_use]
    pub fn new(kind: TransportKind) -> Self {
        match kind {
            TransportKind::Zenoh => Self::Zenoh(ZenohBackend::new()),
            other => Self::Unwired(UnwiredBackend::new(other)),
        }
    }
}

impl TransportBackend for AgentBackend {
    fn transport_kind(&self) -> TransportKind {
        match self {
            Self::Zenoh(b) => b.transport_kind(),
            Self::Unwired(b) => b.transport_kind(),
        }
    }

    fn initialize_transport(&mut self, data: &JsonValue) -> Status {
        match self {
            Self::Zenoh(b) => b.initialize_transport(data),
            Self::Unwired(b) => b.initialize_transport(data),
        }
    }

    fn send(&mut self, data: &JsonValue, payload: Option<&JsonValue>) -> Status {
        match self {
            Self::Zenoh(b) => b.send(data, payload),
            Self::Unwired(b) => b.send(data, payload),
        }
    }

    fn register_listener(&mut self, data: &JsonValue) -> Result<ListenerHandle, Status> {
        match self {
            Self::Zenoh(b) => b.register_listener(data),
            Self::Unwired(b) => b.register_listener(data),
        }
    }

    fn unregister_listener(&mut self, data: &JsonValue) -> Status {
        match self {
            Self::Zenoh(b) => b.unregister_listener(data),
            Self::Unwired(b) => b.unregister_listener(data),
        }
    }

    fn active_listener_count(&self) -> usize {
        match self {
            Self::Zenoh(b) => b.active_listener_count(),
            Self::Unwired(b) => b.active_listener_count(),
        }
    }

    fn try_recv_onreceive(&mut self) -> Option<JsonValue> {
        match self {
            Self::Zenoh(b) => b.try_recv_onreceive(),
            Self::Unwired(b) => b.try_recv_onreceive(),
        }
    }

    fn has_live_listeners(&self) -> bool {
        match self {
            Self::Zenoh(b) => b.has_live_listeners(),
            Self::Unwired(b) => b.has_live_listeners(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn shared_arc_listener_refcount_delivers_once_survives_first_guard_and_silences_after_last_guard()
     {
        let codec: Arc<dyn AttributesCodec> = Arc::new(ProtobufAttributesCodec::CURRENT);
        let rx_concrete = Arc::new(
            ZenohTransport::open_with_codec(
                ZenohTransportConfig::tcp_listener("tck.refcount.rx", "tcp/127.0.0.1:0"),
                Arc::clone(&codec),
            )
            .expect("open rx transport"),
        );
        let locator = rx_concrete
            .listening_locators()
            .expect("rx locators")
            .into_iter()
            .next()
            .expect("ephemeral locator");
        let tx_concrete = Arc::new(
            ZenohTransport::open_with_codec(
                ZenohTransportConfig::tcp_connector("tck.refcount.tx", locator),
                codec,
            )
            .expect("open tx transport"),
        );

        let rx_transport: Arc<dyn UTransport> = Arc::clone(&rx_concrete) as Arc<dyn UTransport>;
        let tx_transport: Arc<dyn UTransport> = Arc::clone(&tx_concrete) as Arc<dyn UTransport>;

        let mailbox = Arc::new(InboundMailbox::new());
        mailbox.advance_generation(1);
        mailbox.activate_registration(1, 1);

        // Register the EXACT SAME `Arc<dyn UListener>` allocation twice with an
        // equivalent resolved filter.
        let shared_listener: Arc<dyn UListener> = Arc::new(QueueingListener {
            generation: 1,
            registration_id: 1,
            filter_key: "source=//tck.refcount.tx/2/1/1/8002".to_owned(),
            mailbox: Arc::clone(&mailbox),
        });
        let filter_a = UUri::parse(b"//tck.refcount.tx/2/1/1/8002").expect("filter_a");
        let filter_b = UUri::parse(b"up://tck.refcount.tx/2/1/1/8002").expect("filter_b");

        let guard1 = block_on_timeout(
            rx_transport.register_listener(&filter_a, None, Arc::clone(&shared_listener)),
            DEFAULT_OP_TIMEOUT,
        )
        .expect("reg1 timeout")
        .expect("reg1 ok");
        let guard2 = block_on_timeout(
            rx_transport.register_listener(&filter_b, None, Arc::clone(&shared_listener)),
            DEFAULT_OP_TIMEOUT,
        )
        .expect("reg2 timeout")
        .expect("reg2 ok");

        // Equivalent filter + identical Arc allocation must share one ListenerId.
        assert_eq!(guard1.id(), guard2.id());

        assert!(
            tx_concrete
                .wait_for_matching_subscriber(
                    UMessageType::Publish,
                    &filter_a,
                    None,
                    Duration::from_secs(5),
                )
                .expect("wait match")
        );

        let uuid_gen = new_agent_uuid_generator();
        let make_msg = |body: &[u8]| {
            let attrs = UAttributes::publish(uuid_gen.generate().expect("uuid"), filter_a.clone())
                .expect("attrs")
                .with_priority(UPriority::CS1)
                .with_encoding(EncodingId(6));
            UMessage::from_parts(attrs, Some(body.to_vec())).expect("umessage")
        };

        // 1. Single publish while both guards are live must deliver EXACTLY ONCE (never twice).
        assert!(
            block_on_send_timeout(tx_transport.send(make_msg(b"one")), DEFAULT_OP_TIMEOUT).is_ok()
        );
        let first = mailbox
            .pop_timeout(Duration::from_secs(3))
            .expect("first delivery");
        assert_eq!(first.payload.as_deref(), Some(b"one".as_slice()));
        assert!(
            mailbox.pop_timeout(Duration::from_millis(250)).is_none(),
            "shared Arc refcounted registration must deliver exactly 1 callback, not 2"
        );

        // 2. Dropping guard 1 leaves refcount == 1 -> delivery MUST continue.
        drop(guard1);
        assert!(
            block_on_send_timeout(tx_transport.send(make_msg(b"two")), DEFAULT_OP_TIMEOUT).is_ok()
        );
        let second = mailbox
            .pop_timeout(Duration::from_secs(3))
            .expect("second delivery after dropping guard 1");
        assert_eq!(second.payload.as_deref(), Some(b"two".as_slice()));

        // 3. Unregistering and dropping guard 2 drops refcount to 0 -> complete silence.
        block_on_timeout(guard2.unregister(), DEFAULT_OP_TIMEOUT)
            .expect("unreg2 timeout")
            .expect("unreg2 ok");
        drop(guard2);

        assert!(
            block_on_send_timeout(tx_transport.send(make_msg(b"three")), DEFAULT_OP_TIMEOUT)
                .is_ok()
        );
        assert!(
            mailbox.pop_timeout(Duration::from_millis(300)).is_none(),
            "no delivery permitted after final refcounted guard drops"
        );

        drop(tx_transport);
        drop(rx_transport);
        if let Ok(t) = Arc::try_unwrap(tx_concrete) {
            let _ = t.close();
        }
        if let Ok(r) = Arc::try_unwrap(rx_concrete) {
            let _ = r.close();
        }
    }

    #[test]
    fn send_timeout_samples_post_cancel_exposure_witness() {
        // 1. Pre-exposure timeout (`Exposure::NotExposed`) returns `DEADLINE_EXCEEDED`.
        let pre_fut = SendFuture::not_exposed(Box::pin(std::future::pending()));
        let pre_status = block_on_send_timeout(pre_fut, Duration::ZERO);
        assert_eq!(pre_status.code, UCode::DeadlineExceeded, "{pre_status:?}");

        // 2. Uncertain post-exposure timeout (`Exposure::Uncertain`) returns `UNKNOWN`.
        let post_fut = SendFuture::new(
            Box::pin(std::future::pending()),
            Arc::new(AtomicBool::new(true)),
        );
        let post_status = block_on_send_timeout(post_fut, Duration::ZERO);
        assert_eq!(post_status.code, UCode::Unknown, "{post_status:?}");

        // 3. Live Zenoh send hitting a zero-duration deadline after handoff MUST report
        //    `UNKNOWN` (never `DEADLINE_EXCEEDED`) when exposure settled `Uncertain`.
        let mut rx = ZenohBackend::new();
        let mut tx = ZenohBackend::new();
        assert!(
            rx.initialize_transport(&json!({
                "authority_name": "tck.to.rx",
                "listen_endpoints": ["tcp/127.0.0.1:0"]
            }))
            .is_ok()
        );
        let locator = rx.listening_locators().expect("locators")[0].clone();
        assert!(
            tx.initialize_transport(&json!({
                "authority_name": "tck.to.tx",
                "connect_endpoints": [locator]
            }))
            .is_ok()
        );
        let topic = "//tck.to.tx/2/1/1/8009";
        let topic_uri = UUri::parse(topic.as_bytes()).expect("topic");
        assert!(rx.register_listener(&json!({"source": topic})).is_ok());
        assert!(
            tx.wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait match")
        );

        tx.op_timeout = Duration::ZERO;
        let status = tx.send(
            &json!({
                "attributes": {
                    "type": "PUBLISH",
                    "source": topic
                }
            }),
            Some(&json!("HEX:1234")),
        );
        if rx.recv_message_timeout(Duration::from_secs(2)).is_some() {
            assert_ne!(
                status.code,
                UCode::DeadlineExceeded,
                "exposed send hitting deadline must NEVER report DEADLINE_EXCEEDED: {status:?}"
            );
            assert!(
                matches!(status.code, UCode::Ok | UCode::Unknown),
                "exposed send must return OK or UNKNOWN, got: {status:?}"
            );
        } else {
            assert_eq!(status.code, UCode::DeadlineExceeded, "{status:?}");
        }
    }

    #[test]
    fn unregister_reconciles_local_table_even_when_teardown_times_out() {
        let mut rx = ZenohBackend::new();
        assert!(
            rx.initialize_transport(&json!({
                "authority_name": "tck.teardown.rx",
                "listen_endpoints": ["tcp/127.0.0.1:0"]
            }))
            .is_ok()
        );
        let filter = json!({"source": "//tck.teardown.tx/2/1/1/8010"});
        assert!(rx.register_listener(&filter).is_ok());
        assert_eq!(rx.active_listener_count(), 1);

        // Force zero op_timeout during unregister so teardown may return DEADLINE_EXCEEDED;
        // regardless of whether unregister returns OK or DEADLINE_EXCEEDED, the local table
        // MUST be reconciled immediately so retry returns NOT_FOUND and re-register returns OK.
        rx.op_timeout = Duration::ZERO;
        let first_unreg = rx.unregister_listener(&filter);
        assert!(
            matches!(first_unreg.code, UCode::Ok | UCode::DeadlineExceeded),
            "{first_unreg:?}"
        );
        assert_eq!(rx.active_listener_count(), 0);
        assert_eq!(rx.active_guard_count(), 0);

        rx.op_timeout = DEFAULT_OP_TIMEOUT;
        let retry_unreg = rx.unregister_listener(&filter);
        assert_eq!(retry_unreg.code, UCode::NotFound, "{retry_unreg:?}");
        let rereg = rx.register_listener(&filter);
        assert!(
            rereg.is_ok(),
            "re-register after reconciled teardown must succeed: {rereg:?}"
        );
    }

    #[test]
    fn parse_encoding_maps_all_published_payload_formats_and_rejects_unknown() {
        let published = [
            ("UPAYLOAD_FORMAT_UNSPECIFIED", 0_u16),
            ("UPAYLOAD_FORMAT_PROTOBUF_WRAPPED_IN_ANY", 1),
            ("UPAYLOAD_FORMAT_PROTOBUF", 2),
            ("UPAYLOAD_FORMAT_JSON", 3),
            ("UPAYLOAD_FORMAT_SOMEIP", 4),
            ("UPAYLOAD_FORMAT_SOMEIP_TLV", 5),
            ("UPAYLOAD_FORMAT_RAW", 6),
            ("UPAYLOAD_FORMAT_TEXT", 7),
            ("UPAYLOAD_FORMAT_SHM", 8),
        ];
        for (name, expected) in published {
            assert_eq!(
                parse_encoding(&json!(name)),
                Ok(EncodingId(expected)),
                "published format '{name}' must map to {expected}"
            );
        }
        for unknown in [
            "UPAYLOAD_FORMAT_UNKNOWN",
            "UPAYLOAD_FORMAT_CBOR",
            "TEXT",
            "RAW",
            "UNSPECIFIED",
            "",
        ] {
            let err = parse_encoding(&json!(unknown)).expect_err("unknown format must fail");
            assert_eq!(err.code, UCode::InvalidArgument, "for '{unknown}': {err:?}");
        }
    }

    #[test]
    fn independent_uuid_generators_at_same_millisecond_and_ordinal_produce_distinct_ids() {
        struct FixedClock(Mutex<Option<u64>>);
        impl up_rust::platform::WallClock for FixedClock {
            fn now_ms(&self) -> Option<u64> {
                *self.0.lock().ok()?
            }
        }

        const FIXED_MS: u64 = 1_798_851_970_000;
        const RAND_B_MASK: u64 = (1_u64 << 62) - 1;

        let clock_a = Arc::new(FixedClock(Mutex::new(Some(FIXED_MS))));
        let clock_b = Arc::new(FixedClock(Mutex::new(Some(FIXED_MS))));
        let gen_a =
            UuidGenerator::with_providers(clock_a.clone(), Arc::new(OsEntropySource::new()));
        let gen_b = UuidGenerator::with_providers(clock_b, Arc::new(OsEntropySource::new()));

        for ordinal in 0_u64..16 {
            let id_a = gen_a.generate().expect("gen_a uuid");
            let id_b = gen_b.generate().expect("gen_b uuid");
            assert!(id_a.is_uprotocol());
            assert!(id_b.is_uprotocol());
            assert_eq!(id_a.timestamp_ms(), FIXED_MS);
            assert_eq!(id_b.timestamp_ms(), FIXED_MS);
            assert_eq!(id_a.msb() & 0x0FFF, ordinal);
            assert_eq!(id_b.msb() & 0x0FFF, ordinal);
            assert_ne!(
                id_a, id_b,
                "independent generators at same ms and ordinal {ordinal} must not collide"
            );
            assert_ne!(
                id_a.lsb() & RAND_B_MASK,
                id_b.lsb() & RAND_B_MASK,
                "rand_b entropy must differ across independent generators at ordinal {ordinal}"
            );
        }

        // Fallible clock: missing clock and rollback both fail closed without minting an ID.
        *clock_a.0.lock().expect("lock") = None;
        let missing_err = gen_a
            .generate()
            .expect_err("unavailable clock must fail closed");
        assert_eq!(
            map_ustatus(&missing_err).code,
            UCode::FailedPrecondition,
            "{missing_err:?}"
        );
        *clock_a.0.lock().expect("lock") = Some(FIXED_MS - 1);
        let rollback_err = gen_a
            .generate()
            .expect_err("clock rollback must fail closed");
        assert_eq!(
            map_ustatus(&rollback_err).code,
            UCode::FailedPrecondition,
            "{rollback_err:?}"
        );
    }

    #[test]
    fn parse_send_message_enforces_strict_encoding_alias_rules() {
        let uuid_gen = new_agent_uuid_generator();
        let topic = "//tck.unit.tx/2/1/1/8001";
        let body = json!("HEX:0001ff");

        // Null primary encoding must not shadow valid payload_format.
        let null_primary_pb = parse_send_message(
            &json!({
                "attributes": {
                    "type": 1,
                    "source": topic,
                    "encoding": null,
                    "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
                }
            }),
            Some(&body),
            &uuid_gen,
        )
        .expect("null encoding with valid payload_format must succeed");
        assert_eq!(null_primary_pb.attributes().encoding(), Some(EncodingId(2)));

        // Null primary encoding must not shadow an unknown payload_format.
        let null_primary_bad = parse_send_message(
            &json!({
                "attributes": {
                    "type": 1,
                    "source": topic,
                    "encoding": null,
                    "payload_format": "UNKNOWN_FORMAT"
                }
            }),
            Some(&body),
            &uuid_gen,
        )
        .expect_err("null encoding with unknown payload_format must fail closed");
        assert_eq!(null_primary_bad.code, UCode::InvalidArgument);

        // Explicit concrete primary encoding + null secondary preserves explicit 0.
        let explicit_zero = parse_send_message(
            &json!({
                "attributes": {
                    "type": 1,
                    "source": topic,
                    "encoding": 0,
                    "payload_format": null
                }
            }),
            Some(&body),
            &uuid_gen,
        )
        .expect("explicit encoding 0 with null payload_format must succeed");
        assert_eq!(explicit_zero.attributes().encoding(), Some(EncodingId(0)));

        // Concrete encoding + unknown/conflicting/duplicate payload_format all fail closed.
        for second in [
            json!("UNKNOWN_FORMAT"),
            json!("UPAYLOAD_FORMAT_PROTOBUF"),
            json!("UPAYLOAD_FORMAT_UNSPECIFIED"),
        ] {
            let err = parse_send_message(
                &json!({
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": 0,
                        "payload_format": second
                    }
                }),
                Some(&body),
                &uuid_gen,
            )
            .expect_err("two non-null encoding spellings must fail closed");
            assert_eq!(err.code, UCode::InvalidArgument, "{err:?}");
        }

        // Malformed primary encoding + null secondary still fails closed.
        let bad_primary = parse_send_message(
            &json!({
                "attributes": {
                    "type": 1,
                    "source": topic,
                    "encoding": "UNKNOWN_FORMAT",
                    "payload_format": null
                }
            }),
            Some(&body),
            &uuid_gen,
        )
        .expect_err("malformed primary encoding must fail closed");
        assert_eq!(bad_primary.code, UCode::InvalidArgument);

        // Both null with payload defaults to RAW (6).
        let both_null = parse_send_message(
            &json!({
                "attributes": {
                    "type": 1,
                    "source": topic,
                    "encoding": null,
                    "payload_format": null
                }
            }),
            Some(&body),
            &uuid_gen,
        )
        .expect("both null with payload defaults to RAW");
        assert_eq!(both_null.attributes().encoding(), Some(EncodingId(6)));
    }

    #[test]
    fn parse_listener_filter_enforces_strict_source_and_sink_alias_rules() {
        let src = "//tck.unit.tx/2/1/1/8001";
        let snk = "//tck.unit.rx/2/1/1/0";
        let expected_src = UUri::parse(src.as_bytes()).expect("src uri");
        let expected_snk = UUri::parse(snk.as_bytes()).expect("snk uri");

        // Null primary sink must not shadow sink_filter.
        assert_eq!(
            parse_listener_filter(&json!({"source": src, "sink": null, "sink_filter": snk})),
            Ok((expected_src.clone(), Some(expected_snk.clone())))
        );
        // Null secondary sink_filter does not conflict with concrete sink.
        assert_eq!(
            parse_listener_filter(&json!({"source": src, "sink": snk, "sink_filter": null})),
            Ok((expected_src.clone(), Some(expected_snk.clone())))
        );
        // Both sink spellings null resolves to None.
        assert_eq!(
            parse_listener_filter(&json!({"source": src, "sink": null, "sink_filter": null})),
            Ok((expected_src.clone(), None))
        );
        // Null primary sink must not hide malformed sink_filter.
        let bad_sink =
            parse_listener_filter(&json!({"source": src, "sink": null, "sink_filter": false}))
                .expect_err("malformed sink_filter behind null sink must fail");
        assert_eq!(bad_sink.code, UCode::InvalidArgument);

        // Two non-null sink spellings fail closed even when identical or secondary invalid.
        for second in [
            json!(snk),
            json!("//tck.unit.rx/FFFF/FFFF/FF/FFFF"),
            json!(false),
        ] {
            let err =
                parse_listener_filter(&json!({"source": src, "sink": snk, "sink_filter": second}))
                    .expect_err("two non-null sink spellings must fail closed");
            assert_eq!(err.code, UCode::InvalidArgument, "{err:?}");
        }

        // Null primary source must not shadow source_filter.
        assert_eq!(
            parse_listener_filter(&json!({"source": null, "source_filter": src})),
            Ok((expected_src.clone(), None))
        );
        // Null secondary source_filter does not conflict with concrete source.
        assert_eq!(
            parse_listener_filter(&json!({"source": src, "source_filter": null})),
            Ok((expected_src, None))
        );
        // Both source spellings null fails closed.
        let missing_src = parse_listener_filter(&json!({"source": null, "source_filter": null}))
            .expect_err("both source spellings null must fail");
        assert_eq!(missing_src.code, UCode::InvalidArgument);
        // Two non-null source spellings fail closed.
        for second in [json!(src), json!("//tck.unit.tx/2/1/1/8002"), json!(false)] {
            let err = parse_listener_filter(&json!({"source": src, "source_filter": second}))
                .expect_err("two non-null source spellings must fail closed");
            assert_eq!(err.code, UCode::InvalidArgument, "{err:?}");
        }
    }

    #[test]
    fn parse_zenoh_config_and_uuri_enforce_strict_alias_rules() {
        // authority_name / authority / uri alias rules in initialize_transport config.
        let from_alias = parse_zenoh_config(&json!({
            "authority_name": null,
            "authority": "tck.cfg.alias"
        }))
        .expect("null authority_name with concrete authority must succeed");
        assert_eq!(from_alias.local_authority, "tck.cfg.alias");

        let from_primary = parse_zenoh_config(&json!({
            "authority_name": "tck.cfg.primary",
            "authority": null,
            "uri": null
        }))
        .expect("concrete authority_name with null aliases must succeed");
        assert_eq!(from_primary.local_authority, "tck.cfg.primary");

        let from_uri = parse_zenoh_config(&json!({
            "authority_name": null,
            "authority": null,
            "uri": "up://tck.cfg.uri/2/1/1/0"
        }))
        .expect("null authority aliases with concrete uri must succeed");
        assert_eq!(from_uri.local_authority, "tck.cfg.uri");

        for conflict in [
            json!({"authority_name": "tck.a", "authority": "tck.a"}),
            json!({"authority_name": "tck.a", "authority": "tck.b"}),
            json!({"authority_name": "tck.a", "authority": 123}),
            json!({"authority_name": "tck.a", "uri": "up://tck.b/2/1/1/0"}),
            json!({"authority_name": "tck.a", "uri": "not-a-uri"}),
            json!({"authority": "tck.a", "uri": "up://tck.b/2/1/1/0"}),
            json!({"authority_name": null, "authority": null}),
            json!({"authority_name": null, "authority": 123}),
        ] {
            let err = parse_zenoh_config(&conflict)
                .expect_err("conflicting or missing authority aliases must fail closed");
            assert_eq!(err.code, UCode::InvalidArgument, "{conflict}: {err:?}");
        }

        // ue_id vs (ue_type_id, ue_instance_id) alias rules in UUri object parsing.
        let split_with_null_packed = parse_uuri_value(&json!({
            "authority_name": "tck.uuri",
            "ue_id": null,
            "ue_type_id": 2,
            "ue_instance_id": 1,
            "ue_version_major": 1,
            "resource_id": 32769
        }))
        .expect("null ue_id must not shadow ue_type_id/ue_instance_id");
        let packed_with_null_split = parse_uuri_value(&json!({
            "authority_name": "tck.uuri",
            "ue_id": 65538,
            "ue_type_id": null,
            "ue_instance_id": null,
            "ue_version_major": 1,
            "resource_id": 32769
        }))
        .expect("null ue_type_id/ue_instance_id must not conflict with ue_id");
        assert_eq!(split_with_null_packed, packed_with_null_split);

        for bad_uuri in [
            json!({
                "authority_name": "tck.uuri",
                "ue_id": 65538,
                "ue_type_id": 2,
                "ue_instance_id": 1,
                "ue_version_major": 1,
                "resource_id": 32769
            }),
            json!({
                "authority_name": "tck.uuri",
                "ue_id": 65538,
                "ue_type_id": "bad",
                "ue_version_major": 1,
                "resource_id": 32769
            }),
            json!({
                "authority_name": "tck.uuri",
                "ue_id": null,
                "ue_version_major": 1,
                "resource_id": 32769
            }),
        ] {
            let err = parse_uuri_value(&bad_uuri)
                .expect_err("conflicting or missing entity id spellings must fail closed");
            assert_eq!(err.code, UCode::InvalidArgument, "{bad_uuri}: {err:?}");
        }
    }
}
