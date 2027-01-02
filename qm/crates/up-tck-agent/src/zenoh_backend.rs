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

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use up_core::{
    AuthorityName, EncodingId, EntityId, UAttributesRef, UCode as CoreUCode, UMessageType,
    UPriority, UStatusCode, UUID, UUri,
};
use up_rust::{
    AttributesCodec, AuthToken, BoxFuture, CommitError, Exposure, ListenerGuard, UAttributes,
    UListener, UMessage, UStatus, UTransport,
};
use up_transport_zenoh::{ZenohTransport, ZenohTransportConfig};
use up_wire_protobuf::ProtobufAttributesCodec;

use crate::cli::TransportKind;
use crate::json::{JsonMap, JsonValue};
use crate::protocol::{ListenerHandle, Status, TransportBackend, UCode, UnwiredBackend};

/// Default timeout applied to bounded async transport calls (`send`, `register_listener`,
/// `unregister`).
pub const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum buffered inbound messages retained in the listener queue before dropping
/// newest messages fail-closed to bound memory.
const MAX_INBOUND_QUEUE: usize = 256;

static NEXT_UUID_NONCE: AtomicU64 = AtomicU64::new(1);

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

fn fresh_uuid_v7() -> Result<UUID, Status> {
    let millis_u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            Status::error(
                UCode::Internal,
                "system wall clock is before Unix epoch; cannot mint UUIDv7",
            )
        })?
        .as_millis();
    let millis = u64::try_from(millis_u128).map_err(|_| {
        Status::error(
            UCode::Internal,
            "system wall clock milliseconds exceed u64 range",
        )
    })?;
    let nonce = NEXT_UUID_NONCE.fetch_add(1, Ordering::Relaxed);
    let masked_ms = millis & 0x0000_FFFF_FFFF_FFFF;
    let rand_a = (nonce >> 48) & 0x0FFF;
    let msb = (masked_ms << 16) | 0x7000 | rand_a;
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    Ok(UUID::from_words(msb, lsb))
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

    let entity_id = if let Some(ue_id_val) = obj.get("ue_id") {
        if obj.contains_key("ue_type_id") || obj.contains_key("ue_instance_id") {
            return Err(Status::error(
                UCode::InvalidArgument,
                "specify either 'ue_id' or ('ue_type_id', 'ue_instance_id'), not both",
            ));
        }
        let packed = parse_u32_field(ue_id_val, "ue_id")?;
        let type_id = u16::try_from(packed & 0xFFFF).unwrap_or(0);
        let instance_id = u16::try_from((packed >> 16) & 0xFFFF).unwrap_or(0);
        EntityId::from_parts(type_id, instance_id)
    } else if obj.contains_key("ue_type_id") || obj.contains_key("ue_instance_id") {
        let type_id = parse_u16_field(
            obj.get("ue_type_id")
                .ok_or_else(|| Status::error(UCode::InvalidArgument, "missing 'ue_type_id'"))?,
            "ue_type_id",
        )?;
        let instance_id = parse_u16_field(
            obj.get("ue_instance_id")
                .ok_or_else(|| Status::error(UCode::InvalidArgument, "missing 'ue_instance_id'"))?,
            "ue_instance_id",
        )?;
        EntityId::from_parts(type_id, instance_id)
    } else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "UUri object requires 'ue_id' or ('ue_type_id', 'ue_instance_id')",
        ));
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
        return match n {
            1 => Ok(UMessageType::Publish),
            2 => Ok(UMessageType::Notification),
            3 => Ok(UMessageType::Request),
            4 => Ok(UMessageType::Response),
            other => Err(Status::error(
                UCode::InvalidArgument,
                format!("unsupported message type integer {other}"),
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
            "UPAYLOAD_FORMAT_PROTOBUF_WRAPPED_IN_ANY" => Ok(EncodingId(1)),
            "UPAYLOAD_FORMAT_PROTOBUF" => Ok(EncodingId(2)),
            "UPAYLOAD_FORMAT_JSON" => Ok(EncodingId(3)),
            "UPAYLOAD_FORMAT_SOMEIP" => Ok(EncodingId(4)),
            "UPAYLOAD_FORMAT_TEXT" => Ok(EncodingId(5)),
            "UPAYLOAD_FORMAT_RAW" => Ok(EncodingId(6)),
            "UPAYLOAD_FORMAT_SHM" => Ok(EncodingId(7)),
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
            let auth = if let Some(v) = map.get("authority_name").or_else(|| map.get("authority")) {
                let Some(s) = v.as_str() else {
                    return Err(Status::error(
                        UCode::InvalidArgument,
                        "'authority_name' must be a string",
                    ));
                };
                s.to_owned()
            } else if let Some(v) = map.get("uri") {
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
                        Status::error(UCode::InvalidArgument, "URI authority is not valid UTF-8")
                    })?
                    .to_owned()
            } else {
                return Err(Status::error(
                    UCode::InvalidArgument,
                    "initialize_transport object requires 'authority_name' (or 'uri')",
                ));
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
        let source_val = map
            .get("source")
            .or_else(|| map.get("source_filter"))
            .ok_or_else(|| {
                Status::error(
                    UCode::InvalidArgument,
                    "listener filter requires 'source' (or 'source_filter')",
                )
            })?;
        let source = parse_uuri_value(source_val)?;
        let sink = match map.get("sink").or_else(|| map.get("sink_filter")) {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(parse_uuri_value(v)?),
        };
        Ok((source, sink))
    } else {
        let source = parse_uuri_value(data)?;
        Ok((source, None))
    }
}

fn parse_send_message(data: &JsonValue, payload: Option<&JsonValue>) -> Result<UMessage, Status> {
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
        None | Some(JsonValue::Null) => fresh_uuid_v7()?,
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
    let explicit_encoding = match attrs_obj
        .get("encoding")
        .or_else(|| attrs_obj.get("payload_format"))
    {
        None | Some(JsonValue::Null) => None,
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

/// Snapshot of one inbound message received through a live Zenoh `UListener`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// Canonical registration filter key that received the message.
    pub filter_key: String,
    /// Decoded uProtocol attributes.
    pub attributes: UAttributes,
    /// Decoded payload bytes, if present.
    pub payload: Option<Vec<u8>>,
    /// Wire-ready `onreceive` `data` JSON object.
    pub onreceive_data: JsonValue,
}

#[derive(Debug, Default)]
struct InboundQueueState {
    messages: VecDeque<ReceivedMessage>,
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

    fn push(&self, item: ReceivedMessage) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.messages.len() >= MAX_INBOUND_QUEUE {
                guard.dropped_full = guard.dropped_full.saturating_add(1);
            } else {
                guard.messages.push_back(item);
                self.ready.notify_all();
            }
        }
    }

    fn try_pop(&self) -> Option<ReceivedMessage> {
        let mut guard = self.state.lock().ok()?;
        guard.messages.pop_front()
    }

    fn pop_timeout(&self, timeout: Duration) -> Option<ReceivedMessage> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.state.lock().ok()?;
        loop {
            if let Some(msg) = guard.messages.pop_front() {
                return Some(msg);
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
    filter_key: String,
    mailbox: Arc<InboundMailbox>,
}

impl QueueingListener {
    fn enqueue(&self, message: UMessage) {
        let attributes = message.attributes().clone();
        let payload = message.try_payload().ok().flatten().map(<[u8]>::to_vec);
        let onreceive_data = umessage_to_onreceive_json(&message);
        self.mailbox.push(ReceivedMessage {
            filter_key: self.filter_key.clone(),
            attributes,
            payload,
            onreceive_data,
        });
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
    filter_key: String,
    guards: Vec<ListenerGuard>,
}

struct LiveZenohHandle {
    /// Trait-object handle used for all `UTransport` operations (`send`, `register_listener`).
    transport: Arc<dyn UTransport>,
    /// Concrete handle retained strictly for deterministic locator discovery, readiness
    /// checks, and explicit session close on teardown.
    concrete: Arc<ZenohTransport>,
}

/// Live Zenoh `Arc<dyn UTransport>` backend for `up-tck-agent`.
pub struct ZenohBackend {
    live: Option<LiveZenohHandle>,
    next_handle: u64,
    registrations: BTreeMap<u64, ActiveRegistration>,
    handles_by_filter: BTreeMap<String, Vec<u64>>,
    mailbox: Arc<InboundMailbox>,
    op_timeout: Duration,
}

impl fmt::Debug for ZenohBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZenohBackend")
            .field("initialized", &self.live.is_some())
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
            next_handle: 1,
            registrations: BTreeMap::new(),
            handles_by_filter: BTreeMap::new(),
            mailbox: Arc::new(InboundMailbox::new()),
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

    /// Registers an additional `ListenerGuard` onto an existing registration handle
    /// using the same `Arc<dyn UTransport>::register_listener` call, allowing tests
    /// to verify that `unregister_listener` drops **all** refcounted guards held for
    /// that registration/listener.
    ///
    /// # Errors
    ///
    /// Returns `FAILED_PRECONDITION` if uninitialized, `NOT_FOUND` if `handle` does not
    /// exist, or the transport/filter validation error.
    pub fn attach_additional_guard(
        &mut self,
        handle: ListenerHandle,
        data: &JsonValue,
    ) -> Result<(), Status> {
        let Some(live) = &self.live else {
            return Err(Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized",
            ));
        };
        let Some(reg) = self.registrations.get_mut(&handle.0) else {
            return Err(Status::error(
                UCode::NotFound,
                format!("no active listener registration for handle {}", handle.0),
            ));
        };
        let (source, sink) = parse_listener_filter(data)?;
        let listener: Arc<dyn UListener> = Arc::new(QueueingListener {
            filter_key: reg.filter_key.clone(),
            mailbox: Arc::clone(&self.mailbox),
        });
        let guard = block_on_timeout(
            live.transport
                .register_listener(&source, sink.as_ref(), listener),
            self.op_timeout,
        )?
        .map_err(|err| map_ustatus(&err))?;
        reg.guards.push(guard);
        Ok(())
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
        self.handles_by_filter.clear();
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

        self.close_live();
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
        let message = match parse_send_message(data, payload) {
            Ok(msg) => msg,
            Err(status) => return status,
        };
        match block_on_timeout(live.transport.send(message), self.op_timeout) {
            Ok(Ok(())) => Status::ok(),
            Ok(Err(err)) => map_commit_error(&err),
            Err(timeout_status) => timeout_status,
        }
    }

    fn register_listener(
        &mut self,
        filter_key: &str,
        data: &JsonValue,
    ) -> Result<ListenerHandle, Status> {
        let Some(live) = &self.live else {
            return Err(Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized; call initialize_transport first",
            ));
        };
        let (source, sink) = parse_listener_filter(data)?;
        let listener: Arc<dyn UListener> = Arc::new(QueueingListener {
            filter_key: filter_key.to_owned(),
            mailbox: Arc::clone(&self.mailbox),
        });
        let guard = block_on_timeout(
            live.transport
                .register_listener(&source, sink.as_ref(), listener),
            self.op_timeout,
        )?
        .map_err(|err| map_ustatus(&err))?;

        let handle_id = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.registrations.insert(
            handle_id,
            ActiveRegistration {
                filter_key: filter_key.to_owned(),
                guards: vec![guard],
            },
        );
        self.handles_by_filter
            .entry(filter_key.to_owned())
            .or_default()
            .push(handle_id);
        Ok(ListenerHandle(handle_id))
    }

    fn unregister_listener(&mut self, filter_key: &str, handle: ListenerHandle) -> Status {
        if self.live.is_none() {
            return Status::error(
                UCode::FailedPrecondition,
                "Zenoh transport is not initialized; call initialize_transport first",
            );
        }
        let matches_filter = self
            .registrations
            .get(&handle.0)
            .is_some_and(|reg| reg.filter_key == filter_key);
        if !matches_filter {
            return Status::error(
                UCode::NotFound,
                format!(
                    "no active Zenoh listener guard for handle {} and filter {filter_key}",
                    handle.0
                ),
            );
        }

        // Collect and remove ALL registrations/guards associated with `filter_key`
        // (including `handle`) so refcounted RAII subscriptions drop completely.
        let mut guards_to_drop = Vec::new();
        if let Some(reg) = self.registrations.remove(&handle.0) {
            guards_to_drop.extend(reg.guards);
        }
        if let Some(extra_handles) = self.handles_by_filter.remove(filter_key) {
            for extra_id in extra_handles {
                if let Some(reg) = self.registrations.remove(&extra_id) {
                    guards_to_drop.extend(reg.guards);
                }
            }
        }
        Self::teardown_guards(guards_to_drop, self.op_timeout)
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

    fn register_listener(
        &mut self,
        filter_key: &str,
        data: &JsonValue,
    ) -> Result<ListenerHandle, Status> {
        match self {
            Self::Zenoh(b) => b.register_listener(filter_key, data),
            Self::Unwired(b) => b.register_listener(filter_key, data),
        }
    }

    fn unregister_listener(&mut self, filter_key: &str, handle: ListenerHandle) -> Status {
        match self {
            Self::Zenoh(b) => b.unregister_listener(filter_key, handle),
            Self::Unwired(b) => b.unregister_listener(filter_key, handle),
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
