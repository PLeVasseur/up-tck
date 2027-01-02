// SPDX-License-Identifier: Apache-2.0

//! Fail-closed TCK TCP JSON control protocol state machine.
//!
//! Aligns request shapes with upstream Behave (`authority_name`, nested
//! `data.payload`, and top-level `payload`). Unwired transport actions
//! explicitly return `UNIMPLEMENTED` (`12`), while wired backends (such as
//! [`crate::zenoh_backend::ZenohBackend`]) execute live `Arc<dyn up_rust::UTransport>`
//! operations and emit `onreceive` notifications.

use serde::Serialize;

use crate::cli::TransportKind;
use crate::json::{JsonMap, JsonValue, to_json_string};

/// Canonical uProtocol `UCode` status codes (`uprotocol/v1/ustatus.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum UCode {
    /// Operation succeeded (`0`).
    Ok = 0,
    /// Operation was cancelled (`1`).
    Cancelled = 1,
    /// Unknown error (`2`).
    Unknown = 2,
    /// Caller specified an invalid argument (`3`).
    InvalidArgument = 3,
    /// Deadline expired before operation could complete (`4`).
    DeadlineExceeded = 4,
    /// Requested entity or listener was not found (`5`).
    NotFound = 5,
    /// Entity or listener already exists (`6`).
    AlreadyExists = 6,
    /// Caller lacks permission (`7`).
    PermissionDenied = 7,
    /// Resource exhausted (`8`).
    ResourceExhausted = 8,
    /// Operation rejected because required state precondition is unmet (`9`).
    FailedPrecondition = 9,
    /// Operation aborted (`10`).
    Aborted = 10,
    /// Value out of valid range (`11`).
    OutOfRange = 11,
    /// Operation is not implemented or unknown (`12`).
    Unimplemented = 12,
    /// Internal error (`13`).
    Internal = 13,
    /// Service or transport currently unavailable (`14`).
    Unavailable = 14,
    /// Unrecoverable data loss or corruption (`15`).
    DataLoss = 15,
    /// Request lacks valid authentication credentials (`16`).
    Unauthenticated = 16,
}

impl UCode {
    /// Numeric `UCode` value matching `uprotocol/v1/ustatus.proto`.
    #[must_use]
    pub const fn number(self) -> i64 {
        self as u32 as i64
    }

    /// Canonical uppercase `UCode` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Cancelled => "CANCELLED",
            Self::Unknown => "UNKNOWN",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Aborted => "ABORTED",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::DataLoss => "DATA_LOSS",
            Self::Unauthenticated => "UNAUTHENTICATED",
        }
    }
}

/// Control-plane response status returned by `up-tck-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// uProtocol `UCode`.
    pub code: UCode,
    /// Human-readable status detail.
    pub message: String,
}

#[derive(Serialize)]
struct StatusWire<'a> {
    code: i64,
    code_name: &'static str,
    message: &'a str,
}

impl Status {
    /// Constructs an `OK` status.
    #[must_use]
    pub fn ok() -> Self {
        Self {
            code: UCode::Ok,
            message: String::new(),
        }
    }

    /// Constructs a non-OK error status.
    #[must_use]
    pub fn error(code: UCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Returns `true` strictly when `code == UCode::Ok`.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self.code, UCode::Ok)
    }

    /// Encodes status as the JSON object placed in response `"data"`.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let wire = StatusWire {
            code: self.code.number(),
            code_name: self.code.as_str(),
            message: &self.message,
        };
        serde_json::to_value(wire).unwrap_or_else(|_| {
            let mut map = JsonMap::new();
            map.insert("code".to_owned(), JsonValue::from(self.code.number()));
            map.insert("code_name".to_owned(), JsonValue::from(self.code.as_str()));
            map.insert("message".to_owned(), JsonValue::from(self.message.clone()));
            JsonValue::Object(map)
        })
    }
}

/// Opaque guard handle returned by a transport backend when a listener is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListenerHandle(pub u64);

/// Pluggable transport backend invoked by `AgentSession`.
///
/// The backend owns the single authoritative listener registration table (keyed
/// by validated, normalized filter identity) so `AgentSession` and the backend
/// can never diverge across aliases, reinitialization, or teardown failures.
pub trait TransportBackend {
    /// Transport kind owned by this backend.
    fn transport_kind(&self) -> TransportKind;

    /// Initializes (or atomically reinitializes) the underlying transport with
    /// the manager-assigned URI/config.
    fn initialize_transport(&mut self, data: &JsonValue) -> Status;

    /// Sends a uProtocol message described by `data` and optional `payload`
    /// (resolved from top-level `payload` or nested Behave `data.payload`).
    fn send(&mut self, data: &JsonValue, payload: Option<&JsonValue>) -> Status;

    /// Validates, normalizes, and registers a listener for `data`, returning a
    /// retained guard handle.
    ///
    /// # Errors
    ///
    /// Returns a non-OK [`Status`] when the filter is invalid
    /// (`INVALID_ARGUMENT`), already registered (`ALREADY_EXISTS`), or rejected
    /// by the transport.
    fn register_listener(&mut self, data: &JsonValue) -> Result<ListenerHandle, Status>;

    /// Validates and normalizes `data` BEFORE lookup, then unregisters the
    /// matching listener registration and drops all stored guards.
    fn unregister_listener(&mut self, data: &JsonValue) -> Status;

    /// Number of active listener registrations owned by this backend.
    fn active_listener_count(&self) -> usize {
        0
    }

    /// Pops the next queued inbound `onreceive` payload JSON object, if supported.
    fn try_recv_onreceive(&mut self) -> Option<JsonValue> {
        None
    }

    /// Returns `true` when this backend holds live transport listeners or queued
    /// inbound `onreceive` messages that should be flushed during socket waits.
    fn has_live_listeners(&self) -> bool {
        false
    }
}

/// Fail-closed placeholder backend used when no live transport crate is wired.
///
/// Every data-plane action explicitly returns `UNIMPLEMENTED` (`12`) rather than faking `OK`.
#[derive(Debug, Clone, Copy)]
pub struct UnwiredBackend {
    kind: TransportKind,
}

impl UnwiredBackend {
    /// Creates an unwired fail-closed backend for `kind`.
    #[must_use]
    pub const fn new(kind: TransportKind) -> Self {
        Self { kind }
    }

    fn unwired_status(&self, action: &str) -> Status {
        Status::error(
            UCode::Unimplemented,
            format!(
                "transport backend '{}' is not wired for '{action}' (UNIMPLEMENTED)",
                self.kind
            ),
        )
    }
}

impl TransportBackend for UnwiredBackend {
    fn transport_kind(&self) -> TransportKind {
        self.kind
    }

    fn initialize_transport(&mut self, _data: &JsonValue) -> Status {
        self.unwired_status("initialize_transport")
    }

    fn send(&mut self, _data: &JsonValue, _payload: Option<&JsonValue>) -> Status {
        self.unwired_status("send")
    }

    fn register_listener(&mut self, _data: &JsonValue) -> Result<ListenerHandle, Status> {
        Err(self.unwired_status("registerlistener"))
    }

    fn unregister_listener(&mut self, _data: &JsonValue) -> Status {
        self.unwired_status("unregisterlistener")
    }
}

/// Stateful fail-closed TCK agent protocol handler.
#[derive(Debug)]
pub struct AgentSession<B> {
    sdk_name: String,
    backend: B,
    transport_initialized: bool,
    assigned_transport_data: Option<JsonValue>,
}

impl<B: TransportBackend> AgentSession<B> {
    /// Creates a new protocol session for `sdk_name` and `backend`.
    #[must_use]
    pub fn new(sdk_name: impl Into<String>, backend: B) -> Self {
        Self {
            sdk_name: sdk_name.into(),
            backend,
            transport_initialized: false,
            assigned_transport_data: None,
        }
    }

    /// Advertised SDK name (e.g. `rust_1`).
    #[must_use]
    pub fn sdk_name(&self) -> &str {
        &self.sdk_name
    }

    /// Immutable access to the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Pops the next queued unsolicited `onreceive` envelope from the backend, if any.
    pub fn try_pop_onreceive(&mut self) -> Option<JsonValue> {
        self.backend
            .try_recv_onreceive()
            .map(|data| self.onreceive_message(data))
    }

    /// Number of currently retained listener registrations owned by the backend.
    #[must_use]
    pub fn active_listener_count(&self) -> usize {
        self.backend.active_listener_count()
    }

    /// Returns whether `initialize_transport` has succeeded.
    #[must_use]
    pub const fn is_transport_initialized(&self) -> bool {
        self.transport_initialized
    }

    /// Returns the manager-assigned transport data captured on `initialize_transport`.
    #[must_use]
    pub const fn assigned_transport_data(&self) -> Option<&JsonValue> {
        self.assigned_transport_data.as_ref()
    }

    /// Builds the initial `initialize` handshake message advertising `data.SDK_name`.
    #[must_use]
    pub fn initialize_message(&self) -> JsonValue {
        let mut data = JsonMap::new();
        data.insert(
            "SDK_name".to_owned(),
            JsonValue::from(self.sdk_name.clone()),
        );
        data.insert(
            "transport".to_owned(),
            JsonValue::from(self.backend.transport_kind().as_str()),
        );

        let mut root = JsonMap::new();
        root.insert("action".to_owned(), JsonValue::from("initialize"));
        root.insert("data".to_owned(), JsonValue::Object(data));
        root.insert("ue".to_owned(), JsonValue::from(self.sdk_name.clone()));
        JsonValue::Object(root)
    }

    /// Builds an unsolicited `onreceive` notification addressed by `ue`.
    #[must_use]
    pub fn onreceive_message(&self, data: JsonValue) -> JsonValue {
        let mut root = JsonMap::new();
        root.insert("action".to_owned(), JsonValue::from("onreceive"));
        root.insert("data".to_owned(), data);
        root.insert("ue".to_owned(), JsonValue::from(self.sdk_name.clone()));
        JsonValue::Object(root)
    }

    /// Builds a protocol response envelope correlated by `action`, `test_id`, and `ue`.
    #[must_use]
    pub fn build_response(&self, action: &str, test_id: &str, status: &Status) -> JsonValue {
        let mut root = JsonMap::new();
        root.insert("action".to_owned(), JsonValue::from(action));
        root.insert("data".to_owned(), status.to_json_value());
        root.insert("test_id".to_owned(), JsonValue::from(test_id));
        root.insert("ue".to_owned(), JsonValue::from(self.sdk_name.clone()));
        JsonValue::Object(root)
    }

    /// Processes a single incoming manager request strictly fail-closed.
    ///
    /// Unknown or unimplemented actions always return `UNIMPLEMENTED`, never `OK`.
    pub fn handle_message(&mut self, msg: &JsonValue) -> JsonValue {
        let Some(obj) = msg.as_object() else {
            return self.build_response(
                "",
                "",
                &Status::error(
                    UCode::InvalidArgument,
                    "request frame must be a JSON object",
                ),
            );
        };

        let test_id = match obj.get("test_id") {
            None | Some(JsonValue::Null) => String::new(),
            Some(JsonValue::String(s)) => s.clone(),
            Some(_) => {
                let action_str = obj
                    .get("action")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default();
                return self.build_response(
                    action_str,
                    "",
                    &Status::error(UCode::InvalidArgument, "'test_id' must be a JSON string"),
                );
            }
        };

        let Some(action) = obj.get("action").and_then(JsonValue::as_str) else {
            return self.build_response(
                "",
                &test_id,
                &Status::error(
                    UCode::InvalidArgument,
                    "missing or non-string 'action' field",
                ),
            );
        };

        let data = obj.get("data");
        let top_level_payload = obj.get("payload");

        let status = match action {
            "initialize_transport" => self.handle_initialize_transport(data),
            "send" => self.handle_send(data, top_level_payload),
            "registerlistener" => self.handle_register_listener(data),
            "unregisterlistener" => self.handle_unregister_listener(data),
            unknown => Status::error(
                UCode::Unimplemented,
                format!("unknown or unimplemented action '{unknown}'"),
            ),
        };

        self.build_response(action, &test_id, &status)
    }

    fn handle_initialize_transport(&mut self, data: Option<&JsonValue>) -> Status {
        let Some(value) = data else {
            return Status::error(
                UCode::InvalidArgument,
                "initialize_transport requires 'data' containing assigned URI or config",
            );
        };
        let valid_shape = match value {
            JsonValue::String(s) => !s.trim().is_empty(),
            JsonValue::Object(map) => !map.is_empty(),
            _ => false,
        };
        if !valid_shape {
            return Status::error(
                UCode::InvalidArgument,
                "initialize_transport 'data' must be a non-empty URI string or object",
            );
        }
        let status = self.backend.initialize_transport(value);
        if status.is_ok() {
            self.transport_initialized = true;
            self.assigned_transport_data = Some(value.clone());
        }
        status
    }

    fn handle_send(
        &mut self,
        data: Option<&JsonValue>,
        top_level_payload: Option<&JsonValue>,
    ) -> Status {
        if !self.transport_initialized {
            return Status::error(
                UCode::FailedPrecondition,
                "transport not initialized; call initialize_transport first",
            );
        }
        let Some(value) = data else {
            return Status::error(UCode::InvalidArgument, "send requires 'data' object");
        };
        let Some(map) = value.as_object() else {
            return Status::error(UCode::InvalidArgument, "send 'data' must be a JSON object");
        };
        if map.is_empty() {
            return Status::error(
                UCode::InvalidArgument,
                "send 'data' object must not be empty",
            );
        }
        // Align with both upstream Behave feature payloads (`data.payload`)
        // and Python TestManager helper payloads (top-level `payload`).
        let effective_payload = match resolve_aliased_field(
            top_level_payload,
            map.get("payload"),
            "payload",
            "data.payload",
        ) {
            Ok(payload) => payload,
            Err(status) => return status,
        };
        self.backend.send(value, effective_payload)
    }

    fn handle_register_listener(&mut self, data: Option<&JsonValue>) -> Status {
        if !self.transport_initialized {
            return Status::error(
                UCode::FailedPrecondition,
                "transport not initialized; call initialize_transport first",
            );
        }
        let Some(value) = data else {
            return Status::error(
                UCode::InvalidArgument,
                "registerlistener requires 'data' filter object",
            );
        };
        match self.backend.register_listener(value) {
            Ok(_) => Status::ok(),
            Err(status) => status,
        }
    }

    fn handle_unregister_listener(&mut self, data: Option<&JsonValue>) -> Status {
        if !self.transport_initialized {
            return Status::error(
                UCode::FailedPrecondition,
                "transport not initialized; call initialize_transport first",
            );
        }
        let Some(value) = data else {
            return Status::error(
                UCode::InvalidArgument,
                "unregisterlistener requires 'data' filter object",
            );
        };
        self.backend.unregister_listener(value)
    }
}

/// Resolves two JSON alias spellings of a single logical field under the strict
/// uniform alias rule:
/// - JSON `null` is treated as absent (never shadows a non-null alias).
/// - Two simultaneous non-null spellings fail closed with `INVALID_ARGUMENT`.
/// - A single non-null spelling returns `Ok(Some(value))`.
/// - Both absent or `null` returns `Ok(None)`.
pub(crate) fn resolve_aliased_field<'a>(
    primary: Option<&'a JsonValue>,
    secondary: Option<&'a JsonValue>,
    primary_name: &str,
    secondary_name: &str,
) -> Result<Option<&'a JsonValue>, Status> {
    let first = primary.filter(|v| !v.is_null());
    let second = secondary.filter(|v| !v.is_null());
    match (first, second) {
        (Some(_), Some(_)) => Err(Status::error(
            UCode::InvalidArgument,
            format!("specify either '{primary_name}' or '{secondary_name}', not both"),
        )),
        (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

/// Computes a deterministic canonical key for a listener filter JSON object so
/// registered listener guards are retained and matched reliably across commands,
/// preserving exact `u64` identifiers without float rounding collisions.
///
/// # Errors
///
/// Returns `INVALID_ARGUMENT` if `data` is not a non-empty JSON object or fails
/// deterministic serialization.
pub fn canonical_filter_key(data: &JsonValue) -> Result<String, Status> {
    let Some(map) = data.as_object() else {
        return Err(Status::error(
            UCode::InvalidArgument,
            "listener filter 'data' must be a JSON object",
        ));
    };
    if map.is_empty() {
        return Err(Status::error(
            UCode::InvalidArgument,
            "listener filter 'data' must not be empty",
        ));
    }
    to_json_string(data)
        .map_err(|err| Status::error(UCode::InvalidArgument, format!("invalid filter: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    #[test]
    fn initialize_message_uses_sdkname_and_transport() {
        let session = AgentSession::new("rust_1", UnwiredBackend::new(TransportKind::Zenoh));
        let msg = session.initialize_message();
        assert_eq!(
            msg.get("action").and_then(JsonValue::as_str),
            Some("initialize")
        );
        assert_eq!(msg.get("ue").and_then(JsonValue::as_str), Some("rust_1"));
        assert_eq!(
            msg.get("data")
                .and_then(|d| d.get("SDK_name"))
                .and_then(JsonValue::as_str),
            Some("rust_1")
        );
    }

    #[test]
    fn canonical_filter_key_distinguishes_large_u64_identifiers() {
        let a = parse_json(
            r#"{"authority_name":"me_authority","ue_id":9223372036854775808,"resource_id":32769}"#,
        )
        .expect("parse filter a");
        let b = parse_json(
            r#"{"authority_name":"me_authority","ue_id":9223372036854775809,"resource_id":32769}"#,
        )
        .expect("parse filter b");
        let key_a = canonical_filter_key(&a).expect("key a");
        let key_b = canonical_filter_key(&b).expect("key b");
        assert_ne!(key_a, key_b);
    }

    #[test]
    fn unknown_action_returns_unimplemented_never_ok() {
        let mut session = AgentSession::new("rust_1", UnwiredBackend::new(TransportKind::Iceoryx2));
        let req = parse_json(r#"{"action":"bogus_action","data":{},"test_id":"tid-99"}"#)
            .expect("valid json");
        let resp = session.handle_message(&req);
        assert_eq!(
            resp.get("action").and_then(JsonValue::as_str),
            Some("bogus_action")
        );
        assert_eq!(
            resp.get("test_id").and_then(JsonValue::as_str),
            Some("tid-99")
        );
        let code = resp
            .get("data")
            .and_then(|d| d.get("code"))
            .and_then(JsonValue::as_i64);
        assert_eq!(code, Some(UCode::Unimplemented.number()));
        assert_ne!(code, Some(UCode::Ok.number()));
    }

    #[derive(Debug, Default)]
    struct CapturingBackend {
        sent_payloads: Vec<Option<JsonValue>>,
    }

    impl TransportBackend for CapturingBackend {
        fn transport_kind(&self) -> TransportKind {
            TransportKind::Zenoh
        }

        fn initialize_transport(&mut self, _data: &JsonValue) -> Status {
            Status::ok()
        }

        fn send(&mut self, _data: &JsonValue, payload: Option<&JsonValue>) -> Status {
            self.sent_payloads.push(payload.cloned());
            Status::ok()
        }

        fn register_listener(&mut self, _data: &JsonValue) -> Result<ListenerHandle, Status> {
            Ok(ListenerHandle(1))
        }

        fn unregister_listener(&mut self, _data: &JsonValue) -> Status {
            Status::ok()
        }
    }

    #[test]
    fn resolve_aliased_field_treats_null_as_absent_and_rejects_dual_non_null() {
        let null = JsonValue::Null;
        let a = JsonValue::from("a");
        let b = JsonValue::from("b");

        assert_eq!(resolve_aliased_field(None, None, "p", "s"), Ok(None));
        assert_eq!(resolve_aliased_field(Some(&null), None, "p", "s"), Ok(None));
        assert_eq!(resolve_aliased_field(None, Some(&null), "p", "s"), Ok(None));
        assert_eq!(
            resolve_aliased_field(Some(&null), Some(&null), "p", "s"),
            Ok(None)
        );
        assert_eq!(
            resolve_aliased_field(Some(&a), None, "p", "s"),
            Ok(Some(&a))
        );
        assert_eq!(
            resolve_aliased_field(Some(&a), Some(&null), "p", "s"),
            Ok(Some(&a))
        );
        assert_eq!(
            resolve_aliased_field(None, Some(&b), "p", "s"),
            Ok(Some(&b))
        );
        assert_eq!(
            resolve_aliased_field(Some(&null), Some(&b), "p", "s"),
            Ok(Some(&b))
        );

        let err = resolve_aliased_field(Some(&a), Some(&b), "p", "s")
            .expect_err("two non-null spellings must fail closed");
        assert_eq!(err.code, UCode::InvalidArgument);
        let err_same = resolve_aliased_field(Some(&a), Some(&a), "p", "s")
            .expect_err("two identical non-null spellings must fail closed");
        assert_eq!(err_same.code, UCode::InvalidArgument);
    }

    #[test]
    fn handle_send_enforces_strict_top_and_nested_payload_alias_rules() {
        let mut session = AgentSession::new("rust_alias", CapturingBackend::default());
        let init = parse_json(
            r#"{"action":"initialize_transport","data":"up://tck.alias/2/1/1/0","test_id":"i"}"#,
        )
        .expect("init json");
        assert_eq!(
            session
                .handle_message(&init)
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(JsonValue::as_i64),
            Some(UCode::Ok.number())
        );

        // Top-level null must not shadow nested data.payload.
        let null_top = parse_json(
            r#"{"action":"send","payload":null,"data":{"attributes":{"type":1},"payload":"HEX:0001ff"},"test_id":"t1"}"#,
        )
        .expect("null_top json");
        assert_eq!(
            session
                .handle_message(&null_top)
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(JsonValue::as_i64),
            Some(UCode::Ok.number())
        );

        // Nested null must not conflict with concrete top-level payload.
        let null_nested = parse_json(
            r#"{"action":"send","payload":"HEX:0900","data":{"attributes":{"type":1},"payload":null},"test_id":"t2"}"#,
        )
        .expect("null_nested json");
        assert_eq!(
            session
                .handle_message(&null_nested)
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(JsonValue::as_i64),
            Some(UCode::Ok.number())
        );

        // Both null yields None.
        let both_null = parse_json(
            r#"{"action":"send","payload":null,"data":{"attributes":{"type":1},"payload":null},"test_id":"t3"}"#,
        )
        .expect("both_null json");
        assert_eq!(
            session
                .handle_message(&both_null)
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(JsonValue::as_i64),
            Some(UCode::Ok.number())
        );

        // Two non-null spellings must fail closed with INVALID_ARGUMENT before backend.send.
        let both_concrete = parse_json(
            r#"{"action":"send","payload":"HEX:0900","data":{"attributes":{"type":1},"payload":"HEX:0001ff"},"test_id":"t4"}"#,
        )
        .expect("both_concrete json");
        assert_eq!(
            session
                .handle_message(&both_concrete)
                .get("data")
                .and_then(|d| d.get("code"))
                .and_then(JsonValue::as_i64),
            Some(UCode::InvalidArgument.number())
        );

        assert_eq!(
            session.backend().sent_payloads,
            vec![
                Some(JsonValue::from("HEX:0001ff")),
                Some(JsonValue::from("HEX:0900")),
                None,
            ]
        );
    }
}
