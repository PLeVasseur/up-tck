// SPDX-License-Identifier: Apache-2.0

//! Real loopback `TcpListener` integration tests and planted-bug break-tests for `up-tck-agent`,
//! aligned with upstream Behave field names (`authority_name`, nested `data.payload`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::Duration;

use up_tck_agent::cli::TransportKind;
use up_tck_agent::json::{FrameError, JsonError, JsonValue, parse_json};
use up_tck_agent::protocol::{
    AgentSession, ListenerHandle, Status, TransportBackend, UCode, canonical_filter_key,
};
use up_tck_agent::runner::{RunConfig, RunnerError, connect_and_run};

#[derive(Debug)]
struct RecordingBackend {
    kind: TransportKind,
    next_handle: u64,
    initialized_count: usize,
    sent_payloads: Vec<Option<JsonValue>>,
    active_listeners: BTreeMap<String, ListenerHandle>,
    registered_filters: Vec<(String, ListenerHandle)>,
    unregistered_filters: Vec<(String, ListenerHandle)>,
}

impl RecordingBackend {
    fn new(kind: TransportKind) -> Self {
        Self {
            kind,
            next_handle: 1,
            initialized_count: 0,
            sent_payloads: Vec::new(),
            active_listeners: BTreeMap::new(),
            registered_filters: Vec::new(),
            unregistered_filters: Vec::new(),
        }
    }
}

impl TransportBackend for RecordingBackend {
    fn transport_kind(&self) -> TransportKind {
        self.kind
    }

    fn initialize_transport(&mut self, _data: &JsonValue) -> Status {
        self.initialized_count += 1;
        self.active_listeners.clear();
        Status::ok()
    }

    fn send(&mut self, _data: &JsonValue, payload: Option<&JsonValue>) -> Status {
        self.sent_payloads.push(payload.cloned());
        Status::ok()
    }

    fn register_listener(&mut self, data: &JsonValue) -> Result<ListenerHandle, Status> {
        let filter_key = canonical_filter_key(data)?;
        if self.active_listeners.contains_key(&filter_key) {
            return Err(Status::error(
                UCode::AlreadyExists,
                format!("listener already registered for filter {filter_key}"),
            ));
        }
        let handle = ListenerHandle(self.next_handle);
        self.next_handle += 1;
        self.active_listeners.insert(filter_key.clone(), handle);
        self.registered_filters.push((filter_key, handle));
        Ok(handle)
    }

    fn unregister_listener(&mut self, data: &JsonValue) -> Status {
        let filter_key = match canonical_filter_key(data) {
            Ok(k) => k,
            Err(status) => return status,
        };
        let Some(handle) = self.active_listeners.remove(&filter_key) else {
            return Status::error(
                UCode::NotFound,
                format!("no active listener guard found for filter {filter_key}"),
            );
        };
        self.unregistered_filters.push((filter_key, handle));
        Status::ok()
    }

    fn active_listener_count(&self) -> usize {
        self.active_listeners.len()
    }
}

fn read_json_line(reader: &mut BufReader<std::net::TcpStream>) -> JsonValue {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read line from agent");
    assert!(n > 0, "expected JSON line before EOF");
    parse_json(line.trim()).expect("agent output must be valid JSON")
}

fn response_code(resp: &JsonValue) -> i64 {
    resp.get("data")
        .and_then(|d| d.get("code"))
        .and_then(JsonValue::as_i64)
        .expect("response data.code integer")
}

fn response_code_name(resp: &JsonValue) -> &str {
    resp.get("data")
        .and_then(|d| d.get("code_name"))
        .and_then(JsonValue::as_str)
        .expect("response data.code_name string")
}

#[test]
fn loopback_behave_aligned_handshake_nested_payload_and_listener_guard_lifecycle() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("local addr");

    let agent_thread = thread::spawn(move || {
        let mut session = AgentSession::new("rust_1", RecordingBackend::new(TransportKind::Zenoh));
        let cfg = RunConfig {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Some(Duration::from_secs(5)),
            write_timeout: Some(Duration::from_secs(5)),
        };
        let stats = connect_and_run(addr, &mut session, cfg).expect("agent session completes");
        (stats, session)
    });

    let (mut conn, _) = listener.accept().expect("accept agent connection");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut reader = BufReader::new(conn.try_clone().expect("clone tcp stream"));

    // 1. Agent announces initialize with data.SDK_name = "rust_1".
    let init = read_json_line(&mut reader);
    assert_eq!(
        init.get("action").and_then(JsonValue::as_str),
        Some("initialize")
    );
    assert_eq!(init.get("ue").and_then(JsonValue::as_str), Some("rust_1"));
    assert_eq!(
        init.get("data")
            .and_then(|d| d.get("SDK_name"))
            .and_then(JsonValue::as_str),
        Some("rust_1")
    );

    // 2. Send before initialize_transport must fail closed with FAILED_PRECONDITION.
    conn.write_all(br#"{"action":"send","data":{"attributes":{"id":{"msb":"112808788591603906","lsb":"11713802770567977244"}}},"test_id":"t-pre"}"#)
        .expect("write pre-init send");
    conn.flush().expect("flush");
    let pre_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&pre_resp), UCode::FailedPrecondition.number());
    assert_eq!(response_code_name(&pre_resp), "FAILED_PRECONDITION");

    // 3. initialize_transport with upstream Behave authority_name shape succeeds.
    conn.write_all(
        br#"{"action":"initialize_transport","data":{"authority_name":"me_authority","ue_id":65538,"ue_version_major":1},"test_id":"t-init"}"#,
    )
    .expect("write initialize_transport");
    conn.flush().expect("flush");
    let init_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&init_resp), UCode::Ok.number());
    assert_eq!(
        init_resp.get("test_id").and_then(JsonValue::as_str),
        Some("t-init")
    );

    // 4. registerlistener retains guard using Behave authority_name fields; duplicate returns ALREADY_EXISTS.
    let reg = br#"{"action":"registerlistener","data":{"authority_name":"me_authority","ue_id":65538,"ue_version_major":1,"resource_id":32769},"test_id":"t-reg-1"}"#;
    conn.write_all(reg).expect("write register");
    conn.flush().expect("flush");
    let reg_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&reg_resp), UCode::Ok.number());

    let dup = br#"{"action":"registerlistener","data":{"resource_id":32769,"ue_version_major":1,"ue_id":65538,"authority_name":"me_authority"},"test_id":"t-reg-dup"}"#;
    conn.write_all(dup).expect("write duplicate register");
    conn.flush().expect("flush");
    let dup_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&dup_resp), UCode::AlreadyExists.number());

    // 5. Distinct u64 identifiers above i64::MAX must NOT collide as listener keys.
    let reg_u64_a = br#"{"action":"registerlistener","data":{"authority_name":"me_authority","ue_id":9223372036854775808,"resource_id":32769},"test_id":"t-u64-a"}"#;
    conn.write_all(reg_u64_a).expect("write u64 a");
    conn.flush().expect("flush");
    assert_eq!(
        response_code(&read_json_line(&mut reader)),
        UCode::Ok.number()
    );

    let reg_u64_b = br#"{"action":"registerlistener","data":{"authority_name":"me_authority","ue_id":9223372036854775809,"resource_id":32769},"test_id":"t-u64-b"}"#;
    conn.write_all(reg_u64_b).expect("write u64 b");
    conn.flush().expect("flush");
    assert_eq!(
        response_code(&read_json_line(&mut reader)),
        UCode::Ok.number()
    );

    // 6. send with upstream Behave nested data.payload succeeds and forwards payload.
    conn.write_all(
        br#"{"action":"send","data":{"attributes":{"id":{"msb":"112808788591603906","lsb":"11713802770567977244"},"source":{"authority_name":"me_authority","ue_id":65538,"ue_version_major":1,"resource_id":32769},"priority":"UPRIORITY_CS1","type":"UMESSAGE_TYPE_PUBLISH"},"payload":"BYTES:type.googleapis.com/google.protobuf.Int32Value"},"test_id":"t-send"}"#,
    )
    .expect("write behave send");
    conn.flush().expect("flush");
    let send_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&send_resp), UCode::Ok.number());

    // 7. unregisterlistener matches retained guard even with reordered keys; second returns NOT_FOUND.
    let unreg = br#"{"action":"unregisterlistener","data":{"ue_id":65538,"ue_version_major":1,"authority_name":"me_authority","resource_id":32769},"test_id":"t-unreg-1"}"#;
    conn.write_all(unreg).expect("write unregister");
    conn.flush().expect("flush");
    let unreg_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&unreg_resp), UCode::Ok.number());

    conn.write_all(unreg).expect("write second unregister");
    conn.flush().expect("flush");
    let missing_resp = read_json_line(&mut reader);
    assert_eq!(response_code(&missing_resp), UCode::NotFound.number());

    drop(reader);
    drop(conn);

    let (stats, session) = agent_thread.join().expect("agent thread joins cleanly");
    assert_eq!(stats.requests_handled, 9);
    assert!(session.is_transport_initialized());
    assert_eq!(session.active_listener_count(), 2);
    assert_eq!(session.backend().initialized_count, 1);
    assert_eq!(session.backend().sent_payloads.len(), 1);
    assert_eq!(
        session.backend().sent_payloads[0]
            .as_ref()
            .and_then(JsonValue::as_str),
        Some("BYTES:type.googleapis.com/google.protobuf.Int32Value")
    );
    assert_eq!(session.backend().registered_filters.len(), 3);
    assert_eq!(session.backend().unregistered_filters.len(), 1);
}

#[test]
fn planted_bug_break_test_duplicate_control_keys_fail_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("local addr");

    let agent_thread = thread::spawn(move || {
        let mut session = AgentSession::new("rust_9", RecordingBackend::new(TransportKind::Zenoh));
        let cfg = RunConfig {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Some(Duration::from_secs(5)),
            write_timeout: Some(Duration::from_secs(5)),
        };
        connect_and_run(addr, &mut session, cfg)
    });

    let (mut conn, _) = listener.accept().expect("accept agent");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut reader = BufReader::new(conn.try_clone().expect("clone stream"));

    let _init = read_json_line(&mut reader);
    conn.write_all(br#"{"action":"send","action":"bogus","data":{},"test_id":"dup-key"}"#)
        .expect("write duplicate control key frame");
    conn.flush().expect("flush");

    let resp = read_json_line(&mut reader);
    assert_eq!(response_code(&resp), UCode::InvalidArgument.number());
    assert_eq!(response_code_name(&resp), "INVALID_ARGUMENT");

    drop(reader);
    drop(conn);

    let err = agent_thread
        .join()
        .expect("agent thread joins")
        .expect_err("duplicate control key must fail closed");
    assert!(matches!(
        err,
        RunnerError::Frame(FrameError::InvalidJson(JsonError::DuplicateKey { ref key }))
            if key == "action"
    ));
}

#[test]
fn planted_bug_break_test_unknown_action_and_split_coalesced_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("local addr");

    let agent_thread = thread::spawn(move || {
        let mut session =
            AgentSession::new("rust_7", RecordingBackend::new(TransportKind::Iceoryx2));
        let cfg = RunConfig {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Some(Duration::from_secs(5)),
            write_timeout: Some(Duration::from_secs(5)),
        };
        connect_and_run(addr, &mut session, cfg).expect("agent session completes")
    });

    let (mut conn, _) = listener.accept().expect("accept agent");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut reader = BufReader::new(conn.try_clone().expect("clone tcp stream"));

    let init = read_json_line(&mut reader);
    assert_eq!(
        init.get("data")
            .and_then(|d| d.get("SDK_name"))
            .and_then(JsonValue::as_str),
        Some("rust_7")
    );

    // Split TCP write: send "bogus_action" across 1-byte chunks so framing must reassemble.
    let split_req =
        br#"{"action":"bogus_action","data":{"note":"split } frame"},"test_id":"t-bogus-split"}"#;
    for byte in split_req {
        conn.write_all(&[*byte]).expect("write single byte");
        conn.flush().expect("flush single byte");
    }
    let bogus_resp = read_json_line(&mut reader);
    assert_eq!(
        bogus_resp.get("action").and_then(JsonValue::as_str),
        Some("bogus_action")
    );
    assert_eq!(
        bogus_resp.get("test_id").and_then(JsonValue::as_str),
        Some("t-bogus-split")
    );
    assert_ne!(
        response_code(&bogus_resp),
        UCode::Ok.number(),
        "unknown action must NEVER return OK"
    );
    assert_eq!(response_code(&bogus_resp), UCode::Unimplemented.number());
    assert_eq!(response_code_name(&bogus_resp), "UNIMPLEMENTED");

    // Coalesced TCP write: 3 frames in one write_all (two raw adjacent objects + newline-separated third).
    let coalesced = concat!(
        r#"{"action":"initialize_transport","data":"up://ecu/1/1/0","test_id":"t-c1"}"#,
        r#"{"action":"bogus_action","data":{},"test_id":"t-c2"}"#,
        "\n",
        r#"{"action":"invokemethod","data":{"method":"echo"},"test_id":"t-c3"}"#,
        "\n"
    );
    conn.write_all(coalesced.as_bytes())
        .expect("write coalesced batch");
    conn.flush().expect("flush coalesced batch");

    let r1 = read_json_line(&mut reader);
    let r2 = read_json_line(&mut reader);
    let r3 = read_json_line(&mut reader);

    assert_eq!(r1.get("test_id").and_then(JsonValue::as_str), Some("t-c1"));
    assert_eq!(response_code(&r1), UCode::Ok.number());

    assert_eq!(r2.get("test_id").and_then(JsonValue::as_str), Some("t-c2"));
    assert_eq!(response_code(&r2), UCode::Unimplemented.number());
    assert_ne!(response_code(&r2), UCode::Ok.number());

    assert_eq!(r3.get("test_id").and_then(JsonValue::as_str), Some("t-c3"));
    assert_eq!(response_code(&r3), UCode::Unimplemented.number());
    assert_ne!(response_code(&r3), UCode::Ok.number());

    drop(reader);
    drop(conn);

    let stats = agent_thread.join().expect("agent joins");
    assert_eq!(stats.requests_handled, 4);
}

#[test]
fn binary_rejects_unknown_transport_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_up-tck-agent");

    for bad_transport in ["socket", "bogus_transport"] {
        let output = Command::new(bin)
            .args(["--transport", bad_transport, "--sdkname", "rust_1"])
            .output()
            .expect("spawn up-tck-agent binary");
        assert!(
            !output.status.success(),
            "binary must exit non-zero for unknown transport '{bad_transport}'"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unknown or unimplemented transport"),
            "stderr should report unknown or unimplemented transport, got: {stderr}"
        );
    }
}

#[test]
fn binary_loopback_handshake_and_unwired_fail_closed_responses() {
    let bin = env!("CARGO_BIN_EXE_up-tck-agent");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");

    let mut child = Command::new(bin)
        .args([
            "--transport",
            "mqtt5",
            "--sdkname",
            "rust_1",
            "--manager",
            &addr.to_string(),
        ])
        .spawn()
        .expect("spawn up-tck-agent");

    let (mut conn, _) = listener.accept().expect("accept binary connection");
    conn.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let mut reader = BufReader::new(conn.try_clone().expect("clone stream"));

    let init = read_json_line(&mut reader);
    assert_eq!(
        init.get("data")
            .and_then(|d| d.get("SDK_name"))
            .and_then(JsonValue::as_str),
        Some("rust_1")
    );

    // Unwired binary must return UNIMPLEMENTED for unknown action and unwired transport action.
    conn.write_all(
        br#"{"action":"bogus_action","data":{},"test_id":"bin-1"}{"action":"initialize_transport","data":"up://ecu/1/1/0","test_id":"bin-2"}"#,
    )
    .expect("write commands");
    conn.flush().expect("flush");

    let r1 = read_json_line(&mut reader);
    let r2 = read_json_line(&mut reader);
    assert_eq!(response_code(&r1), UCode::Unimplemented.number());
    assert_eq!(response_code(&r2), UCode::Unimplemented.number());

    drop(reader);
    drop(conn);

    let exit = child.wait().expect("wait on up-tck-agent");
    assert!(exit.success(), "agent should exit cleanly after EOF");
}
