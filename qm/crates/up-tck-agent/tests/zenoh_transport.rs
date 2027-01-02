// SPDX-License-Identifier: Apache-2.0

//! Live integration tests for `up-tck-agent` over real `Arc<dyn up_rust::UTransport>`
//! (`up_transport_zenoh::ZenohTransport` + `up_wire_protobuf::ProtobufAttributesCodec`):
//! - Two-endpoint `registerlistener` -> `send` -> receive -> `unregisterlistener` ->
//!   verify zero further delivery.
//! - Multi-guard refcounted RAII teardown: dropping ALL guards held for a
//!   listener/registration stops delivery completely.
//! - Filter validation: concrete-topic source with authority-only sink
//!   returns `INVALID_ARGUMENT` fail-closed.
//! - Unknown/invalid registrations and options return explicit error statuses.
//! - Real two-process TCP `up-tck-agent --transport zenoh` binary test verifying
//!   unsolicited `onreceive` push delivery before unregister and zero delivery after.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::json;
use up_core::{UMessageType, UUri};
use up_tck_agent::json::{JsonValue, parse_json, to_json_string};
use up_tck_agent::protocol::{AgentSession, ListenerHandle, TransportBackend, UCode};
use up_tck_agent::zenoh_backend::ZenohBackend;

fn resp_code(resp: &JsonValue) -> i64 {
    resp.get("data")
        .and_then(|d| d.get("code"))
        .and_then(JsonValue::as_i64)
        .expect("response data.code")
}

fn resp_message(resp: &JsonValue) -> &str {
    resp.get("data")
        .and_then(|d| d.get("message"))
        .and_then(JsonValue::as_str)
        .expect("response data.message")
}

fn read_json_line(reader: &mut BufReader<std::net::TcpStream>) -> JsonValue {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read line from agent");
    assert!(n > 0, "expected JSON line before EOF");
    parse_json(line.trim()).expect("valid JSON line from agent")
}

fn try_read_json_line_timeout(
    reader: &mut BufReader<std::net::TcpStream>,
    timeout: Duration,
) -> Option<JsonValue> {
    reader
        .get_ref()
        .set_read_timeout(Some(timeout))
        .expect("set read timeout");
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(parse_json(line.trim()).expect("valid JSON line")),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            None
        }
        Err(err) => panic!("unexpected TCP read error: {err}"),
    }
}

fn send_json_line(stream: &mut std::net::TcpStream, value: &JsonValue) {
    let mut encoded = to_json_string(value).expect("serialize JSON request");
    encoded.push('\n');
    stream.write_all(encoded.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
}

#[test]
fn two_endpoint_zenoh_register_send_receive_unregister_stops_delivery() {
    let mut receiver = AgentSession::new("rust_rx", ZenohBackend::new());
    let mut sender = AgentSession::new("rust_tx", ZenohBackend::new());

    // 1. Initialize receiver on an ephemeral loopback Zenoh TCP listener.
    let init_rx = receiver.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.agent.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locators = receiver
        .backend()
        .listening_locators()
        .expect("receiver listening locators");
    let locator = locators.first().expect("bound TCP locator").clone();

    // 2. Initialize sender connecting explicitly to the receiver's TCP locator.
    let init_tx = sender.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.agent.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    // 3. Register listener on receiver over real `Arc<dyn UTransport>`.
    let topic_filter = json!({
        "authority_name": "tck.agent.tx",
        "ue_id": 65538,
        "ue_version_major": 1,
        "resource_id": 32769
    });
    let reg_resp = receiver.handle_message(&json!({
        "action": "registerlistener",
        "data": topic_filter,
        "test_id": "rx-reg"
    }));
    assert_eq!(resp_code(&reg_resp), UCode::Ok.number(), "{reg_resp}");
    assert_eq!(receiver.active_listener_count(), 1);
    assert_eq!(receiver.backend().active_guard_count(), 1);

    let topic_uri = UUri::parse(b"//tck.agent.tx/2/1/1/8001").expect("parse topic URI");
    let matched = sender
        .backend()
        .wait_for_matching_subscriber(
            UMessageType::Publish,
            &topic_uri,
            None,
            Duration::from_secs(5),
        )
        .expect("wait_for_matching_subscriber");
    assert!(matched, "sender must observe receiver Zenoh subscription");

    // 4. Send message 1 from sender over real `Arc<dyn UTransport>::send`.
    let send_1 = sender.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": "UMESSAGE_TYPE_PUBLISH",
                "source": {
                    "authority_name": "tck.agent.tx",
                    "ue_id": 65538,
                    "ue_version_major": 1,
                    "resource_id": 32769
                },
                "priority": "UPRIORITY_CS1",
                "payload_format": "UPAYLOAD_FORMAT_TEXT"
            },
            "payload": "BYTES:hello-before-unregister"
        },
        "test_id": "tx-send-1"
    }));
    assert_eq!(resp_code(&send_1), UCode::Ok.number(), "{send_1}");

    let received = receiver
        .backend()
        .recv_message_timeout(Duration::from_secs(5))
        .expect("receiver must receive message 1 while registered");
    assert_eq!(received.attributes.source(), &topic_uri);
    assert_eq!(
        received.payload.as_deref(),
        Some(b"hello-before-unregister".as_slice())
    );

    // 5. Unregister listener and verify guard drops completely.
    let unreg_resp = receiver.handle_message(&json!({
        "action": "unregisterlistener",
        "data": topic_filter,
        "test_id": "rx-unreg"
    }));
    assert_eq!(resp_code(&unreg_resp), UCode::Ok.number(), "{unreg_resp}");
    assert_eq!(receiver.active_listener_count(), 0);
    assert_eq!(receiver.backend().active_guard_count(), 0);

    // Unregistering a second time must fail closed with NOT_FOUND.
    let unreg_again = receiver.handle_message(&json!({
        "action": "unregisterlistener",
        "data": topic_filter,
        "test_id": "rx-unreg-2"
    }));
    assert_eq!(resp_code(&unreg_again), UCode::NotFound.number());

    // 6. Send message 2 after unregister and verify ZERO further delivery.
    let send_2 = sender.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": "UMESSAGE_TYPE_PUBLISH",
                "source": {
                    "authority_name": "tck.agent.tx",
                    "ue_id": 65538,
                    "ue_version_major": 1,
                    "resource_id": 32769
                },
                "priority": "UPRIORITY_CS1",
                "payload_format": "UPAYLOAD_FORMAT_TEXT"
            },
            "payload": "BYTES:must-not-arrive-after-unregister"
        },
        "test_id": "tx-send-2"
    }));
    assert_eq!(resp_code(&send_2), UCode::Ok.number(), "{send_2}");

    let post_unreg = receiver
        .backend()
        .recv_message_timeout(Duration::from_millis(300));
    assert!(
        post_unreg.is_none(),
        "listener must not receive messages after unregisterlistener: {post_unreg:?}"
    );
}

#[test]
fn unregister_drops_all_refcounted_guards_held_for_same_registration() {
    let mut rx_backend = ZenohBackend::new();
    let mut tx_backend = ZenohBackend::new();

    let init_rx = rx_backend.initialize_transport(&json!({
        "authority_name": "tck.multi.rx",
        "listen_endpoints": ["tcp/127.0.0.1:0"]
    }));
    assert!(init_rx.is_ok(), "{init_rx:?}");
    let locator = rx_backend.listening_locators().expect("locators")[0].clone();

    let init_tx = tx_backend.initialize_transport(&json!({
        "authority_name": "tck.multi.tx",
        "connect_endpoints": [locator]
    }));
    assert!(init_tx.is_ok(), "{init_tx:?}");

    let filter = json!({
        "source": "//tck.multi.tx/2/1/1/8002"
    });
    let filter_key = to_json_string(&filter).expect("filter key");
    let handle = rx_backend
        .register_listener(&filter_key, &filter)
        .expect("register first guard");
    // Attach a second guard on the same registration to exercise refcounted teardown.
    rx_backend
        .attach_additional_guard(handle, &filter)
        .expect("attach second refcounted guard");
    assert_eq!(rx_backend.active_guard_count(), 2);

    let topic_uri = UUri::parse(b"//tck.multi.tx/2/1/1/8002").expect("topic");
    assert!(
        tx_backend
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5)
            )
            .expect("wait match")
    );

    // Unregistering once must unregister and drop ALL guards held for this registration.
    let unreg = rx_backend.unregister_listener(&filter_key, handle);
    assert!(unreg.is_ok(), "{unreg:?}");
    assert_eq!(rx_backend.active_guard_count(), 0);

    // Unknown handle must fail closed with NOT_FOUND.
    let bad_unreg = rx_backend.unregister_listener(&filter_key, ListenerHandle(999));
    assert_eq!(bad_unreg.code, UCode::NotFound);

    let send_status = tx_backend.send(
        &json!({
            "attributes": {
                "type": "UMESSAGE_TYPE_PUBLISH",
                "source": "//tck.multi.tx/2/1/1/8002",
                "priority": "UPRIORITY_CS1",
                "encoding": 6
            }
        }),
        Some(&json!("HEX:deadbeef")),
    );
    assert!(send_status.is_ok(), "{send_status:?}");

    let unexpected = rx_backend.recv_message_timeout(Duration::from_millis(300));
    assert!(
        unexpected.is_none(),
        "no refcounted guard may survive unregister_listener: {unexpected:?}"
    );
}

#[test]
fn zenoh_backend_enforces_filter_and_fail_closed_validation() {
    let mut session = AgentSession::new("rust_val", ZenohBackend::new());

    // Unknown option in initialize_transport must fail closed.
    let bad_opt = session.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.val",
            "bogus_option": true
        },
        "test_id": "v-bad-opt"
    }));
    assert_eq!(resp_code(&bad_opt), UCode::InvalidArgument.number());
    assert!(!session.is_transport_initialized());

    let ok_init = session.handle_message(&json!({
        "action": "initialize_transport",
        "data": "up://tck.val/2/1/1/0",
        "test_id": "v-init"
    }));
    assert_eq!(resp_code(&ok_init), UCode::Ok.number(), "{ok_init}");

    // Concrete-topic source with authority-only sink returns INVALID_ARGUMENT.
    let filter_resp = session.handle_message(&json!({
        "action": "registerlistener",
        "data": {
            "source": "//tck.src/10AB/1/1/8001",
            "sink": "//tck.val/FFFF/FFFF/FF/FFFF"
        },
        "test_id": "v-topic-auth-sink"
    }));
    assert_eq!(
        resp_code(&filter_resp),
        UCode::InvalidArgument.number(),
        "concrete-topic source with authority-only sink must return INVALID_ARGUMENT: {filter_resp}"
    );
    assert_eq!(session.active_listener_count(), 0);

    // Unknown command remains UNIMPLEMENTED.
    let unimpl = session.handle_message(&json!({
        "action": "invokemethod",
        "data": {},
        "test_id": "v-unimpl"
    }));
    assert_eq!(resp_code(&unimpl), UCode::Unimplemented.number());
}

#[test]
fn two_process_zenoh_agent_binaries_exchange_send_and_onreceive_then_stop_after_unregister() {
    let bin = env!("CARGO_BIN_EXE_up-tck-agent");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind manager listener");
    let manager_addr = listener.local_addr().expect("manager addr");

    let mut rx_child = Command::new(bin)
        .args([
            "--transport",
            "zenoh",
            "--sdkname",
            "rust_rx_bin",
            "--manager",
            &manager_addr.to_string(),
        ])
        .spawn()
        .expect("spawn receiver agent");
    let (mut rx_conn, _) = listener.accept().expect("accept receiver agent");
    rx_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("rx timeout");
    let mut rx_reader = BufReader::new(rx_conn.try_clone().expect("clone rx stream"));
    let rx_hello = read_json_line(&mut rx_reader);
    assert_eq!(
        rx_hello.get("ue").and_then(JsonValue::as_str),
        Some("rust_rx_bin")
    );

    let mut tx_child = Command::new(bin)
        .args([
            "--transport",
            "zenoh",
            "--sdkname",
            "rust_tx_bin",
            "--manager",
            &manager_addr.to_string(),
        ])
        .spawn()
        .expect("spawn sender agent");
    let (mut tx_conn, _) = listener.accept().expect("accept sender agent");
    tx_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("tx timeout");
    let mut tx_reader = BufReader::new(tx_conn.try_clone().expect("clone tx stream"));
    let tx_hello = read_json_line(&mut tx_reader);
    assert_eq!(
        tx_hello.get("ue").and_then(JsonValue::as_str),
        Some("rust_tx_bin")
    );

    // 1. Initialize receiver and extract its ephemeral listening TCP locator from status.message.
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "initialize_transport",
            "data": {
                "authority_name": "tck.bin.rx",
                "listen_endpoints": ["tcp/127.0.0.1:0"]
            },
            "test_id": "bin-rx-init"
        }),
    );
    let rx_init_resp = read_json_line(&mut rx_reader);
    assert_eq!(
        resp_code(&rx_init_resp),
        UCode::Ok.number(),
        "{rx_init_resp}"
    );
    let locator = resp_message(&rx_init_resp)
        .strip_prefix("listening=")
        .and_then(|s| s.split(',').next())
        .expect("listening locator in initialize_transport response")
        .to_owned();

    // 2. Register listener on receiver binary.
    let filter = json!({
        "authority_name": "tck.bin.tx",
        "ue_id": 65538,
        "ue_version_major": 1,
        "resource_id": 32769
    });
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "registerlistener",
            "data": filter,
            "test_id": "bin-rx-reg"
        }),
    );
    let rx_reg_resp = read_json_line(&mut rx_reader);
    assert_eq!(resp_code(&rx_reg_resp), UCode::Ok.number(), "{rx_reg_resp}");

    // 3. Initialize sender binary connecting to receiver's locator.
    send_json_line(
        &mut tx_conn,
        &json!({
            "action": "initialize_transport",
            "data": {
                "authority_name": "tck.bin.tx",
                "connect_endpoints": [locator]
            },
            "test_id": "bin-tx-init"
        }),
    );
    let tx_init_resp = read_json_line(&mut tx_reader);
    assert_eq!(
        resp_code(&tx_init_resp),
        UCode::Ok.number(),
        "{tx_init_resp}"
    );

    // 4. Retry send briefly until Zenoh session routing completes, then verify live `onreceive`.
    let send_req = json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": "UMESSAGE_TYPE_PUBLISH",
                "source": {
                    "authority_name": "tck.bin.tx",
                    "ue_id": 65538,
                    "ue_version_major": 1,
                    "resource_id": 32769
                },
                "priority": "UPRIORITY_CS1",
                "encoding": 6
            },
            "payload": "HEX:cafebabe"
        },
        "test_id": "bin-tx-send-1"
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut received_onreceive: Option<JsonValue> = None;
    while Instant::now() < deadline && received_onreceive.is_none() {
        send_json_line(&mut tx_conn, &send_req);
        let send_resp = read_json_line(&mut tx_reader);
        assert_eq!(resp_code(&send_resp), UCode::Ok.number(), "{send_resp}");
        if let Some(evt) = try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(150)) {
            received_onreceive = Some(evt);
        }
    }
    let evt = received_onreceive.expect("receiver binary must emit onreceive over TCP");
    assert_eq!(
        evt.get("action").and_then(JsonValue::as_str),
        Some("onreceive")
    );
    assert_eq!(
        evt.get("ue").and_then(JsonValue::as_str),
        Some("rust_rx_bin")
    );
    assert_eq!(
        evt.get("data")
            .and_then(|d| d.get("payload"))
            .and_then(JsonValue::as_str),
        Some("HEX:cafebabe")
    );

    // 5. Unregister listener on receiver binary.
    rx_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("restore rx timeout");
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "unregisterlistener",
            "data": filter,
            "test_id": "bin-rx-unreg"
        }),
    );
    // Drain any duplicate in-flight onreceive from the warmup loop before reading the response.
    let unreg_resp = loop {
        let msg = read_json_line(&mut rx_reader);
        if msg.get("action").and_then(JsonValue::as_str) == Some("unregisterlistener") {
            break msg;
        }
    };
    assert_eq!(resp_code(&unreg_resp), UCode::Ok.number(), "{unreg_resp}");

    // 6. Send a fresh message with a distinct payload and confirm ZERO onreceive after unregister.
    send_json_line(
        &mut tx_conn,
        &json!({
            "action": "send",
            "data": {
                "attributes": {
                    "type": "UMESSAGE_TYPE_PUBLISH",
                    "source": {
                        "authority_name": "tck.bin.tx",
                        "ue_id": 65538,
                        "ue_version_major": 1,
                        "resource_id": 32769
                    },
                    "priority": "UPRIORITY_CS1",
                    "encoding": 6
                },
                "payload": "HEX:feedface"
            },
            "test_id": "bin-tx-send-2"
        }),
    );
    let send_2_resp = read_json_line(&mut tx_reader);
    assert_eq!(resp_code(&send_2_resp), UCode::Ok.number(), "{send_2_resp}");

    let post_unreg_evt = try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(300));
    assert!(
        post_unreg_evt.is_none(),
        "receiver binary must emit zero onreceive after unregisterlistener: {post_unreg_evt:?}"
    );

    drop(rx_reader);
    drop(rx_conn);
    drop(tx_reader);
    drop(tx_conn);

    assert!(rx_child.wait().expect("wait rx").success());
    assert!(tx_child.wait().expect("wait tx").success());
}
