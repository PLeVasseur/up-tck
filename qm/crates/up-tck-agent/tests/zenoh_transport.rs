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
use up_core::{EncodingId, UMessageType, UUri};
use up_tck_agent::json::{JsonValue, parse_json, to_json_string};
use up_tck_agent::protocol::{AgentSession, UCode};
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
    assert_eq!(received.attributes.encoding(), Some(EncodingId(7)));
    assert_eq!(
        received.onreceive_data["attributes"]["encoding"],
        json!(7),
        "UPAYLOAD_FORMAT_TEXT must arrive on the wire as encoding 7"
    );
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
fn numeric_message_types_and_permission_level_traceparent_roundtrip() {
    let mut rx = AgentSession::new("rust_rx_attrs", ZenohBackend::new());
    let mut tx = AgentSession::new("rust_tx_attrs", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.attrs.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "attrs-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let init_tx = tx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.attrs.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "attrs-tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    // Register listeners for Publish (1), Request (2), Response (3), and Notification (4).
    let pub_topic = "//tck.attrs.tx/2/1/1/8001";
    let req_src = "//tck.attrs.tx/2/1/1/0";
    let req_sink = "//tck.attrs.rx/2/1/1/1";
    let resp_src = "//tck.attrs.tx/2/1/1/1";
    let resp_sink = "//tck.attrs.rx/2/1/1/0";
    let notif_src = "//tck.attrs.tx/2/1/1/8002";
    let notif_sink = "//tck.attrs.rx/2/1/1/0";

    for (label, data) in [
        ("reg-pub", json!({"source": pub_topic})),
        ("reg-req", json!({"source": req_src, "sink": req_sink})),
        ("reg-res", json!({"source": resp_src, "sink": resp_sink})),
        ("reg-not", json!({"source": notif_src, "sink": notif_sink})),
    ] {
        let resp = rx.handle_message(&json!({
            "action": "registerlistener",
            "data": data,
            "test_id": label
        }));
        assert_eq!(resp_code(&resp), UCode::Ok.number(), "{label}: {resp}");
    }

    let pub_uri = UUri::parse(pub_topic.as_bytes()).expect("pub uri");
    let req_src_uri = UUri::parse(req_src.as_bytes()).expect("req src");
    let req_sink_uri = UUri::parse(req_sink.as_bytes()).expect("req sink");
    let resp_src_uri = UUri::parse(resp_src.as_bytes()).expect("resp src");
    let resp_sink_uri = UUri::parse(resp_sink.as_bytes()).expect("resp sink");
    let notif_src_uri = UUri::parse(notif_src.as_bytes()).expect("notif src");
    let notif_sink_uri = UUri::parse(notif_sink.as_bytes()).expect("notif sink");

    for (kind, src, sink) in [
        (UMessageType::Publish, &pub_uri, None),
        (UMessageType::Request, &req_src_uri, Some(&req_sink_uri)),
        (UMessageType::Response, &resp_src_uri, Some(&resp_sink_uri)),
        (
            UMessageType::Notification,
            &notif_src_uri,
            Some(&notif_sink_uri),
        ),
    ] {
        assert!(
            tx.backend()
                .wait_for_matching_subscriber(kind, src, sink, Duration::from_secs(5))
                .expect("wait match"),
            "missing subscriber match for {kind:?}"
        );
    }

    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    // 1. Numeric Publish (1) with traceparent preserved in onreceive JSON.
    let send_pub = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 1,
                "source": pub_topic,
                "priority": "UPRIORITY_CS1",
                "traceparent": trace,
                "encoding": 6
            },
            "payload": "HEX:0102"
        },
        "test_id": "num-pub"
    }));
    assert_eq!(resp_code(&send_pub), UCode::Ok.number(), "{send_pub}");
    let got_pub = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive numeric publish");
    assert_eq!(got_pub.attributes.kind(), UMessageType::Publish);
    assert_eq!(got_pub.attributes.traceparent(), Some(trace.as_bytes()));
    assert_eq!(
        got_pub.onreceive_data["attributes"]["type"],
        json!("UMESSAGE_TYPE_PUBLISH")
    );
    assert_eq!(
        got_pub.onreceive_data["attributes"]["traceparent"],
        json!(trace)
    );

    // 2. Numeric Request (2) with permission_level=7 and traceparent preserved in onreceive JSON.
    let send_req = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 2,
                "source": req_src,
                "sink": req_sink,
                "priority": 5,
                "ttl": 5000,
                "permission_level": 7,
                "traceparent": trace,
                "encoding": 6
            },
            "payload": "HEX:0a"
        },
        "test_id": "num-req"
    }));
    assert_eq!(resp_code(&send_req), UCode::Ok.number(), "{send_req}");
    let got_req = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive numeric request");
    assert_eq!(got_req.attributes.kind(), UMessageType::Request);
    assert_eq!(got_req.attributes.permission_level(), Some(7));
    assert_eq!(got_req.attributes.traceparent(), Some(trace.as_bytes()));
    assert_eq!(
        got_req.onreceive_data["attributes"]["type"],
        json!("UMESSAGE_TYPE_REQUEST")
    );
    assert_eq!(
        got_req.onreceive_data["attributes"]["permission_level"],
        json!(7)
    );
    assert_eq!(
        got_req.onreceive_data["attributes"]["traceparent"],
        json!(trace)
    );

    // 3. Numeric Response (3) with reqid + traceparent.
    let send_res = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 3,
                "source": resp_src,
                "sink": resp_sink,
                "priority": 5,
                "ttl": 5000,
                "reqid": {"msb": "112930000000020480", "lsb": "9223372036854775809"},
                "traceparent": trace,
                "encoding": 6
            },
            "payload": "HEX:0b"
        },
        "test_id": "num-res"
    }));
    assert_eq!(resp_code(&send_res), UCode::Ok.number(), "{send_res}");
    let got_res = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive numeric response");
    assert_eq!(got_res.attributes.kind(), UMessageType::Response);
    assert_eq!(
        got_res.onreceive_data["attributes"]["type"],
        json!("UMESSAGE_TYPE_RESPONSE")
    );
    assert_eq!(
        got_res.onreceive_data["attributes"]["traceparent"],
        json!(trace)
    );

    // 4. Numeric Notification (4) with traceparent.
    let send_not = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 4,
                "source": notif_src,
                "sink": notif_sink,
                "priority": 5,
                "ttl": 5000,
                "traceparent": trace,
                "encoding": 6
            },
            "payload": "HEX:0c"
        },
        "test_id": "num-not"
    }));
    assert_eq!(resp_code(&send_not), UCode::Ok.number(), "{send_not}");
    let got_not = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive numeric notification");
    assert_eq!(got_not.attributes.kind(), UMessageType::Notification);
    assert_eq!(
        got_not.onreceive_data["attributes"]["type"],
        json!("UMESSAGE_TYPE_NOTIFICATION")
    );
    assert_eq!(
        got_not.onreceive_data["attributes"]["traceparent"],
        json!(trace)
    );
}

#[test]
fn listener_aliases_reinit_and_mailbox_purge_stay_synchronized() {
    let mut rx = AgentSession::new("rust_rx_sync", ZenohBackend::new());
    let mut tx = AgentSession::new("rust_tx_sync", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.sync.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "sync-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let init_tx = tx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.sync.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "sync-tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    let filter_str = json!({"source": "//tck.sync.tx/2/1/1/8001"});
    let filter_obj = json!({
        "authority_name": "tck.sync.tx",
        "ue_id": 65538,
        "ue_version_major": 1,
        "resource_id": 32769
    });

    // 1. Register string-form filter; object-form alias MUST return ALREADY_EXISTS (no duplicate).
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_str, "test_id": "a1"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_obj, "test_id": "a2"
        }))),
        UCode::AlreadyExists.number()
    );

    // 2. Invalid URI unregister MUST return INVALID_ARGUMENT (NOT NOT_FOUND).
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener",
            "data": {"source": "invalid"},
            "test_id": "a-invalid"
        }))),
        UCode::InvalidArgument.number()
    );

    // 3. Unregistering via object-form alias MUST remove the string-form registration cleanly.
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener", "data": filter_obj, "test_id": "a-unreg-obj"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(rx.active_listener_count(), 0);
    assert_eq!(rx.backend().active_guard_count(), 0);

    // 4. Re-register via object-form, send 1 publish -> EXACTLY ONE onreceive, zero duplicates.
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_obj, "test_id": "a-reg-obj"
        }))),
        UCode::Ok.number()
    );
    let topic_uri = UUri::parse(b"//tck.sync.tx/2/1/1/8001").expect("topic");
    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait match")
    );
    assert_eq!(
        resp_code(&tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {"type": "PUBLISH", "source": "//tck.sync.tx/2/1/1/8001"},
                "payload": "HEX:1234"
            },
            "test_id": "a-pub-1"
        }))),
        UCode::Ok.number()
    );
    let got_one = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("single delivery");
    assert_eq!(got_one.payload.as_deref(), Some([0x12_u8, 0x34].as_slice()));
    assert!(
        rx.backend()
            .recv_message_timeout(Duration::from_millis(250))
            .is_none(),
        "alias sequence must never deliver duplicate events"
    );

    // 5. Queue an unread message, then call unregisterlistener -> queued event MUST be purged.
    assert_eq!(
        resp_code(&tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {"type": "PUBLISH", "source": "//tck.sync.tx/2/1/1/8001"},
                "payload": "HEX:5678"
            },
            "test_id": "a-pub-queued-unreg"
        }))),
        UCode::Ok.number()
    );
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener", "data": filter_str, "test_id": "a-unreg-purge"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(
        rx.try_pop_onreceive(),
        None,
        "unregister must purge pending mailbox events"
    );

    // 6. Re-register, queue an unread message, then call initialize_transport while live ->
    //    old generation retired atomically, stale mailbox purged, re-register & unregister work cleanly.
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_obj, "test_id": "r-reg-1"
        }))),
        UCode::Ok.number()
    );
    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait match 2")
    );
    assert_eq!(
        resp_code(&tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {"type": "PUBLISH", "source": "//tck.sync.tx/2/1/1/8001"},
                "payload": "HEX:9abc"
            },
            "test_id": "r-pub-stale"
        }))),
        UCode::Ok.number()
    );
    std::thread::sleep(Duration::from_millis(150));

    let reinit = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.sync.rx.gen2",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "r-reinit"
    }));
    assert_eq!(resp_code(&reinit), UCode::Ok.number(), "{reinit}");
    assert_eq!(rx.active_listener_count(), 0);
    assert_eq!(rx.backend().active_guard_count(), 0);
    assert_eq!(
        rx.try_pop_onreceive(),
        None,
        "stale mailbox event from retired generation must not escape after reinit"
    );

    // Post-reinit register -> unregister -> re-register must all return OK (zero 6/5/6 desync).
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_obj, "test_id": "r-reg-2"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener", "data": filter_obj, "test_id": "r-unreg-2"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener", "data": filter_obj, "test_id": "r-reg-3"
        }))),
        UCode::Ok.number()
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

#[test]
fn all_published_payload_format_names_roundtrip_and_unknown_rejected_before_publish() {
    let mut rx = AgentSession::new("rust_rx_fmt", ZenohBackend::new());
    let mut tx = AgentSession::new("rust_tx_fmt", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.fmt.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "fmt-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let init_tx = tx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.fmt.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "fmt-tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    let topic = "//tck.fmt.tx/2/1/1/8001";
    let reg = rx.handle_message(&json!({
        "action": "registerlistener",
        "data": {"source": topic},
        "test_id": "fmt-reg"
    }));
    assert_eq!(resp_code(&reg), UCode::Ok.number(), "{reg}");

    let topic_uri = UUri::parse(topic.as_bytes()).expect("topic uri");
    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait match")
    );

    let published_formats = [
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

    for (name, expected_encoding) in published_formats {
        let send_resp = tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {
                    "type": "UMESSAGE_TYPE_PUBLISH",
                    "source": topic,
                    "priority": "UPRIORITY_CS1",
                    "payload_format": name
                },
                "payload": format!("BYTES:probe-{expected_encoding}")
            },
            "test_id": format!("fmt-send-{expected_encoding}")
        }));
        assert_eq!(
            resp_code(&send_resp),
            UCode::Ok.number(),
            "{name}: {send_resp}"
        );

        let received = rx
            .backend()
            .recv_message_timeout(Duration::from_secs(3))
            .unwrap_or_else(|| panic!("expected delivery for {name}"));
        assert_eq!(
            received.attributes.encoding(),
            Some(EncodingId(expected_encoding)),
            "decoded attributes encoding mismatch for {name}"
        );
        assert_eq!(
            received.onreceive_data["attributes"]["encoding"],
            json!(expected_encoding),
            "onreceive JSON encoding integer mismatch for {name}"
        );
    }

    for unknown in ["UPAYLOAD_FORMAT_BOGUS", "UPAYLOAD_FORMAT_CBOR", "TEXT"] {
        let bad_resp = tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {
                    "type": "UMESSAGE_TYPE_PUBLISH",
                    "source": topic,
                    "priority": "UPRIORITY_CS1",
                    "payload_format": unknown
                },
                "payload": "BYTES:must-not-publish"
            },
            "test_id": format!("fmt-bad-{unknown}")
        }));
        assert_eq!(
            resp_code(&bad_resp),
            UCode::InvalidArgument.number(),
            "unknown format '{unknown}' must be rejected before publish: {bad_resp}"
        );
    }
    assert!(
        rx.backend()
            .recv_message_timeout(Duration::from_millis(250))
            .is_none(),
        "unknown payload_format names must never publish onto Zenoh"
    );
}

#[test]
fn independent_zenoh_backends_mint_distinct_message_ids_when_omitted() {
    let mut rx = AgentSession::new("rust_rx_ids", ZenohBackend::new());
    let mut tx_a = AgentSession::new("rust_tx_alice", ZenohBackend::new());
    let mut tx_b = AgentSession::new("rust_tx_bob", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.ids.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "ids-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let topic_a = "//tck.ids.alice/2/1/1/8001";
    let topic_b = "//tck.ids.bob/2/1/1/8001";
    for (label, topic) in [("reg-a", topic_a), ("reg-b", topic_b)] {
        let reg = rx.handle_message(&json!({
            "action": "registerlistener",
            "data": {"source": topic},
            "test_id": label
        }));
        assert_eq!(resp_code(&reg), UCode::Ok.number(), "{reg}");
    }
    for (tx, auth, label) in [
        (&mut tx_a, "tck.ids.alice", "tx-a-init"),
        (&mut tx_b, "tck.ids.bob", "tx-b-init"),
    ] {
        let init = tx.handle_message(&json!({
            "action": "initialize_transport",
            "data": {
                "authority_name": auth,
                "connect_endpoints": [locator.clone()]
            },
            "test_id": label
        }));
        assert_eq!(resp_code(&init), UCode::Ok.number(), "{init}");
    }
    for (tx, topic) in [(&tx_a, topic_a), (&tx_b, topic_b)] {
        let uri = UUri::parse(topic.as_bytes()).expect("topic uri");
        assert!(
            tx.backend()
                .wait_for_matching_subscriber(
                    UMessageType::Publish,
                    &uri,
                    None,
                    Duration::from_secs(5),
                )
                .expect("wait match")
        );
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    for pair in 0..8 {
        for (tx, topic, tag) in [
            (&mut tx_a, topic_a, format!("a-{pair}")),
            (&mut tx_b, topic_b, format!("b-{pair}")),
        ] {
            let st = tx.handle_message(&json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": 6
                    },
                    "payload": "BYTES:sample"
                },
                "test_id": tag
            }));
            assert_eq!(resp_code(&st), UCode::Ok.number(), "{st}");
        }
        let first = rx
            .backend()
            .recv_message_timeout(Duration::from_secs(3))
            .expect("receive pair item 1");
        let second = rx
            .backend()
            .recv_message_timeout(Duration::from_secs(3))
            .expect("receive pair item 2");
        assert!(first.attributes.id().is_uprotocol());
        assert!(second.attributes.id().is_uprotocol());
        assert_ne!(
            first.attributes.id(),
            second.attributes.id(),
            "paired sends at pair {pair} collided"
        );
        assert!(seen_ids.insert((first.attributes.id().msb(), first.attributes.id().lsb())));
        assert!(seen_ids.insert((second.attributes.id().msb(), second.attributes.id().lsb())));
    }
    assert_eq!(seen_ids.len(), 16);
}

#[test]
fn send_encoding_and_payload_aliases_deliver_or_reject_fail_closed() {
    let mut rx = AgentSession::new("rust_rx_send_alias", ZenohBackend::new());
    let mut tx = AgentSession::new("rust_tx_send_alias", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.salias.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "sa-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let init_tx = tx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.salias.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "sa-tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    let topic = "//tck.salias.tx/2/1/1/8001";
    let reg = rx.handle_message(&json!({
        "action": "registerlistener",
        "data": {"source": topic},
        "test_id": "sa-reg"
    }));
    assert_eq!(resp_code(&reg), UCode::Ok.number(), "{reg}");

    let topic_uri = UUri::parse(topic.as_bytes()).expect("topic uri");
    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait match")
    );

    // 1. `"encoding": null` + `"payload_format": "UPAYLOAD_FORMAT_PROTOBUF"` -> delivers 2 (NOT 6).
    let st_null_enc_pb = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 1,
                "source": topic,
                "encoding": null,
                "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
            },
            "payload": "HEX:0001ff"
        },
        "test_id": "sa-null-enc-pb"
    }));
    assert_eq!(
        resp_code(&st_null_enc_pb),
        UCode::Ok.number(),
        "{st_null_enc_pb}"
    );
    let got_pb = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive protobuf message behind null encoding");
    assert_eq!(got_pb.attributes.encoding(), Some(EncodingId(2)));
    assert_eq!(got_pb.onreceive_data["attributes"]["encoding"], json!(2));
    assert_eq!(
        got_pb.payload.as_deref(),
        Some([0x00, 0x01, 0xff].as_slice())
    );

    // 2. Top-level `"payload": null` + nested `data.payload: "HEX:0001ff"` -> delivers exact bytes.
    let st_null_top = tx.handle_message(&json!({
        "action": "send",
        "payload": null,
        "data": {
            "attributes": {
                "type": 1,
                "source": topic
            },
            "payload": "HEX:0001ff"
        },
        "test_id": "sa-null-top"
    }));
    assert_eq!(resp_code(&st_null_top), UCode::Ok.number(), "{st_null_top}");
    let got_nested = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive nested payload behind null top-level payload");
    assert_eq!(got_nested.attributes.encoding(), Some(EncodingId(6)));
    assert_eq!(
        got_nested.payload.as_deref(),
        Some([0x00, 0x01, 0xff].as_slice())
    );
    assert_eq!(got_nested.onreceive_data["payload"], json!("HEX:0001ff"));

    // 3. Combined `"encoding": null` + `"payload_format"` + `"payload": null` + nested `data.payload`.
    let st_combined = tx.handle_message(&json!({
        "action": "send",
        "payload": null,
        "data": {
            "attributes": {
                "type": 1,
                "source": topic,
                "encoding": null,
                "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
            },
            "payload": "HEX:0001ff"
        },
        "test_id": "sa-combined"
    }));
    assert_eq!(resp_code(&st_combined), UCode::Ok.number(), "{st_combined}");
    let got_combined = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive combined null-shadowed payload and format");
    assert_eq!(got_combined.attributes.encoding(), Some(EncodingId(2)));
    assert_eq!(
        got_combined.payload.as_deref(),
        Some([0x00, 0x01, 0xff].as_slice())
    );

    // 4. Single explicit non-null `"encoding": 0` and top-level `"payload": "HEX:0900"` (with null aliases).
    let st_explicit = tx.handle_message(&json!({
        "action": "send",
        "payload": "HEX:0900",
        "data": {
            "attributes": {
                "type": 1,
                "source": topic,
                "encoding": 0,
                "payload_format": null
            },
            "payload": null
        },
        "test_id": "sa-explicit"
    }));
    assert_eq!(resp_code(&st_explicit), UCode::Ok.number(), "{st_explicit}");
    let got_explicit = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("receive explicit encoding 0 and top-level payload");
    assert_eq!(got_explicit.attributes.encoding(), Some(EncodingId(0)));
    assert_eq!(
        got_explicit.payload.as_deref(),
        Some([0x09, 0x00].as_slice())
    );

    // 5. All invalid/conflicting send alias combinations MUST return INVALID_ARGUMENT with 0 deliveries.
    let invalid_cases = [
        (
            "null-enc-unknown-format",
            json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": null,
                        "payload_format": "UNKNOWN_FORMAT"
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "sa-bad-1"
            }),
        ),
        (
            "concrete-enc-unknown-format",
            json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": 0,
                        "payload_format": "UNKNOWN_FORMAT"
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "sa-bad-2"
            }),
        ),
        (
            "concrete-enc-and-concrete-format",
            json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": 0,
                        "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "sa-bad-3"
            }),
        ),
        (
            "concrete-enc-and-matching-format",
            json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic,
                        "encoding": 2,
                        "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "sa-bad-4"
            }),
        ),
        (
            "null-top-malformed-nested-payload",
            json!({
                "action": "send",
                "payload": null,
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic
                    },
                    "payload": true
                },
                "test_id": "sa-bad-5"
            }),
        ),
        (
            "malformed-top-null-nested-payload",
            json!({
                "action": "send",
                "payload": false,
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic
                    },
                    "payload": null
                },
                "test_id": "sa-bad-6"
            }),
        ),
        (
            "two-non-null-payloads-differing",
            json!({
                "action": "send",
                "payload": "HEX:0900",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "sa-bad-7"
            }),
        ),
        (
            "two-non-null-payloads-identical",
            json!({
                "action": "send",
                "payload": "HEX:0900",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": topic
                    },
                    "payload": "HEX:0900"
                },
                "test_id": "sa-bad-8"
            }),
        ),
    ];

    for (label, req) in invalid_cases {
        let resp = tx.handle_message(&req);
        assert_eq!(
            resp_code(&resp),
            UCode::InvalidArgument.number(),
            "{label} must fail closed with INVALID_ARGUMENT: {resp}"
        );
    }

    assert!(
        rx.backend()
            .recv_message_timeout(Duration::from_millis(300))
            .is_none(),
        "rejected send alias cases must produce zero deliveries"
    );
}

#[test]
fn listener_source_and_sink_aliases_route_notifications_and_enforce_filter_validation() {
    let mut rx = AgentSession::new("rust_rx_lalias", ZenohBackend::new());
    let mut tx = AgentSession::new("rust_tx_lalias", ZenohBackend::new());

    let init_rx = rx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.lalias.rx",
            "listen_endpoints": ["tcp/127.0.0.1:0"]
        },
        "test_id": "la-rx-init"
    }));
    assert_eq!(resp_code(&init_rx), UCode::Ok.number(), "{init_rx}");
    let locator = rx.backend().listening_locators().expect("locators")[0].clone();

    let init_tx = tx.handle_message(&json!({
        "action": "initialize_transport",
        "data": {
            "authority_name": "tck.lalias.tx",
            "connect_endpoints": [locator]
        },
        "test_id": "la-tx-init"
    }));
    assert_eq!(resp_code(&init_tx), UCode::Ok.number(), "{init_tx}");

    let topic = "//tck.lalias.tx/2/1/1/8001";
    let notif_sink = "//tck.lalias.rx/2/1/1/0";
    let topic_uri = UUri::parse(topic.as_bytes()).expect("topic uri");
    let notif_sink_uri = UUri::parse(notif_sink.as_bytes()).expect("notif sink uri");

    // 1. `"sink": null` + `"sink_filter"` on a Notification topic must register the
    //    directed Notification route (NOT Publish), deliver Notification only, and
    //    remove cleanly by the directed filter.
    let reg_notif = rx.handle_message(&json!({
        "action": "registerlistener",
        "data": {
            "source": topic,
            "sink": null,
            "sink_filter": notif_sink
        },
        "test_id": "la-reg-notif"
    }));
    assert_eq!(resp_code(&reg_notif), UCode::Ok.number(), "{reg_notif}");
    assert_eq!(rx.active_listener_count(), 1);

    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Notification,
                &topic_uri,
                Some(&notif_sink_uri),
                Duration::from_secs(5),
            )
            .expect("wait notification match"),
        "null sink with sink_filter must subscribe the directed Notification route"
    );

    // Publish on the same topic must NOT match the directed Notification listener.
    let pub_send = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 1,
                "source": topic,
                "encoding": 6
            },
            "payload": "HEX:dead"
        },
        "test_id": "la-send-pub"
    }));
    assert_eq!(resp_code(&pub_send), UCode::Ok.number(), "{pub_send}");
    assert!(
        rx.backend()
            .recv_message_timeout(Duration::from_millis(250))
            .is_none(),
        "directed Notification listener must not receive Publish traffic"
    );

    // Notification to the directed sink MUST arrive.
    let notif_send = tx.handle_message(&json!({
        "action": "send",
        "data": {
            "attributes": {
                "type": 4,
                "source": topic,
                "sink": notif_sink,
                "encoding": 6
            },
            "payload": "HEX:beef"
        },
        "test_id": "la-send-notif"
    }));
    assert_eq!(resp_code(&notif_send), UCode::Ok.number(), "{notif_send}");
    let got_notif = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("directed Notification must arrive");
    assert_eq!(got_notif.attributes.kind(), UMessageType::Notification);
    assert_eq!(got_notif.attributes.sink(), Some(&notif_sink_uri));
    assert_eq!(got_notif.payload.as_deref(), Some([0xbe, 0xef].as_slice()));

    // Source-only unregister must return NOT_FOUND (not remove the directed route).
    let unreg_source_only = rx.handle_message(&json!({
        "action": "unregisterlistener",
        "data": {"source": topic},
        "test_id": "la-unreg-wrong"
    }));
    assert_eq!(
        resp_code(&unreg_source_only),
        UCode::NotFound.number(),
        "{unreg_source_only}"
    );
    assert_eq!(rx.active_listener_count(), 1);

    // Unregistering by directed filter (without null shadow) must succeed cleanly.
    let unreg_directed = rx.handle_message(&json!({
        "action": "unregisterlistener",
        "data": {"source": topic, "sink_filter": notif_sink},
        "test_id": "la-unreg-directed"
    }));
    assert_eq!(
        resp_code(&unreg_directed),
        UCode::Ok.number(),
        "{unreg_directed}"
    );
    assert_eq!(rx.active_listener_count(), 0);
    assert_eq!(rx.backend().active_guard_count(), 0);

    // 2. `"sink": null` + authority-only `"sink_filter"` on a concrete topic MUST fail
    //    with INVALID_ARGUMENT (filter validation cannot be bypassed via null sink).
    let auth_only_null_sink = rx.handle_message(&json!({
        "action": "registerlistener",
        "data": {
            "source": topic,
            "sink": null,
            "sink_filter": "//tck.lalias.rx/FFFF/FFFF/FF/FFFF"
        },
        "test_id": "la-auth-only-null-sink"
    }));
    assert_eq!(
        resp_code(&auth_only_null_sink),
        UCode::InvalidArgument.number(),
        "null sink must not bypass concrete-topic + authority-only sink refusal: {auth_only_null_sink}"
    );
    assert_eq!(rx.active_listener_count(), 0);

    // Additional parity checks for absent sink vs null sink across filter shapes.
    for (label, src, bad_sink) in [
        ("zero-sink", topic, json!("//tck.lalias.rx/0/0/0/0")),
        ("bool-sink", topic, json!(false)),
    ] {
        let absent = rx.handle_message(&json!({
            "action": "registerlistener",
            "data": {"source": src, "sink_filter": bad_sink},
            "test_id": format!("la-absent-{label}")
        }));
        let with_null = rx.handle_message(&json!({
            "action": "registerlistener",
            "data": {"source": src, "sink": null, "sink_filter": bad_sink},
            "test_id": format!("la-null-{label}")
        }));
        assert_eq!(
            resp_code(&absent),
            UCode::InvalidArgument.number(),
            "{label} absent: {absent}"
        );
        assert_eq!(
            resp_code(&with_null),
            UCode::InvalidArgument.number(),
            "{label} with null: {with_null}"
        );
    }

    // Request route with null sink + directed sink_filter registers and unregisters cleanly.
    let req_src = "//tck.lalias.tx/2/1/1/0";
    let req_sink = "//tck.lalias.rx/2/1/1/1";
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "registerlistener",
            "data": {"source": req_src, "sink": null, "sink_filter": req_sink},
            "test_id": "la-req-reg"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener",
            "data": {"source": req_src, "sink": req_sink},
            "test_id": "la-req-unreg"
        }))),
        UCode::Ok.number()
    );

    // 3. `"source": null` + `"source_filter"` registers Publish route, delivers, and unregisters cleanly.
    let reg_src_alias = rx.handle_message(&json!({
        "action": "registerlistener",
        "data": {"source": null, "source_filter": topic},
        "test_id": "la-src-alias-reg"
    }));
    assert_eq!(
        resp_code(&reg_src_alias),
        UCode::Ok.number(),
        "{reg_src_alias}"
    );
    assert!(
        tx.backend()
            .wait_for_matching_subscriber(
                UMessageType::Publish,
                &topic_uri,
                None,
                Duration::from_secs(5),
            )
            .expect("wait publish match for source_filter")
    );
    assert_eq!(
        resp_code(&tx.handle_message(&json!({
            "action": "send",
            "data": {
                "attributes": {"type": 1, "source": topic, "encoding": 6},
                "payload": "HEX:cafe"
            },
            "test_id": "la-src-alias-send"
        }))),
        UCode::Ok.number()
    );
    let got_pub = rx
        .backend()
        .recv_message_timeout(Duration::from_secs(3))
        .expect("Publish delivery via null source + source_filter");
    assert_eq!(got_pub.payload.as_deref(), Some([0xca, 0xfe].as_slice()));
    assert_eq!(
        resp_code(&rx.handle_message(&json!({
            "action": "unregisterlistener",
            "data": {"source": topic, "source_filter": null},
            "test_id": "la-src-alias-unreg"
        }))),
        UCode::Ok.number()
    );
    assert_eq!(rx.active_listener_count(), 0);

    // 4. Two non-null sink spellings or two non-null source spellings MUST fail closed with
    //    INVALID_ARGUMENT on both registerlistener and unregisterlistener.
    let dual_cases = [
        (
            "dual-sink-same",
            json!({"source": topic, "sink": notif_sink, "sink_filter": notif_sink}),
        ),
        (
            "dual-sink-auth-only-second",
            json!({"source": topic, "sink": notif_sink, "sink_filter": "//tck.lalias.rx/FFFF/FFFF/FF/FFFF"}),
        ),
        (
            "dual-sink-malformed-second",
            json!({"source": topic, "sink": notif_sink, "sink_filter": false}),
        ),
        (
            "dual-source-same",
            json!({"source": topic, "source_filter": topic}),
        ),
        (
            "dual-source-diff",
            json!({"source": topic, "source_filter": "//tck.lalias.tx/2/1/1/8002"}),
        ),
        (
            "dual-source-malformed-second",
            json!({"source": topic, "source_filter": false}),
        ),
    ];

    for (label, data) in dual_cases {
        for action in ["registerlistener", "unregisterlistener"] {
            let resp = rx.handle_message(&json!({
                "action": action,
                "data": data,
                "test_id": format!("la-{action}-{label}")
            }));
            assert_eq!(
                resp_code(&resp),
                UCode::InvalidArgument.number(),
                "{action} {label} must fail closed with INVALID_ARGUMENT: {resp}"
            );
        }
    }
    assert_eq!(rx.active_listener_count(), 0);
}

#[test]
fn two_process_zenoh_agent_binaries_enforce_strict_send_and_listener_aliases() {
    let bin = env!("CARGO_BIN_EXE_up-tck-agent");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind manager listener");
    let manager_addr = listener.local_addr().expect("manager addr");

    let mut rx_child = Command::new(bin)
        .args([
            "--transport",
            "zenoh",
            "--sdkname",
            "rust_rx_alias_bin",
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
    let _rx_hello = read_json_line(&mut rx_reader);

    let mut tx_child = Command::new(bin)
        .args([
            "--transport",
            "zenoh",
            "--sdkname",
            "rust_tx_alias_bin",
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
    let _tx_hello = read_json_line(&mut tx_reader);

    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "initialize_transport",
            "data": {
                "authority_name": "tck.ab.rx",
                "listen_endpoints": ["tcp/127.0.0.1:0"]
            },
            "test_id": "ab-rx-init"
        }),
    );
    let rx_init = read_json_line(&mut rx_reader);
    assert_eq!(resp_code(&rx_init), UCode::Ok.number(), "{rx_init}");
    let locator = resp_message(&rx_init)
        .strip_prefix("listening=")
        .and_then(|s| s.split(',').next())
        .expect("listening locator")
        .to_owned();

    let pub_topic = "//tck.ab.tx/2/1/1/8001";
    let notif_topic = "//tck.ab.tx/2/1/1/8002";
    let notif_sink = "//tck.ab.rx/2/1/1/0";

    // Register Publish listener via null source + source_filter, and Notification listener
    // via null sink + sink_filter.
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "registerlistener",
            "data": {"source": null, "source_filter": pub_topic},
            "test_id": "ab-reg-pub"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut rx_reader)),
        UCode::Ok.number()
    );

    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "registerlistener",
            "data": {"source": notif_topic, "sink": null, "sink_filter": notif_sink},
            "test_id": "ab-reg-notif"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut rx_reader)),
        UCode::Ok.number()
    );

    // Authority-only sink_filter behind null sink MUST be rejected over TCP too.
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "registerlistener",
            "data": {
                "source": notif_topic,
                "sink": null,
                "sink_filter": "//tck.ab.rx/FFFF/FFFF/FF/FFFF"
            },
            "test_id": "ab-reg-bad-auth-sink"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut rx_reader)),
        UCode::InvalidArgument.number()
    );

    // Initialize sender binary via null authority_name + authority alias.
    send_json_line(
        &mut tx_conn,
        &json!({
            "action": "initialize_transport",
            "data": {
                "authority_name": null,
                "authority": "tck.ab.tx",
                "connect_endpoints": [locator]
            },
            "test_id": "ab-tx-init"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut tx_reader)),
        UCode::Ok.number()
    );

    // Warm up Zenoh routing using null encoding + UPAYLOAD_FORMAT_PROTOBUF + null top payload.
    let send_pb = json!({
        "action": "send",
        "payload": null,
        "data": {
            "attributes": {
                "type": 1,
                "source": pub_topic,
                "encoding": null,
                "payload_format": "UPAYLOAD_FORMAT_PROTOBUF"
            },
            "payload": "HEX:0001ff"
        },
        "test_id": "ab-send-pb"
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_pb: Option<JsonValue> = None;
    while Instant::now() < deadline && got_pb.is_none() {
        send_json_line(&mut tx_conn, &send_pb);
        let resp = read_json_line(&mut tx_reader);
        assert_eq!(resp_code(&resp), UCode::Ok.number(), "{resp}");
        if let Some(evt) = try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(150)) {
            got_pb = Some(evt);
        }
    }
    let pb_evt = got_pb.expect("receiver binary must deliver protobuf event over TCP");
    assert_eq!(pb_evt["data"]["attributes"]["encoding"], json!(2));
    assert_eq!(pb_evt["data"]["payload"], json!("HEX:0001ff"));

    // Drain any warmup duplicate before sending Publish/Notification and rejection checks.
    while try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(120)).is_some() {}

    // Publish on notif_topic must NOT match the directed Notification listener.
    send_json_line(
        &mut tx_conn,
        &json!({
            "action": "send",
            "data": {
                "attributes": {
                    "type": 1,
                    "source": notif_topic,
                    "encoding": 6
                },
                "payload": "HEX:dead"
            },
            "test_id": "ab-send-pub-on-notif"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut tx_reader)),
        UCode::Ok.number()
    );
    assert!(
        try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(250)).is_none(),
        "directed Notification listener over TCP must not receive Publish traffic"
    );

    // Send Notification on notif_topic -> notif_sink and verify delivery.
    send_json_line(
        &mut tx_conn,
        &json!({
            "action": "send",
            "data": {
                "attributes": {
                    "type": 4,
                    "source": notif_topic,
                    "sink": notif_sink,
                    "encoding": 6
                },
                "payload": "HEX:a1b2"
            },
            "test_id": "ab-send-notif"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut tx_reader)),
        UCode::Ok.number()
    );
    rx_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("restore rx timeout");
    let notif_evt = read_json_line(&mut rx_reader);
    assert_eq!(
        notif_evt["data"]["attributes"]["type"],
        json!("UMESSAGE_TYPE_NOTIFICATION")
    );
    assert_eq!(notif_evt["data"]["payload"], json!("HEX:a1b2"));

    // Verify dual-spelling rejections over live TCP produce INVALID_ARGUMENT and 0 events.
    for (tid, req) in [
        (
            "ab-bad-enc",
            json!({
                "action": "send",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": pub_topic,
                        "encoding": 0,
                        "payload_format": "UNKNOWN_FORMAT"
                    },
                    "payload": "HEX:1122"
                },
                "test_id": "ab-bad-enc"
            }),
        ),
        (
            "ab-bad-payload",
            json!({
                "action": "send",
                "payload": "HEX:0900",
                "data": {
                    "attributes": {
                        "type": 1,
                        "source": pub_topic
                    },
                    "payload": "HEX:0001ff"
                },
                "test_id": "ab-bad-payload"
            }),
        ),
    ] {
        send_json_line(&mut tx_conn, &req);
        let resp = read_json_line(&mut tx_reader);
        assert_eq!(
            resp_code(&resp),
            UCode::InvalidArgument.number(),
            "{tid}: {resp}"
        );
    }
    assert!(
        try_read_json_line_timeout(&mut rx_reader, Duration::from_millis(250)).is_none(),
        "rejected sends over TCP must emit zero onreceive events"
    );

    // Unregister directed Notification listener cleanly via directed filter.
    rx_conn
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("restore rx timeout");
    send_json_line(
        &mut rx_conn,
        &json!({
            "action": "unregisterlistener",
            "data": {"source": notif_topic, "sink": notif_sink},
            "test_id": "ab-unreg-notif"
        }),
    );
    assert_eq!(
        resp_code(&read_json_line(&mut rx_reader)),
        UCode::Ok.number()
    );

    drop(rx_reader);
    drop(rx_conn);
    drop(tx_reader);
    drop(tx_conn);

    assert!(rx_child.wait().expect("wait rx").success());
    assert!(tx_child.wait().expect("wait tx").success());
}
