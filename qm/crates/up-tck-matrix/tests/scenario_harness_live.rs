// SPDX-License-Identifier: Apache-2.0

//! Consolidated live multi-process integration verification for the
//! config-driven scenario harness: `M03` 2-PID direct `iceoryx2` Protobuf
//! Plain/E2E/abort-scrub/bit-flip, `M08` 4-PID cross-domain
//! `iceoryx2 -> QM Streamer -> zenoh -> QM Streamer -> iceoryx2` Black Channel
//! with outer `UAttributes` metadata equality and Zenoh bit-flip, and
//! `--scenario` CLI execution.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use up_core::{AuthorityName, EntityId, UUri};
use up_tck_matrix::LiveMatrixAdapter;
use up_tck_matrix::catalog::matrix_catalog;
use up_tck_matrix::evaluator::{CapabilityBoard, evaluate_row};
use up_tck_matrix::ipc_smoke::ExclusiveTempDir;
use up_tck_matrix::model::{
    FaultInjectionKind, ProbeOutcome, RefusalCause, RowStatus, STANDING_DISCLOSURES,
    VerificationStatus, VerificationTool,
};
use up_tck_matrix::roles::WORKER_REPORT_PREFIX;
use up_tck_matrix::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use up_tck_matrix::roles::qm_relay::{
    QmRelayReport, QmRelaySpec, RelayDirection, route_source_key_for_uri,
};
use up_tck_matrix::runner::run_scenario_with_worker_bin;
use up_tck_matrix::scenario::builtin_scenario_for_row;
use up_tck_matrix::wires::e2e::PROTOBUF_E2E_PROFILE1_ENCODING;
use up_tck_matrix::wires::protobuf::{PROTOBUF_ENCODING, TopicFields};

fn matrix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_up-tck-matrix")
}

fn scenarios_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios")
}

fn topic(authority: &str) -> TopicFields {
    TopicFields {
        authority: authority.to_owned(),
        type_id: 0x10AB,
        instance_id: 1,
        major_version: 1,
        resource_id: 0x8001,
    }
}

fn spawn_role<S: Serialize>(role: &str, spec: &S) -> Child {
    let json = serde_json::to_string(spec).expect("serialize worker spec");
    Command::new(matrix_bin())
        .args(["--internal-scenario-worker", role, &json])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {role}: {e}"))
}

fn parse_report<T: DeserializeOwned>(out: &Output) -> T {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find_map(|l| l.strip_prefix(WORKER_REPORT_PREFIX))
        .unwrap_or_else(|| panic!("missing worker report in stdout: {stdout}"));
    serde_json::from_str(line).expect("valid worker report JSON")
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn fresh_uuid_words(nonce: u64) -> (u64, u64) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x0190_e4c3_1a2b_u64, |d| {
            u64::try_from(d.as_millis()).unwrap_or(0x0190_e4c3_1a2b_u64) & 0x0000_FFFF_FFFF_FFFF
        });
    (
        (now_ms << 16) | 0x7000 | ((nonce >> 48) & 0x0FFF),
        0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF),
    )
}

#[test]
fn live_matrix_adapter_passes_m03_and_m08_with_partial_verification_and_leaves_14_not_run() {
    assert!(!matrix_bin().is_empty());
    let board = CapabilityBoard::evaluate(&LiveMatrixAdapter);

    for row in &board.rows {
        match row.spec.id {
            "M03" => {
                assert!(matches!(
                    row.status,
                    RowStatus::Pass {
                        verified_subcases: 2,
                        max_declared_hop_copies: 1,
                        total_observed_deliveries: 2,
                        verified_fault_hooks: 2,
                        ..
                    }
                ));
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
            "M08" => {
                assert!(matches!(
                    row.status,
                    RowStatus::Pass {
                        verified_subcases: 1,
                        max_declared_hop_copies: 1,
                        total_observed_deliveries: 1,
                        verified_fault_hooks: 1,
                        ..
                    }
                ));
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
            _ => {
                assert!(matches!(row.status, RowStatus::NotRun { .. }));
                assert_eq!(row.verification, VerificationStatus::NotRun);
                assert!(row.status.executed_tools().is_empty());
            }
        }
    }

    let s = board.summary();
    assert_eq!(
        (s.total, s.pass, s.fail, s.not_run, s.verification_partial),
        (16, 2, 0, 14, 2)
    );
}

#[test]
fn cli_live_board_json_is_byte_identical_across_consecutive_runs() {
    let run = || {
        let out = Command::new(matrix_bin())
            .args(["--board", "--json"])
            .output()
            .expect("run --board --json");
        assert!(out.status.success());
        let s = String::from_utf8(out.stdout).expect("UTF-8");
        assert!(!s.contains('!'));
        s
    };
    let r1 = run();
    assert_eq!(r1, run());
    let doc: Value = serde_json::from_str(&r1).expect("valid JSON");
    assert_eq!(doc["summary"]["pass"], 2);
    assert_eq!(doc["summary"]["fail"], 0);
    assert_eq!(doc["summary"]["not_run"], 14);
    assert_eq!(doc["summary"]["verification_partial"], 2);
}

#[test]
fn cli_scenario_flag_runs_passing_json_files_and_rejects_invalid_scenario_files() {
    for (file, row_id, expect_meta_eq) in [
        ("direct-iceoryx2-protobuf.json", "M03", false),
        ("black-channel-iceoryx2-zenoh.json", "M08", true),
    ] {
        let path = scenarios_dir().join(file);
        let out = Command::new(matrix_bin())
            .args(["--scenario", path.to_str().unwrap(), "--json"])
            .output()
            .expect("run --scenario --json");
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).expect("UTF-8");
        assert!(!stdout.contains('!'));
        let doc: Value = serde_json::from_str(&stdout).expect("valid scenario JSON");
        assert_eq!(doc["scenario"]["row_id"], row_id);
        assert_eq!(
            doc["scenario"]["verify_outer_metadata_equality"],
            expect_meta_eq
        );
        assert_eq!(doc["row"]["id"], row_id);
        assert_eq!(doc["row"]["compatibility"], "PASS");
        assert_eq!(doc["row"]["verification"], "PARTIAL");
    }

    let bc_path = scenarios_dir().join("black-channel-iceoryx2-zenoh.json");
    let bc_md = Command::new(matrix_bin())
        .args(["--scenario", bc_path.to_str().unwrap()])
        .output()
        .expect("run --scenario markdown");
    assert!(bc_md.status.success());
    let md = String::from_utf8(bc_md.stdout).expect("UTF-8");
    assert!(md.contains(STANDING_DISCLOSURES) && md.contains("| M08 |") && !md.contains('!'));

    let tmp = ExclusiveTempDir::new("invalid-scenario").expect("temp dir");
    let bad_path = tmp.path().join("bad-scenario.json");
    fs::write(
        &bad_path,
        r#"{"name":"bad","row_id":"M08","unknown_field":1}"#,
    )
    .unwrap();
    let bad_out = Command::new(matrix_bin())
        .args(["--scenario", bad_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run invalid --scenario");
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("scenario error"));

    let conflict = Command::new(matrix_bin())
        .args(["--board", "--scenario", bc_path.to_str().unwrap()])
        .output()
        .expect("run conflicting flags");
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn black_channel_scenario_evidence_verifies_two_shm_hops_e2e_frame_and_outer_metadata_equality() {
    let spec = matrix_catalog()
        .into_iter()
        .find(|row| row.id == "M08")
        .expect("M08 in catalog");
    let scenario = builtin_scenario_for_row("M08")
        .expect("M08 registered")
        .expect("M08 valid");
    assert!(scenario.verify_outer_metadata_equality);

    let outcome = run_scenario_with_worker_bin(&spec, &scenario, Path::new(matrix_bin()));
    let ProbeOutcome::Executed(ev) = &outcome else {
        panic!("expected Executed for M08, got {outcome:?}");
    };
    assert_eq!(ev.executed_tools, vec![VerificationTool::TwoProc]);
    let sub = &ev.subcases[0];
    assert_eq!(sub.subcase_id, "black_channel_iceoryx2_zenoh_roundtrip");
    assert_eq!(
        sub.deliveries[0].observed_payload_bytes,
        sub.expected_payload_bytes
    );
    assert_eq!(sub.declared_hop_copies.len(), 2);

    let bc = sub
        .black_channel_frames
        .as_ref()
        .expect("black_channel_frames");
    assert!(!bc.first_shm_egress_bytes.is_empty());
    assert_eq!(bc.first_shm_egress_bytes, bc.last_shm_ingress_bytes);
    assert!(!bc.first_outer_metadata_bytes.is_empty());
    assert_eq!(bc.first_outer_metadata_bytes, bc.last_outer_metadata_bytes);

    let fault = &ev.planted_fault_checks[0];
    assert_eq!(fault.fault, FaultInjectionKind::BitFlip);
    assert_eq!(fault.observed_deliveries, 0);
    assert_eq!(
        fault.observed_refusal_cause,
        Some(RefusalCause::InvalidE2eIntegrity)
    );

    let scored = evaluate_row(spec, outcome);
    assert!(matches!(scored.status, RowStatus::Pass { .. }));
    assert_eq!(scored.verification, VerificationStatus::Partial);
}

fn run_two_proc(label: &str, tx_auth: &str, tx_enc: u16, bitflip: bool) -> (Output, Output) {
    let tmp = ExclusiveTempDir::new(label).expect("temp dir");
    let (shm_dir, sync_dir) = (tmp.path().join("shm"), tmp.path().join("sync"));
    fs::create_dir_all(&shm_dir).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();
    let root = shm_dir.to_str().unwrap().to_owned();
    let ready = sync_dir.join("receiver.ready").display().to_string();
    let done = sync_dir.join("receiver.done").display().to_string();
    let service = format!("uprotocol/v0/tck/scenario/reg_{label}");
    let nonce = 0x0011_2233_4455_6677_u64;
    let (uuid_msb, uuid_lsb) = (0x0190_e4c3_1a2b_7c3d_u64, 0x8e4f_5a6b_7c8d_9e0f_u64);

    let rx = spawn_role(
        "safety-receiver",
        &SafetyReceiverSpec {
            mode: ReceiverMode::E2e {
                nonce,
                uuid_msb,
                uuid_lsb,
                declared: topic("veh.tck"),
                expected_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
                declared_data_id: None,
                expect_bitflip: bitflip,
            },
            root: root.clone(),
            service: service.clone(),
            ready_file: ready.clone(),
            done_file: done.clone(),
            timeout_ms: 8_000,
        },
    );
    let tx = spawn_role(
        "safety-sender",
        &SafetySenderSpec {
            mode: SenderMode::E2e {
                uuid_msb,
                uuid_lsb,
                inject_bitflip: bitflip,
            },
            root,
            service,
            wait_ready: ready,
            wait_done: done,
            nonce,
            source: topic(tx_auth),
            encoding_id: tx_enc,
            ttl_ms: 5_000,
            status_prefix: "up-tck-reg".to_owned(),
            timeout_ms: 8_000,
        },
    );
    assert_ne!(tx.id(), rx.id());
    assert_ne!(tx.id(), std::process::id());
    assert_ne!(rx.id(), std::process::id());
    (
        rx.wait_with_output().unwrap(),
        tx.wait_with_output().unwrap(),
    )
}

#[test]
fn direct_two_process_rejects_retagged_plain_encoding_before_crc_and_off_topic_authority() {
    let (rx, tx) = run_two_proc("retag-e2e", "veh.tck", PROTOBUF_ENCODING.0, false);
    assert!(tx.status.success() && !rx.status.success());
    assert!(!String::from_utf8_lossy(&rx.stdout).contains(WORKER_REPORT_PREFIX));
    assert!(String::from_utf8_lossy(&rx.stderr).contains("unprotected_encoding"));

    let (bf_retag_rx, bf_retag_tx) = run_two_proc("retag-bf", "veh.tck", PROTOBUF_ENCODING.0, true);
    assert!(bf_retag_tx.status.success() && bf_retag_rx.status.success());
    let rep: SafetyReceiverReport = parse_report(&bf_retag_rx);
    assert_eq!(
        (rep.delivered, rep.refusal.as_str()),
        (0, "unprotected_encoding")
    );

    let (bf_ok_rx, bf_ok_tx) =
        run_two_proc("tag-bf", "veh.tck", PROTOBUF_E2E_PROFILE1_ENCODING.0, true);
    assert!(bf_ok_tx.status.success() && bf_ok_rx.status.success());
    let rep_ok: SafetyReceiverReport = parse_report(&bf_ok_rx);
    assert_eq!(
        (rep_ok.delivered, rep_ok.refusal.as_str()),
        (0, "invalid_e2e_integrity")
    );

    let (off_rx, off_tx) = run_two_proc(
        "offtopic-e2e",
        "veh.offtopic",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        false,
    );
    assert!(off_tx.status.success() && !off_rx.status.success());
    assert!(String::from_utf8_lossy(&off_rx.stderr).contains("undeclared_source"));
}

fn run_four_proc(
    label: &str,
    nonce: u64,
    tx_auth: &str,
    tx_enc: u16,
    inject_zenoh_bitflip: bool,
) -> ([u32; 4], [Output; 4]) {
    let tmp = ExclusiveTempDir::new(label).expect("temp dir");
    let (shm_dir, sync_dir) = (tmp.path().join("shm"), tmp.path().join("sync"));
    fs::create_dir_all(&shm_dir).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();
    let root = shm_dir.to_str().unwrap().to_owned();
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (a_ready, b_ready, z_ready, rb_ready, rb_done, rx_done) = (
        f("service_a.ready"),
        f("service_b.ready"),
        f("zenoh_listener.ready"),
        f("relay_b.ready"),
        f("relay_b.done"),
        f("receiver.done"),
    );
    let (uuid_msb, uuid_lsb) = fresh_uuid_words(nonce);
    let svc_a = format!("uprotocol/v0/tck/black_channel/test_{label}_a_{nonce:016x}");
    let svc_b = format!("uprotocol/v0/tck/black_channel/test_{label}_b_{nonce:016x}");

    let relay_uri = UUri::new(
        AuthorityName::from_utf8_bytes(tx_auth.as_bytes()).unwrap(),
        EntityId::from_parts(0x10AB, 1),
        1,
        0x8001,
    )
    .unwrap();
    let source_key = route_source_key_for_uri(&relay_uri);
    let z_topic = format!("up://{tx_auth}/10AB/1/1/8001");

    let rx = spawn_role(
        "safety-receiver",
        &SafetyReceiverSpec {
            mode: ReceiverMode::E2e {
                nonce,
                uuid_msb,
                uuid_lsb,
                declared: topic("veh.tck"),
                expected_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
                declared_data_id: None,
                expect_bitflip: inject_zenoh_bitflip,
            },
            root: root.clone(),
            service: svc_b.clone(),
            ready_file: b_ready.clone(),
            done_file: rx_done.clone(),
            timeout_ms: 15_000,
        },
    );
    let ra = spawn_role(
        "qm-relay",
        &QmRelaySpec {
            direction: RelayDirection::ShmToZenoh {
                ingress_ready_file: a_ready.clone(),
                inject_zenoh_bitflip,
            },
            root: root.clone(),
            service: svc_a.clone(),
            zenoh_ready_file: z_ready.clone(),
            relay_b_ready_file: rb_ready.clone(),
            relay_b_done_file: rb_done.clone(),
            zenoh_authority: "qm.relay.a".to_owned(),
            zenoh_topic_uri: z_topic.clone(),
            source_key,
            allowed_encoding: tx_enc,
            timeout_ms: 15_000,
        },
    );
    let rb = spawn_role(
        "qm-relay",
        &QmRelaySpec {
            direction: RelayDirection::ZenohToShm {
                wait_egress_ready: b_ready,
                wait_receiver_done: rx_done.clone(),
            },
            root: root.clone(),
            service: svc_b,
            zenoh_ready_file: z_ready,
            relay_b_ready_file: rb_ready,
            relay_b_done_file: rb_done,
            zenoh_authority: "qm.relay.b".to_owned(),
            zenoh_topic_uri: z_topic,
            source_key,
            allowed_encoding: tx_enc,
            timeout_ms: 15_000,
        },
    );
    let tx = spawn_role(
        "safety-sender",
        &SafetySenderSpec {
            mode: SenderMode::E2e {
                uuid_msb,
                uuid_lsb,
                inject_bitflip: false,
            },
            root,
            service: svc_a,
            wait_ready: a_ready,
            wait_done: rx_done,
            nonce,
            source: topic(tx_auth),
            encoding_id: tx_enc,
            ttl_ms: 30_000,
            status_prefix: "up-tck-bc-test".to_owned(),
            timeout_ms: 15_000,
        },
    );

    let pids = [tx.id(), ra.id(), rb.id(), rx.id()];
    let mut distinct = BTreeSet::from([std::process::id()]);
    for pid in pids {
        assert!(distinct.insert(pid), "duplicate OS PID: {pid}");
    }
    let rx_out = rx.wait_with_output().unwrap();
    let rb_out = rb.wait_with_output().unwrap();
    let ra_out = ra.wait_with_output().unwrap();
    let tx_out = tx.wait_with_output().unwrap();
    (pids, [tx_out, ra_out, rb_out, rx_out])
}

#[test]
fn four_process_black_channel_proves_distinct_pids_metadata_equality_blind_relays_and_refusals() {
    let (pids, outs) = run_four_proc(
        "pos",
        0x0102_0304_0506_0708,
        "veh.tck",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        false,
    );
    assert!(outs.iter().all(|o| o.status.success()));
    let tx: SafetySenderReport = parse_report(&outs[0]);
    let ra: QmRelayReport = parse_report(&outs[1]);
    let rb: QmRelayReport = parse_report(&outs[2]);
    let rx: SafetyReceiverReport = parse_report(&outs[3]);
    assert_eq!([tx.pid, ra.pid, rb.pid, rx.pid], pids);
    assert!(
        ra.locator
            .as_deref()
            .is_some_and(|l| l.starts_with("tcp/127.0.0.1:"))
    );
    assert_eq!((ra.forwarded, rb.forwarded, rx.delivered), (1, 1, 1));
    assert_eq!(
        decode_hex_bytes(&tx.egress_hex),
        decode_hex_bytes(&rx.ingress_hex)
    );
    let first_meta = decode_hex_bytes(&tx.meta_hex);
    assert!(!first_meta.is_empty());
    assert_eq!(first_meta, decode_hex_bytes(&rx.meta_hex));

    let (_, f_outs) = run_four_proc(
        "flip",
        0x0a0b_0c0d_0e0f_1011,
        "veh.tck",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        true,
    );
    assert!(f_outs.iter().all(|o| o.status.success()));
    let f_tx: SafetySenderReport = parse_report(&f_outs[0]);
    let f_ra: QmRelayReport = parse_report(&f_outs[1]);
    let f_rb: QmRelayReport = parse_report(&f_outs[2]);
    let f_rx: SafetyReceiverReport = parse_report(&f_outs[3]);
    assert!(f_ra.forwarded == 1 && f_ra.bitflip_injected && f_rb.forwarded == 1);
    assert_eq!(
        (f_rx.delivered, f_rx.refusal.as_str()),
        (0, "invalid_e2e_integrity")
    );
    assert_eq!(
        decode_hex_bytes(&f_tx.meta_hex),
        decode_hex_bytes(&f_rx.meta_hex)
    );
    let bit_diffs: u32 = decode_hex_bytes(&f_tx.egress_hex)
        .iter()
        .zip(decode_hex_bytes(&f_rx.ingress_hex).iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    assert_eq!(bit_diffs, 1);

    let (_, retag) = run_four_proc(
        "retag",
        0x1122_3344_5566_7788,
        "veh.tck",
        PROTOBUF_ENCODING.0,
        false,
    );
    assert!(retag[..3].iter().all(|o| o.status.success()) && !retag[3].status.success());
    assert!(String::from_utf8_lossy(&retag[3].stderr).contains("unprotected_encoding"));

    let (_, offtopic) = run_four_proc(
        "offtopic",
        0x8877_6655_4433_2211,
        "veh.offtopic",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        false,
    );
    assert!(offtopic[..3].iter().all(|o| o.status.success()) && !offtopic[3].status.success());
    assert!(String::from_utf8_lossy(&offtopic[3].stderr).contains("undeclared_source"));
}
