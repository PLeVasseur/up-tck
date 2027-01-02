// SPDX-License-Identifier: Apache-2.0

//! Consolidated live multi-process integration verification for the
//! config-driven scenario harness: `M03` 2-PID direct `iceoryx2` over generic
//! `up_core::{Tx, Rx}`, `CountingSystemAlloc` steady-state 0-alloc checks,
//! `Held` pointer-identity checks, abort scrub, 1-bit E2E flip, and
//! `TraitPathRefusal`.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use up_tck_matrix::evaluator::CapabilityBoard;
use up_tck_matrix::model::{
    CapabilityConformanceStatus, RowStatus, STANDING_DISCLOSURES, VerificationStatus,
    VerificationTool,
};
use up_tck_matrix::roles::WORKER_REPORT_PREFIX;
use up_tck_matrix::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use up_tck_matrix::wires::e2e::PROTOBUF_E2E_PROFILE1_ENCODING;
use up_tck_matrix::wires::protobuf::{PROTOBUF_ENCODING, TopicFields};
use up_tck_matrix::{LiveMatrixAdapter, PrivateTempDir};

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

#[test]
fn live_matrix_adapter_passes_m03_over_shipping_tx_rx_and_leaves_15_not_run() {
    assert!(!matrix_bin().is_empty());
    let board = CapabilityBoard::evaluate(&LiveMatrixAdapter);

    for row in &board.rows {
        match row.spec.id {
            "M03" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 2,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 2,
                            total_rx_payload_borrows: 2,
                            total_rx_copy_out_calls: 0,
                            held_pointer_identities_verified: 2,
                            total_observed_deliveries: 2,
                            verified_fault_hooks: 3,
                            ..
                        }
                    ),
                    "unexpected M03 status: {:?}",
                    row.status
                );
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
        (
            s.total,
            s.pass,
            s.fail,
            s.not_run,
            s.verification_partial,
            s.capabilities.pass,
            s.capabilities.not_run,
            s.capabilities.not_implemented,
        ),
        (16, 1, 0, 15, 1, 3, 2, 3)
    );
    for cap in &board.capabilities {
        match cap.id {
            "C01" | "C02" | "C03" => assert_eq!(cap.status, CapabilityConformanceStatus::Pass),
            "C04" | "C05" => assert_eq!(cap.status, CapabilityConformanceStatus::NotRun),
            "C06" | "C07" | "C08" => {
                assert_eq!(cap.status, CapabilityConformanceStatus::NotImplemented)
            }
            other => panic!("unexpected capability id {other}"),
        }
    }
}

#[test]
fn cli_live_board_json_is_byte_identical_across_consecutive_runs() {
    let run = || {
        let out = Command::new(matrix_bin())
            .args(["--board", "--json"])
            .output()
            .expect("run --board --json");
        assert!(
            out.status.success(),
            "board failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8(out.stdout).expect("UTF-8");
        assert!(!s.contains('!'));
        s
    };
    let r1 = run();
    assert_eq!(r1, run());
    let doc: Value = serde_json::from_str(&r1).expect("valid JSON");
    assert_eq!(doc["summary"]["compatibility"]["pass"], 1);
    assert_eq!(doc["summary"]["compatibility"]["fail"], 0);
    assert_eq!(doc["summary"]["compatibility"]["not_run"], 15);
    assert_eq!(doc["summary"]["capability_conformance"]["pass"], 3);
    assert_eq!(
        doc["summary"]["capability_conformance"]["not_implemented"],
        3
    );
    assert_eq!(doc["summary"]["verification"]["partial"], 1);
}

#[test]
fn cli_scenario_flag_runs_passing_json_files_and_rejects_invalid_scenario_files() {
    let direct_path = scenarios_dir().join("direct-iceoryx2-protobuf.json");
    let out = Command::new(matrix_bin())
        .args(["--scenario", direct_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run --scenario --json");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("UTF-8");
    assert!(!stdout.contains('!'));
    let doc: Value = serde_json::from_str(&stdout).expect("valid scenario JSON");
    assert_eq!(doc["scenario"]["row_id"], "M03");
    assert_eq!(doc["scenario"]["verify_outer_metadata_equality"], false);
    assert_eq!(doc["compatibility_row"]["id"], "M03");
    assert_eq!(doc["compatibility_row"]["compatibility"], "PASS");
    assert_eq!(doc["verification_row"]["verification"], "PARTIAL");

    let md_out = Command::new(matrix_bin())
        .args(["--scenario", direct_path.to_str().unwrap()])
        .output()
        .expect("run --scenario markdown");
    assert!(md_out.status.success());
    let md = String::from_utf8(md_out.stdout).expect("UTF-8");
    assert!(md.contains(STANDING_DISCLOSURES) && md.contains("| M03 |") && !md.contains('!'));

    let tmp = PrivateTempDir::new("invalid-scenario").expect("temp dir");
    let bad_path = tmp.path().join("bad-scenario.json");
    fs::write(
        &bad_path,
        r#"{"name":"bad","row_id":"M03","unknown_field":1}"#,
    )
    .unwrap();
    let bad_out = Command::new(matrix_bin())
        .args(["--scenario", bad_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run invalid --scenario");
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("scenario error"));

    let conflict = Command::new(matrix_bin())
        .args(["--board", "--scenario", direct_path.to_str().unwrap()])
        .output()
        .expect("run conflicting flags");
    assert_eq!(conflict.status.code(), Some(2));
}

fn run_two_proc(label: &str, tx_auth: &str, tx_enc: u16, bitflip: bool) -> (Output, Output) {
    let tmp = PrivateTempDir::new(label).expect("temp dir");
    let (shm_dir, sync_dir) = (tmp.path().join("shm"), tmp.path().join("sync"));
    fs::create_dir_all(&shm_dir).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();
    let root = shm_dir.to_str().unwrap().to_owned();
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
    );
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
            origin: 2,
            root: root.clone(),
            service: service.clone(),
            ready_file: ready.clone(),
            wait_sender_ready: sender_ready.clone(),
            connected_file: connected.clone(),
            wait_sent: sent.clone(),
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
            origin: 1,
            root,
            service,
            wait_ready: ready,
            sender_ready_file: sender_ready,
            wait_connected: connected,
            sent_file: sent,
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
fn direct_two_process_verifies_zero_hot_allocs_ptr_identity_retag_bitflip_offtopic_and_refusal() {
    // 1. Positive E2E exchange proves 0 hot-window GlobalAlloc calls, verified
    //    Held pointer identity, distinct origins, and trait call counters.
    let (pos_rx, pos_tx) = run_two_proc(
        "pos-inst",
        "veh.tck",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        false,
    );
    assert!(
        pos_tx.status.success() && pos_rx.status.success(),
        "tx stderr={}, rx stderr={}",
        String::from_utf8_lossy(&pos_tx.stderr),
        String::from_utf8_lossy(&pos_rx.stderr)
    );
    let tx_rep: SafetySenderReport = parse_report(&pos_tx);
    let rx_rep: SafetyReceiverReport = parse_report(&pos_rx);
    assert_eq!((tx_rep.origin, rx_rep.origin), (1, 2));
    assert_eq!((tx_rep.hot_alloc_calls, rx_rep.hot_alloc_calls), (0, 0));
    assert_eq!(tx_rep.tx_counters.commit_calls, 1);
    assert_eq!(tx_rep.tx_counters.slot_mut_calls, 1);
    assert_eq!(rx_rep.rx_counters.poll_hits, 1);
    assert_eq!(rx_rep.rx_counters.payload_borrow_calls, 1);
    assert_eq!(rx_rep.rx_counters.copy_payload_into_calls, 0);
    assert_eq!(rx_rep.rx_counters.release_calls, 1);
    assert!(
        rx_rep
            .held_pointer_identity
            .is_some_and(|obs| obs.matches_held_loan()),
        "expected matching Held pointer identity: {:?}",
        rx_rep.held_pointer_identity
    );

    // 2. Retagged plain encoding refused strictly before CRC verification.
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

    // 3. 1-bit E2E corruption rejected with DATA_LOSS (`invalid_e2e_integrity`).
    let (bf_ok_rx, bf_ok_tx) =
        run_two_proc("tag-bf", "veh.tck", PROTOBUF_E2E_PROFILE1_ENCODING.0, true);
    assert!(bf_ok_tx.status.success() && bf_ok_rx.status.success());
    let rep_ok: SafetyReceiverReport = parse_report(&bf_ok_rx);
    assert_eq!(
        (rep_ok.delivered, rep_ok.refusal.as_str()),
        (0, "invalid_e2e_integrity")
    );

    // 4. Off-topic authority rejected fail-closed by `Rx::poll` route binding (`DATA_LOSS`).
    let (off_rx, off_tx) = run_two_proc(
        "offtopic-e2e",
        "veh.offtopic",
        PROTOBUF_E2E_PROFILE1_ENCODING.0,
        false,
    );
    assert!(off_tx.status.success() && !off_rx.status.success());
    assert!(
        String::from_utf8_lossy(&off_rx.stderr).contains("Rx::poll failed"),
        "expected Rx::poll fail-closed rejection on off-topic authority, got: {}",
        String::from_utf8_lossy(&off_rx.stderr)
    );
}
