// SPDX-License-Identifier: Apache-2.0

//! Consolidated live multi-process integration verification for the
//! config-driven scenario harness: `M03` 2-PID direct `iceoryx2` over generic
//! `up_core::{Tx, Rx}`, `CountingSystemAlloc` steady-state 0-alloc checks,
//! `Held` pointer-identity checks, abort scrub, 1-bit E2E flip, and
//! `TraitPathRefusal`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use up_core::UStatusCode;
use up_tck_matrix::catalog::matrix_catalog;
use up_tck_matrix::evaluator::{CapabilityBoard, evaluate_row};
use up_tck_matrix::model::{
    CapabilityConformanceStatus, FailReason, FaultInjectionKind, ObservedReplayRefusal,
    ProbeEvidence, ProbeOutcome, RowStatus, STANDING_DISCLOSURES, TraitOp, VerificationStatus,
    VerificationTool,
};
use up_tck_matrix::roles::WORKER_REPORT_PREFIX;
use up_tck_matrix::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use up_tck_matrix::roles::streamer::{SafetyStreamerReport, SafetyStreamerSpec, StreamerMode};
use up_tck_matrix::runner::run_scenario_with_worker_bin;
use up_tck_matrix::scenario::builtin_scenario_for_row;
use up_tck_matrix::wires::e2e::PROTOBUF_E2E_PROFILE1_ENCODING;
use up_tck_matrix::wires::native::{NATIVE_E2E_PROFILE1_ENCODING, NATIVE_VALUE_ALIGN};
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
fn live_matrix_adapter_passes_m01_m02_m03_m06_m08_m09_and_leaves_10_not_run() {
    assert!(!matrix_bin().is_empty());
    let board = CapabilityBoard::evaluate(&LiveMatrixAdapter);

    for row in &board.rows {
        match row.spec.id {
            "M01" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 1,
                            total_rx_payload_borrows: 1,
                            total_rx_copy_out_calls: 0,
                            held_pointer_identities_verified: 1,
                            total_observed_deliveries: 1,
                            verified_fault_hooks: 3,
                            ..
                        }
                    ),
                    "unexpected M01 status: {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
            "M02" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 1,
                            total_rx_payload_borrows: 1,
                            total_rx_copy_out_calls: 0,
                            held_pointer_identities_verified: 1,
                            total_observed_deliveries: 1,
                            verified_fault_hooks: 3,
                            ..
                        }
                    ),
                    "unexpected M02 status: {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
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
            "M06" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 2,
                            total_rx_payload_borrows: 1,
                            total_rx_copy_out_calls: 1,
                            held_pointer_identities_verified: 1,
                            total_observed_deliveries: 1,
                            verified_fault_hooks: 2,
                            ..
                        }
                    ),
                    "unexpected M06 status: {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
            "M08" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 2,
                            total_rx_payload_borrows: 1,
                            total_rx_copy_out_calls: 1,
                            held_pointer_identities_verified: 1,
                            total_observed_deliveries: 1,
                            verified_fault_hooks: 8,
                            ..
                        }
                    ),
                    "unexpected M08 status: {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
            }
            "M09" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_hot_alloc_calls: 0,
                            total_tx_slot_writes: 4,
                            total_rx_payload_borrows: 2,
                            total_rx_copy_out_calls: 2,
                            held_pointer_identities_verified: 2,
                            total_observed_deliveries: 2,
                            verified_fault_hooks: 2,
                            ..
                        }
                    ),
                    "unexpected M09 status: {:?}",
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
        (16, 6, 0, 10, 6, 7, 0, 3)
    );
    for cap in &board.capabilities {
        match cap.id {
            "C01" | "C02" | "C03" | "C04" | "C05" | "C09" | "C10" => {
                assert_eq!(cap.status, CapabilityConformanceStatus::Pass);
            }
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
            "board failed (status={}): stderr={} stdout={}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let s = String::from_utf8(out.stdout).expect("UTF-8");
        assert!(!s.contains('!'));
        s
    };
    let r1 = run();
    assert_eq!(r1, run());
    let doc: Value = serde_json::from_str(&r1).expect("valid JSON");
    assert_eq!(doc["summary"]["compatibility"]["pass"], 6);
    assert_eq!(doc["summary"]["compatibility"]["fail"], 0);
    assert_eq!(doc["summary"]["compatibility"]["not_run"], 10);
    assert_eq!(doc["summary"]["capability_conformance"]["pass"], 7);
    assert_eq!(doc["summary"]["capability_conformance"]["not_run"], 0);
    assert_eq!(
        doc["summary"]["capability_conformance"]["not_implemented"],
        3
    );
    assert_eq!(doc["summary"]["verification"]["partial"], 6);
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

    // Duplicate-mode (`plain` twice) and swapped-mode scenarios must fail closed via `--scenario`.
    let base_raw = fs::read_to_string(&direct_path).expect("read default scenario");
    let mut dup_plain: Value = serde_json::from_str(&base_raw).expect("parse default scenario");
    dup_plain["subcases"][1]["protection"] = serde_json::json!("plain");
    let dup_plain_path = tmp.path().join("plain-twice.json");
    fs::write(&dup_plain_path, dup_plain.to_string()).unwrap();
    let dup_out = Command::new(matrix_bin())
        .args(["--scenario", dup_plain_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run duplicate-plain --scenario");
    assert!(
        !dup_out.status.success(),
        "duplicate plain scenario must exit non-zero"
    );
    let dup_stderr = String::from_utf8_lossy(&dup_out.stderr);
    assert!(
        dup_stderr.contains("M03 FAIL") && dup_stderr.contains("iceoryx2_protobuf_e2e"),
        "unexpected duplicate-plain stderr: {dup_stderr}"
    );

    let mut swapped: Value = serde_json::from_str(&base_raw).expect("parse default scenario");
    swapped["subcases"][0]["protection"] = serde_json::json!("e2e_profile1");
    swapped["subcases"][1]["protection"] = serde_json::json!("plain");
    let swapped_path = tmp.path().join("swapped-modes.json");
    fs::write(&swapped_path, swapped.to_string()).unwrap();
    let swapped_out = Command::new(matrix_bin())
        .args(["--scenario", swapped_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run swapped-mode --scenario");
    assert!(
        !swapped_out.status.success(),
        "swapped-mode scenario must exit non-zero"
    );
    assert!(String::from_utf8_lossy(&swapped_out.stderr).contains("M03 FAIL"));

    // Expired TTL (`ttl_ms: 1`) must exit non-zero with M03 FAIL and 0 delivery credit.
    let mut ttl_one: Value = serde_json::from_str(&base_raw).expect("parse default scenario");
    ttl_one["route"]["ttl_ms"] = serde_json::json!(1);
    let ttl_one_path = tmp.path().join("ttl-1.json");
    fs::write(&ttl_one_path, ttl_one.to_string()).unwrap();
    let ttl_out = Command::new(matrix_bin())
        .args(["--scenario", ttl_one_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run ttl-1 --scenario");
    assert!(
        !ttl_out.status.success(),
        "expired ttl_ms=1 scenario must exit non-zero"
    );
    let ttl_stdout = String::from_utf8(ttl_out.stdout).expect("UTF-8");
    let ttl_doc: Value = serde_json::from_str(&ttl_stdout).expect("valid ttl-1 JSON");
    assert_eq!(ttl_doc["compatibility_row"]["id"], "M03");
    assert_eq!(ttl_doc["compatibility_row"]["compatibility"], "FAIL");
    assert!(
        ttl_doc["compatibility_row"]["detail"]
            .as_str()
            .unwrap()
            .contains("0 deliveries"),
        "expected 0 deliveries detail on expired ttl_ms=1: {}",
        ttl_doc["compatibility_row"]["detail"]
    );
}

fn test_uuid_v7_words(ts_ms: u64, nonce: u64) -> (u64, u64) {
    let masked_ms = ts_ms & 0x0000_FFFF_FFFF_FFFF;
    let rand_a = (nonce >> 48) & 0x0FFF;
    let msb = (masked_ms << 16) | 0x7000 | rand_a;
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    (msb, lsb)
}

fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock after unix epoch")
        .as_millis();
    u64::try_from(millis).expect("millis fits in u64")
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
    let (uuid_msb, uuid_lsb) = test_uuid_v7_words(now_epoch_ms(), nonce);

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
            cancel_file: None,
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
            cancel_file: None,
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

    // 5. Expired messages on BOTH Plain and E2E paths receive 0 delivery credit and refuse with `expired_ttl`.
    for (label, is_e2e) in [("expired-plain", false), ("expired-e2e", true)] {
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
        let nonce = 0x00AA_BBCC_DDEE_FF01_u64;
        // Created 10 seconds ago with ttl_ms = 500 -> strictly expired.
        let (uuid_msb, uuid_lsb) = test_uuid_v7_words(now_epoch_ms().saturating_sub(10_000), nonce);
        let (enc, rx_mode, tx_mode) = if is_e2e {
            (
                PROTOBUF_E2E_PROFILE1_ENCODING.0,
                ReceiverMode::E2e {
                    nonce,
                    uuid_msb,
                    uuid_lsb,
                    declared: topic("veh.tck"),
                    expected_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
                    declared_data_id: None,
                    expect_bitflip: false,
                },
                SenderMode::E2e {
                    uuid_msb,
                    uuid_lsb,
                    inject_bitflip: false,
                },
            )
        } else {
            (
                PROTOBUF_ENCODING.0,
                ReceiverMode::Plain {
                    uuid_msb,
                    uuid_lsb,
                    declared: topic("veh.tck"),
                    expected_encoding: PROTOBUF_ENCODING.0,
                },
                SenderMode::Plain { uuid_msb, uuid_lsb },
            )
        };
        let rx = spawn_role(
            "safety-receiver",
            &SafetyReceiverSpec {
                mode: rx_mode,
                origin: 2,
                root: root.clone(),
                service: service.clone(),
                ready_file: ready.clone(),
                wait_sender_ready: sender_ready.clone(),
                connected_file: connected.clone(),
                wait_sent: sent.clone(),
                done_file: done.clone(),
                cancel_file: None,
                timeout_ms: 8_000,
            },
        );
        let tx = spawn_role(
            "safety-sender",
            &SafetySenderSpec {
                mode: tx_mode,
                origin: 1,
                root,
                service,
                wait_ready: ready,
                sender_ready_file: sender_ready,
                wait_connected: connected,
                sent_file: sent,
                wait_done: done,
                cancel_file: None,
                nonce,
                source: topic("veh.tck"),
                encoding_id: enc,
                ttl_ms: 500,
                status_prefix: "up-tck-exp".to_owned(),
                timeout_ms: 8_000,
            },
        );
        let rx_out = rx.wait_with_output().unwrap();
        let tx_out = tx.wait_with_output().unwrap();
        assert!(
            rx_out.status.success() && tx_out.status.success(),
            "{label} workers must exit cleanly: rx={}, tx={}",
            String::from_utf8_lossy(&rx_out.stderr),
            String::from_utf8_lossy(&tx_out.stderr)
        );
        let rx_rep: SafetyReceiverReport = parse_report(&rx_out);
        assert_eq!(
            rx_rep.delivered, 0,
            "{label} expired message got delivery credit"
        );
        assert_eq!(rx_rep.refusal, "expired_ttl", "{label} unexpected refusal");
        assert_eq!(
            rx_rep.encoding, None,
            "{label} expired message admitted encoding"
        );
    }
}

#[test]
fn cli_scenario_flag_passes_m01_m02_m06_m08_and_m09_and_rejects_oversize_prefix_before_spawn() {
    for (file, row_id, topology, wire) in [
        (
            "direct-iceoryx2-native-plain.json",
            "M01",
            "direct_two_process",
            "native",
        ),
        (
            "direct-iceoryx2-native-e2e.json",
            "M02",
            "direct_two_process",
            "native",
        ),
        (
            "streamer-iceoryx2-native-e2e.json",
            "M06",
            "safety_streamer_three_process",
            "native",
        ),
        (
            "black-channel-iceoryx2-zenoh-protobuf.json",
            "M08",
            "black_channel_four_process",
            "protobuf",
        ),
        (
            "black-channel-iceoryx2-zenoh-replay-restart.json",
            "M09",
            "black_channel_four_process",
            "protobuf",
        ),
    ] {
        let path = scenarios_dir().join(file);
        let out = Command::new(matrix_bin())
            .args(["--scenario", path.to_str().unwrap(), "--json"])
            .output()
            .unwrap_or_else(|e| panic!("run --scenario {file}: {e}"));
        assert!(
            out.status.success(),
            "{file} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("UTF-8");
        assert!(!stdout.contains('!'));
        let doc: Value = serde_json::from_str(&stdout).expect("valid scenario JSON");
        assert_eq!(doc["scenario"]["row_id"], row_id);
        assert_eq!(doc["scenario"]["topology"], topology);
        assert_eq!(doc["scenario"]["wire"], wire);
        assert_eq!(doc["compatibility_row"]["id"], row_id);
        assert_eq!(doc["compatibility_row"]["compatibility"], "PASS");
        assert_eq!(doc["verification_row"]["verification"], "PARTIAL");
    }

    // Oversize Protobuf status_prefix (> 47 bytes) must fail schema validation before spawning workers.
    let tmp = PrivateTempDir::new("oversize-prefix").expect("temp dir");
    let m03_raw = fs::read_to_string(scenarios_dir().join("direct-iceoryx2-protobuf.json"))
        .expect("read m03");
    let mut oversize: Value = serde_json::from_str(&m03_raw).expect("parse m03");
    oversize["subcases"][0]["status_prefix"] = serde_json::json!("x".repeat(65));
    let oversize_path = tmp.path().join("oversize.json");
    fs::write(&oversize_path, oversize.to_string()).unwrap();
    let out = Command::new(matrix_bin())
        .args(["--scenario", oversize_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run oversize scenario");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("OwnedStatus<64>"));

    // M01 declaring expired_ttl as protected (`e2e_profile1`) must be rejected before spawning workers.
    let m01_raw = fs::read_to_string(scenarios_dir().join("direct-iceoryx2-native-plain.json"))
        .expect("read m01");
    let mut protected_ttl: Value = serde_json::from_str(&m01_raw).expect("parse m01");
    protected_ttl["route"]["protected_encoding_id"] = serde_json::json!("0xF001");
    protected_ttl["faults"][1]["protection"] = serde_json::json!("e2e_profile1");
    let protected_ttl_path = tmp.path().join("protected-ttl-m01.json");
    fs::write(&protected_ttl_path, protected_ttl.to_string()).unwrap();
    let pttl_out = Command::new(matrix_bin())
        .args(["--scenario", protected_ttl_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run protected-ttl m01");
    assert!(!pttl_out.status.success());
    assert!(String::from_utf8_lossy(&pttl_out.stderr).contains("expired_ttl fault requires"));

    // M02 honoring `verify_outer_metadata_equality: true` must pass cleanly.
    let m02_raw = fs::read_to_string(scenarios_dir().join("direct-iceoryx2-native-e2e.json"))
        .expect("read m02");
    let mut m02_meta: Value = serde_json::from_str(&m02_raw).expect("parse m02");
    m02_meta["verify_outer_metadata_equality"] = serde_json::json!(true);
    let m02_meta_path = tmp.path().join("m02-meta-eq.json");
    fs::write(&m02_meta_path, m02_meta.to_string()).unwrap();
    let m02_meta_out = Command::new(matrix_bin())
        .args(["--scenario", m02_meta_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run m02 verify_outer_metadata_equality");
    assert!(
        m02_meta_out.status.success(),
        "M02 verify_outer_metadata_equality=true failed: {}",
        String::from_utf8_lossy(&m02_meta_out.stderr)
    );
    let m02_meta_doc: Value =
        serde_json::from_slice(&m02_meta_out.stdout).expect("valid m02 meta JSON");
    assert_eq!(
        m02_meta_doc["scenario"]["verify_outer_metadata_equality"],
        true
    );
    assert_eq!(m02_meta_doc["compatibility_row"]["compatibility"], "PASS");

    // Expired TTL (`ttl_ms: 1`) on M01, M02, and M06 must fail closed with 0 delivery credit
    // and clean up all run-owned `/dev/shm` artifacts cooperatively.
    for (file, row_id) in [
        ("direct-iceoryx2-native-plain.json", "M01"),
        ("direct-iceoryx2-native-e2e.json", "M02"),
        ("streamer-iceoryx2-native-e2e.json", "M06"),
    ] {
        let raw = fs::read_to_string(scenarios_dir().join(file)).expect("read scenario");
        let mut expired: Value = serde_json::from_str(&raw).expect("parse scenario");
        expired["route"]["ttl_ms"] = serde_json::json!(1);
        let expired_path = tmp.path().join(format!("expired-{row_id}.json"));
        fs::write(&expired_path, expired.to_string()).unwrap();
        let exp_out = Command::new(matrix_bin())
            .args(["--scenario", expired_path.to_str().unwrap(), "--json"])
            .output()
            .expect("run expired native scenario");
        assert!(
            !exp_out.status.success(),
            "expired ttl_ms=1 on {row_id} must exit non-zero"
        );
        let exp_stdout = String::from_utf8(exp_out.stdout).expect("UTF-8");
        let exp_doc: Value = serde_json::from_str(&exp_stdout).expect("valid expired JSON");
        assert_eq!(exp_doc["compatibility_row"]["id"], row_id);
        assert_eq!(exp_doc["compatibility_row"]["compatibility"], "FAIL");
    }
}

#[test]
fn safety_streamer_three_process_refusing_egress_tx_delivers_zero_frames_and_cleans_kernel_slots() {
    let tmp = PrivateTempDir::new("m06-egress-refusal").expect("temp dir");
    let (in_shm, out_shm, sync_dir) = (
        tmp.path().join("shm_in"),
        tmp.path().join("shm_out"),
        tmp.path().join("sync"),
    );
    fs::create_dir_all(&in_shm).unwrap();
    fs::create_dir_all(&out_shm).unwrap();
    fs::create_dir_all(&sync_dir).unwrap();
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (
        receiver_ready,
        streamer_in_ready,
        streamer_out_ready,
        sender_ready,
        egress_connected,
        ingress_connected,
        sent,
        forwarded,
        sender_done,
        receiver_done,
        cancel,
    ) = (
        f("receiver.ready"),
        f("streamer_in.ready"),
        f("streamer_out.ready"),
        f("sender.ready"),
        f("egress.connected"),
        f("ingress.connected"),
        f("sent.ready"),
        f("forwarded.ready"),
        f("sender.done"),
        f("receiver.done"),
        f("cancel.abort"),
    );
    let nonce = 0x00DE_ADBE_EF01_2345_u64;
    let (uuid_msb, uuid_lsb) = test_uuid_v7_words(now_epoch_ms(), nonce);
    let in_service = format!("uprotocol/v0/tck/scenario/egress_refusal_in_{nonce:016x}");
    let out_service = format!("uprotocol/v0/tck/scenario/egress_refusal_out_{nonce:016x}");

    let rx = spawn_role(
        "safety-receiver",
        &SafetyReceiverSpec {
            mode: ReceiverMode::NativeE2eDrainZero {
                declared: topic("veh.tck"),
            },
            origin: 4,
            root: out_shm.to_str().unwrap().to_owned(),
            service: out_service.clone(),
            ready_file: receiver_ready.clone(),
            wait_sender_ready: streamer_out_ready.clone(),
            connected_file: egress_connected.clone(),
            wait_sent: forwarded.clone(),
            done_file: receiver_done.clone(),
            cancel_file: Some(cancel.clone()),
            timeout_ms: 10_000,
        },
    );
    let st = spawn_role(
        "safety-streamer",
        &SafetyStreamerSpec {
            mode: StreamerMode::EgressTraitRefusal,
            ingress_origin: 2,
            egress_origin: 3,
            ingress_root: in_shm.to_str().unwrap().to_owned(),
            egress_root: out_shm.to_str().unwrap().to_owned(),
            ingress_service: in_service.clone(),
            egress_service: out_service,
            topic: topic("veh.tck"),
            encoding_id: NATIVE_E2E_PROFILE1_ENCODING.0,
            payload_alignment: NATIVE_VALUE_ALIGN,
            wait_receiver_ready: receiver_ready,
            streamer_ingress_ready_file: streamer_in_ready.clone(),
            streamer_egress_ready_file: streamer_out_ready,
            wait_sender_ready: sender_ready.clone(),
            wait_egress_connected: egress_connected,
            ingress_connected_file: ingress_connected.clone(),
            wait_sent: sent.clone(),
            forwarded_file: forwarded,
            sender_done_file: sender_done.clone(),
            wait_receiver_done: receiver_done,
            cancel_file: cancel.clone(),
            timeout_ms: 10_000,
        },
    );
    let tx = spawn_role(
        "safety-sender",
        &SafetySenderSpec {
            mode: SenderMode::NativeE2e {
                uuid_msb,
                uuid_lsb,
                mutate_padding_after_seal: false,
                flip_covered_span: false,
                replay_ack_file: None,
                replay_sent2_file: None,
                mutate_mid_copy_trigger_file: None,
                mutate_mid_copy_done_file: None,
            },
            origin: 1,
            root: in_shm.to_str().unwrap().to_owned(),
            service: in_service,
            wait_ready: streamer_in_ready,
            sender_ready_file: sender_ready,
            wait_connected: ingress_connected,
            sent_file: sent,
            wait_done: sender_done,
            cancel_file: Some(cancel),
            nonce,
            source: topic("veh.tck"),
            encoding_id: NATIVE_E2E_PROFILE1_ENCODING.0,
            ttl_ms: 5_000,
            status_prefix: "up-tck-egress-refusal".to_owned(),
            timeout_ms: 10_000,
        },
    );

    let rx_out = rx.wait_with_output().unwrap();
    let st_out = st.wait_with_output().unwrap();
    let tx_out = tx.wait_with_output().unwrap();
    assert!(
        rx_out.status.success() && st_out.status.success() && tx_out.status.success(),
        "egress refusal cohort failed: rx={} st={} tx={}",
        String::from_utf8_lossy(&rx_out.stderr),
        String::from_utf8_lossy(&st_out.stderr),
        String::from_utf8_lossy(&tx_out.stderr)
    );
    let rx_rep: SafetyReceiverReport = parse_report(&rx_out);
    let st_rep: SafetyStreamerReport = parse_report(&st_out);
    let tx_rep: SafetySenderReport = parse_report(&tx_out);

    assert_eq!(tx_rep.committed, 1);
    assert_eq!(st_rep.forwarded, 0);
    assert_eq!(st_rep.refusal, "egress_trait_refused");
    assert_eq!(st_rep.refused_op, Some(TraitOp::Reserve));
    assert_eq!(
        st_rep.expected_refusal_status_code,
        UStatusCode::UNAVAILABLE.raw_code()
    );
    assert_eq!(
        st_rep.refused_status_code,
        st_rep.expected_refusal_status_code
    );
    assert_eq!(st_rep.egress_tx_counters.reserve_attempts, 1);
    assert_eq!(st_rep.egress_tx_counters.reserve_refusals, 1);
    assert_eq!(st_rep.egress_tx_counters.reserve_calls, 0);
    assert_eq!(st_rep.egress_tx_counters.slot_mut_calls, 0);
    assert_eq!(st_rep.egress_tx_counters.commit_calls, 0);
    assert_eq!(st_rep.egress_tx_counters.abort_calls, 0);
    assert_eq!(st_rep.ingress_rx_counters.poll_hits, 1);
    assert_eq!(
        st_rep
            .ingress_rx_counters
            .lease_evidence_source_access_calls,
        1
    );
    assert_eq!(st_rep.ingress_rx_counters.lease_evidence_held_calls, 0);
    assert_eq!(st_rep.ingress_rx_counters.copy_payload_into_calls, 0);
    assert_eq!(st_rep.ingress_rx_counters.payload_borrow_calls, 0);
    assert_eq!(st_rep.ingress_rx_counters.release_calls, 1);
    assert!(st_rep.kernel_slots_clean);
    assert_eq!(rx_rep.unexpected_deliveries, 0);
    assert_eq!(rx_rep.unexpected_egress_bytes, 0);
}

#[test]
fn live_m09_evidence_mutants_fail_closed_in_public_scorer() {
    let spec = matrix_catalog()
        .into_iter()
        .find(|row| row.id == "M09")
        .expect("M09 row in catalog");
    let scenario = builtin_scenario_for_row("M09")
        .expect("load builtin M09 scenario")
        .expect("M09 scenario present");
    let ProbeOutcome::Executed(baseline_ev) =
        run_scenario_with_worker_bin(&spec, &scenario, Path::new(matrix_bin()))
    else {
        panic!("expected executed live M09 evidence");
    };

    let score = |ev: ProbeEvidence| evaluate_row(spec.clone(), ProbeOutcome::Executed(ev)).status;
    assert!(
        matches!(
            score(baseline_ev.clone()),
            RowStatus::Pass {
                verified_subcases: 1,
                max_hot_alloc_calls: 0,
                total_tx_slot_writes: 4,
                total_rx_payload_borrows: 2,
                total_rx_copy_out_calls: 2,
                held_pointer_identities_verified: 2,
                total_observed_deliveries: 2,
                verified_fault_hooks: 2,
                ..
            }
        ),
        "live M09 baseline evidence must pass"
    );

    type MutantCase = (&'static str, fn(&mut ProbeEvidence));
    let cases: &[MutantCase] = &[
        ("duplicate_1_2_2_after_restart", |ev| {
            let obs = &mut ev.subcases[0];
            let repeated = obs.frame_observations[1].clone();
            obs.observed_sent += 1;
            obs.observed_egress_bytes += repeated
                .black_channel_frames
                .as_ref()
                .unwrap()
                .first_shm_egress_bytes
                .len();
            obs.deliveries.extend(repeated.deliveries.clone());
            obs.frame_observations.push(repeated);
        }),
        ("valid_looking_held_ingress_hop0", |ev| {
            let f = &mut ev.subcases[0].frame_observations[0];
            let ptr = f.hop_instrumentation[1].held_pointer_identity;
            let h = &mut f.hop_instrumentation[0];
            h.rx_payload_borrow_calls = 1;
            h.rx_copy_payload_into_calls = 0;
            h.rx_held_evidence_calls = 1;
            h.rx_source_access_evidence_calls = 0;
            h.held_pointer_identity = ptr;
        }),
        ("zero_seen_mask_replay", |ev| {
            let w = ev
                .planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap()
                .replay_window
                .as_mut()
                .unwrap();
            w.before_bitmap = 0;
            w.after_bitmap = 0;
        }),
        ("zero_seen_mask_wrong_data_id", |ev| {
            let w = ev
                .planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::WrongDataId)
                .unwrap()
                .replay_window
                .as_mut()
                .unwrap();
            w.before_bitmap = 0;
            w.after_bitmap = 0;
        }),
        ("below_floor_replay_window_joined_at_2", |ev| {
            let f = ev
                .planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap();
            let w = f.replay_window.as_mut().unwrap();
            w.before_high_water = 2;
            w.after_high_water = 2;
            let r = f.replay_restart.as_mut().unwrap();
            r.qm_restart.pre_restart_window_floor = 2;
            r.qm_restart.pre_restart_window_high = 2;
            r.qm_restart.post_restart_window_floor = 2;
            r.qm_restart.post_restart_window_high = 2;
            r.pre_judgment_window.floor = 2;
            r.pre_judgment_window.high_water = 2;
            r.followup_after_window.floor = 2;
            r.followup_after_window.high_water = 3;
        }),
        ("non_duplicate_replay_refusal", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap()
                .replay_restart
                .as_mut()
                .unwrap()
                .observed_replay_refusal = ObservedReplayRefusal::BelowFloor;
        }),
        ("reseed_at_followup_after_replay", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap()
                .replay_restart
                .as_mut()
                .unwrap()
                .followup_after_window
                .floor = 2;
        }),
        ("reseed_at_followup_after_wrong_id", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::WrongDataId)
                .unwrap()
                .wrong_data_id
                .as_mut()
                .unwrap()
                .followup_after_window
                .floor = 2;
        }),
        ("seed_metadata_divergence_replay", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap()
                .replay_restart
                .as_mut()
                .unwrap()
                .seed_frame
                .black_channel_frames
                .last_outer_metadata_bytes[0] ^= 0x01;
        }),
        ("followup_metadata_divergence_wrong_id", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::WrongDataId)
                .unwrap()
                .wrong_data_id
                .as_mut()
                .unwrap()
                .followup_frame
                .black_channel_frames
                .last_outer_metadata_bytes[0] ^= 0x01;
        }),
        ("extra_held_copy_on_wrong_id_frame", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::WrongDataId)
                .unwrap()
                .wrong_data_id
                .as_mut()
                .unwrap()
                .wrong_id_frame
                .hop_instrumentation[1]
                .rx_copy_payload_into_calls = 1;
        }),
        ("extra_held_copy_on_replay_followup", |ev| {
            ev.planted_fault_checks
                .iter_mut()
                .find(|f| f.fault == FaultInjectionKind::Replay)
                .unwrap()
                .replay_restart
                .as_mut()
                .unwrap()
                .followup_frame
                .hop_instrumentation[1]
                .rx_copy_payload_into_calls = 1;
        }),
    ];

    for &(tag, mutate) in cases {
        let mut ev = baseline_ev.clone();
        mutate(&mut ev);
        let status = score(ev);
        assert!(
            matches!(status, RowStatus::Fail { .. }),
            "live M09 mutant '{tag}' must fail closed, got {status:?}"
        );
        if tag == "valid_looking_held_ingress_hop0" {
            assert!(
                matches!(
                    status,
                    RowStatus::Fail {
                        reason: FailReason::LoanAccessClassMismatch { .. },
                        ..
                    }
                ),
                "Held ingress mutant must fail with LoanAccessClassMismatch, got {status:?}"
            );
        }
    }
}
