// SPDX-License-Identifier: Apache-2.0

//! Live two-process (`TwoProc`) integration verification for matrix row `M03`
//! (`iceoryx2(no_std) -> Direct -> iceoryx2(no_std)`, Serialized Protobuf
//! Plain + E2E Profile 1, codec abort scrub readback, and 1-bit E2E flip refusal).

use std::fs;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use up_tck_matrix::LiveMatrixAdapter;
use up_tck_matrix::evaluator::CapabilityBoard;
use up_tck_matrix::iceoryx2_protobuf_probe::{PROTOBUF_E2E_PROFILE1_ENCODING, PROTOBUF_ENCODING};
use up_tck_matrix::ipc_smoke::ExclusiveTempDir;
use up_tck_matrix::model::{RowStatus, VerificationStatus, VerificationTool};

fn matrix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_up-tck-matrix")
}

#[test]
fn live_matrix_adapter_passes_m03_and_m08_with_partial_verification_and_leaves_14_not_run() {
    // Reference `matrix_bin()` so Cargo always builds the `up-tck-matrix` worker executable
    // alongside this integration test before `LiveMatrixAdapter` resolves it.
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
                            max_declared_hop_copies: 1,
                            total_observed_deliveries: 2,
                            verified_fault_hooks: 2,
                            ..
                        }
                    ),
                    "M03 expected Compatibility PASS, got {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
                assert_eq!(
                    row.unrun_planned_tools,
                    vec![
                        VerificationTool::StaticVectors,
                        VerificationTool::Miri,
                        VerificationTool::Kani,
                        VerificationTool::Aeneas,
                        VerificationTool::ElfQemu,
                    ]
                );
            }
            "M08" => {
                assert!(
                    matches!(
                        row.status,
                        RowStatus::Pass {
                            verified_subcases: 1,
                            max_declared_hop_copies: 1,
                            total_observed_deliveries: 1,
                            verified_fault_hooks: 1,
                            ..
                        }
                    ),
                    "M08 expected Compatibility PASS, got {:?}",
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::Partial);
                assert_eq!(row.status.executed_tools(), &[VerificationTool::TwoProc]);
                assert_eq!(
                    row.unrun_planned_tools,
                    vec![
                        VerificationTool::StaticVectors,
                        VerificationTool::Stateright,
                        VerificationTool::Miri,
                        VerificationTool::Aeneas,
                    ]
                );
            }
            _ => {
                assert!(
                    matches!(row.status, RowStatus::NotRun { .. }),
                    "row {} must stay NOT_RUN, got {:?}",
                    row.spec.id,
                    row.status
                );
                assert_eq!(row.verification, VerificationStatus::NotRun);
                assert!(row.status.executed_tools().is_empty());
            }
        }
    }

    let summary = board.summary();
    assert_eq!(summary.total, 16);
    assert_eq!(summary.pass, 2);
    assert_eq!(summary.fail, 0);
    assert_eq!(summary.not_run, 14);
    assert_eq!(summary.verification_complete, 0);
    assert_eq!(summary.verification_partial, 2);
    assert_eq!(summary.verification_not_run, 14);
}

#[test]
fn cli_live_board_json_is_byte_identical_across_consecutive_runs() {
    let run_board_json = || {
        let out = Command::new(matrix_bin())
            .args(["--board", "--json"])
            .output()
            .expect("run up-tck-matrix --board --json");
        assert!(
            out.status.success(),
            "expected exit 0 from --board --json, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("valid UTF-8 board JSON");
        assert!(!stdout.contains('!'));
        stdout
    };

    let run1 = run_board_json();
    let run2 = run_board_json();
    assert_eq!(
        run1, run2,
        "consecutive live --board --json runs must be 100% byte-identical"
    );

    let doc: Value = serde_json::from_str(&run1).expect("valid JSON output");
    assert_eq!(doc["summary"]["pass"], 2);
    assert_eq!(doc["summary"]["fail"], 0);
    assert_eq!(doc["summary"]["not_run"], 14);
    assert_eq!(doc["summary"]["total"], 16);
    assert_eq!(doc["summary"]["verification_complete"], 0);
    assert_eq!(doc["summary"]["verification_partial"], 2);
    assert_eq!(doc["summary"]["verification_not_run"], 14);

    let rows = doc["rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 16);
    let m03 = &rows[2];
    assert_eq!(m03["id"], "M03");
    assert_eq!(m03["compatibility"], "PASS");
    assert_eq!(m03["verification"], "PARTIAL");
    assert_eq!(m03["status"], "PASS");
    assert_eq!(m03["executed_tools"], serde_json::json!(["2-Proc"]));
    assert_eq!(
        m03["unrun_planned_tools"],
        serde_json::json!(["StaticVectors", "Miri", "Kani", "Aeneas", "ELF-QEMU"])
    );
    assert_eq!(
        m03["required_faults"],
        serde_json::json!(["codec_abort_after_reserve", "bit_flip"])
    );

    let m08 = &rows[7];
    assert_eq!(m08["id"], "M08");
    assert_eq!(m08["compatibility"], "PASS");
    assert_eq!(m08["verification"], "PARTIAL");
    assert_eq!(m08["status"], "PASS");
    assert_eq!(m08["executed_tools"], serde_json::json!(["2-Proc"]));
    assert_eq!(
        m08["unrun_planned_tools"],
        serde_json::json!(["StaticVectors", "Stateright", "Miri", "Aeneas"])
    );
    assert_eq!(m08["required_faults"], serde_json::json!(["bit_flip"]));
}

fn run_two_proc_worker_pair(
    label: &str,
    sub_mode: &str,
    pub_mode: &str,
    extra_sub_args: &[&str],
    extra_pub_args: &[&str],
) -> (u32, Output, u32, Output) {
    let tmp = ExclusiveTempDir::new(label).expect("create isolated temp dir");
    let shm_dir = tmp.path().join("shm");
    let sync_dir = tmp.path().join("sync");
    fs::create_dir_all(&shm_dir).expect("create shm dir");
    fs::create_dir_all(&sync_dir).expect("create sync dir");
    let ready = sync_dir.join("sub.ready");
    let done = sync_dir.join("sub.done");
    let service = format!("uprotocol/v0/tck/iceoryx2_protobuf/reg_{label}");
    let nonce = "0011223344556677";
    let uuid_msb = "0190e4c31a2b7c3d";
    let uuid_lsb = "8e4f5a6b7c8d9e0f";

    let mut sub_cmd = Command::new(matrix_bin());
    sub_cmd
        .args([
            "--internal-shm-protobuf-worker",
            sub_mode,
            "--root",
            shm_dir.to_str().expect("UTF-8 shm_dir"),
            "--service",
            &service,
            "--ready-file",
            ready.to_str().expect("UTF-8 ready"),
            "--done-file",
            done.to_str().expect("UTF-8 done"),
            "--nonce",
            nonce,
            "--uuid-msb",
            uuid_msb,
            "--uuid-lsb",
            uuid_lsb,
            "--timeout-ms",
            "8000",
        ])
        .args(extra_sub_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut pub_cmd = Command::new(matrix_bin());
    pub_cmd
        .args([
            "--internal-shm-protobuf-worker",
            pub_mode,
            "--root",
            shm_dir.to_str().expect("UTF-8 shm_dir"),
            "--service",
            &service,
            "--wait-ready",
            ready.to_str().expect("UTF-8 ready"),
            "--wait-done",
            done.to_str().expect("UTF-8 done"),
            "--nonce",
            nonce,
            "--uuid-msb",
            uuid_msb,
            "--uuid-lsb",
            uuid_lsb,
            "--timeout-ms",
            "8000",
        ])
        .args(extra_pub_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let sub_child = sub_cmd.spawn().expect("spawn subscriber worker");
    let pub_child = pub_cmd.spawn().expect("spawn publisher worker");
    let sub_pid = sub_child.id();
    let pub_pid = pub_child.id();
    let test_pid = std::process::id();
    assert_ne!(pub_pid, sub_pid);
    assert_ne!(pub_pid, test_pid);
    assert_ne!(sub_pid, test_pid);

    let sub_out = sub_child.wait_with_output().expect("wait subscriber");
    let pub_out = pub_child.wait_with_output().expect("wait publisher");
    (sub_pid, sub_out, pub_pid, pub_out)
}

#[test]
fn live_two_proc_rejects_retagged_plain_encoding_before_crc_and_bitflip_yields_data_loss() {
    let plain_hex = format!("{:04x}", PROTOBUF_ENCODING.0);
    let protected_hex = format!("{:04x}", PROTOBUF_E2E_PROFILE1_ENCODING.0);
    assert_ne!(plain_hex, protected_hex);

    // 1. Validly sealed E2E frame retagged with plain Protobuf encoding 2 must be rejected
    //    by e2e-sub as unprotected_encoding (zero deliveries, non-zero exit).
    let (_, sub_out, _, pub_out) = run_two_proc_worker_pair(
        "retag-e2e",
        "e2e-sub",
        "e2e-pub",
        &["--protected-encoding", &protected_hex],
        &["--encoding-id", &plain_hex],
    );
    assert!(
        pub_out.status.success(),
        "retag publisher should complete cleanly, stderr: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    assert!(
        !sub_out.status.success(),
        "e2e-sub must reject protected payload retagged with plain encoding 2"
    );
    let sub_stdout = String::from_utf8_lossy(&sub_out.stdout);
    let sub_stderr = String::from_utf8_lossy(&sub_out.stderr);
    assert!(
        !sub_stdout.contains("SHM_PROTOBUF_E2E_SUB "),
        "retagged frame must produce zero deliveries, got stdout: {sub_stdout}"
    );
    assert!(
        sub_stderr.contains("unprotected_encoding"),
        "expected unprotected_encoding refusal before CRC, got stderr: {sub_stderr}"
    );

    // 2. Bit-flipped (corrupt CRC) frame ALSO retagged with plain encoding 2 must be
    //    rejected by bitflip-sub as unprotected_encoding BEFORE CRC (not invalid_e2e_integrity).
    let (_, bf_retag_sub, _, bf_retag_pub) = run_two_proc_worker_pair(
        "retag-bf",
        "bitflip-sub",
        "bitflip-pub",
        &["--protected-encoding", &protected_hex],
        &["--encoding-id", &plain_hex],
    );
    assert!(
        bf_retag_pub.status.success(),
        "bitflip retag pub failed: {}",
        String::from_utf8_lossy(&bf_retag_pub.stderr)
    );
    assert!(
        bf_retag_sub.status.success(),
        "bitflip retag sub failed: {}",
        String::from_utf8_lossy(&bf_retag_sub.stderr)
    );
    let bf_retag_stdout = String::from_utf8_lossy(&bf_retag_sub.stdout);
    assert!(
        bf_retag_stdout.contains("delivered=0 refusal=unprotected_encoding"),
        "retagged bit-flipped frame must refuse before CRC, got: {bf_retag_stdout}"
    );

    // 3. Correctly tagged protected (0xF102) frame with 1-bit corruption yields DATA_LOSS
    //    (invalid_e2e_integrity) and zero deliveries.
    let (_, bf_ok_sub, _, bf_ok_pub) = run_two_proc_worker_pair(
        "tag-bf",
        "bitflip-sub",
        "bitflip-pub",
        &["--protected-encoding", &protected_hex],
        &["--encoding-id", &protected_hex],
    );
    assert!(
        bf_ok_pub.status.success(),
        "bitflip pub failed: {}",
        String::from_utf8_lossy(&bf_ok_pub.stderr)
    );
    assert!(
        bf_ok_sub.status.success(),
        "bitflip sub failed: {}",
        String::from_utf8_lossy(&bf_ok_sub.stderr)
    );
    let bf_ok_stdout = String::from_utf8_lossy(&bf_ok_sub.stdout);
    assert!(
        bf_ok_stdout.contains("delivered=0 refusal=invalid_e2e_integrity"),
        "correctly tagged 1-bit flip must refuse with DATA_LOSS, got: {bf_ok_stdout}"
    );
}

#[test]
fn live_two_proc_rejects_validly_sealed_off_topic_authority_sender() {
    let protected_hex = format!("{:04x}", PROTOBUF_E2E_PROFILE1_ENCODING.0);

    // Publisher uses a different authority (`veh.offtopic`) sealing a validly signed E2E
    // Profile 1 frame with its own self-consistent DataId, same UUID, valid stamp & CRC,
    // and valid protected encoding ID. Subscriber is bound strictly to `veh.tck` and must
    // reject it.
    let (_, sub_out, _, pub_out) = run_two_proc_worker_pair(
        "offtopic-e2e",
        "e2e-sub",
        "e2e-pub",
        &[
            "--declared-authority",
            "veh.tck",
            "--protected-encoding",
            &protected_hex,
        ],
        &[
            "--source-authority",
            "veh.offtopic",
            "--encoding-id",
            &protected_hex,
        ],
    );
    assert!(
        pub_out.status.success(),
        "off-topic publisher should transmit cleanly, stderr: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    assert!(
        !sub_out.status.success(),
        "e2e-sub must reject validly sealed frame from undeclared authority veh.offtopic"
    );
    let sub_stdout = String::from_utf8_lossy(&sub_out.stdout);
    let sub_stderr = String::from_utf8_lossy(&sub_out.stderr);
    assert!(
        !sub_stdout.contains("SHM_PROTOBUF_E2E_SUB "),
        "off-topic frame must produce zero deliveries, got stdout: {sub_stdout}"
    );
    assert!(
        sub_stderr.contains("undeclared_source"),
        "expected undeclared_source refusal, got stderr: {sub_stderr}"
    );

    // Confirm bitflip-sub also rejects an off-topic sender before CRC (undeclared_source,
    // never invalid_e2e_integrity).
    let (_, bf_sub_out, _, bf_pub_out) = run_two_proc_worker_pair(
        "offtopic-bf",
        "bitflip-sub",
        "bitflip-pub",
        &[
            "--declared-authority",
            "veh.tck",
            "--protected-encoding",
            &protected_hex,
        ],
        &[
            "--source-authority",
            "veh.offtopic",
            "--encoding-id",
            &protected_hex,
        ],
    );
    assert!(
        bf_pub_out.status.success(),
        "off-topic bitflip pub failed: {}",
        String::from_utf8_lossy(&bf_pub_out.stderr)
    );
    assert!(
        bf_sub_out.status.success(),
        "off-topic bitflip sub failed: {}",
        String::from_utf8_lossy(&bf_sub_out.stderr)
    );
    let bf_stdout = String::from_utf8_lossy(&bf_sub_out.stdout);
    assert!(
        bf_stdout.contains("delivered=0 refusal=undeclared_source"),
        "off-topic frame to bitflip-sub must refuse with undeclared_source, got: {bf_stdout}"
    );
}
