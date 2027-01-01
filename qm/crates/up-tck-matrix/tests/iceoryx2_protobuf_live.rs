// SPDX-License-Identifier: Apache-2.0

//! Live two-process (`TwoProc`) integration verification for matrix row `M03`
//! (`iceoryx2(no_std) -> Direct -> iceoryx2(no_std)`, Serialized Protobuf
//! Plain + E2E Profile 1, codec abort scrub readback, and 1-bit E2E flip refusal).

use std::process::Command;

use serde_json::Value;
use up_tck_matrix::LiveMatrixAdapter;
use up_tck_matrix::evaluator::CapabilityBoard;
use up_tck_matrix::model::{RowStatus, VerificationStatus, VerificationTool};

fn matrix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_up-tck-matrix")
}

#[test]
fn live_matrix_adapter_passes_m03_with_partial_verification_and_leaves_15_not_run() {
    // Reference `matrix_bin()` so Cargo always builds the `up-tck-matrix` worker executable
    // alongside this integration test before `LiveMatrixAdapter` resolves it.
    assert!(!matrix_bin().is_empty());

    let board = CapabilityBoard::evaluate(&LiveMatrixAdapter);

    for row in &board.rows {
        if row.spec.id == "M03" {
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
        } else {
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

    let summary = board.summary();
    assert_eq!(summary.total, 16);
    assert_eq!(summary.pass, 1);
    assert_eq!(summary.fail, 0);
    assert_eq!(summary.not_run, 15);
    assert_eq!(summary.verification_complete, 0);
    assert_eq!(summary.verification_partial, 1);
    assert_eq!(summary.verification_not_run, 15);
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
    assert_eq!(doc["summary"]["pass"], 1);
    assert_eq!(doc["summary"]["fail"], 0);
    assert_eq!(doc["summary"]["not_run"], 15);
    assert_eq!(doc["summary"]["total"], 16);
    assert_eq!(doc["summary"]["verification_complete"], 0);
    assert_eq!(doc["summary"]["verification_partial"], 1);
    assert_eq!(doc["summary"]["verification_not_run"], 15);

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
}
