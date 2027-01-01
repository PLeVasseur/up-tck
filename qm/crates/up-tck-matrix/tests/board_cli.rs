// SPDX-License-Identifier: Apache-2.0

//! Subprocess CLI verification for `up-tck-matrix --board` (Markdown and JSON),
//! parsing JSON output structurally via `serde_json` rather than substring matching.

use std::process::Command;

use serde_json::Value;
use up_tck_matrix::model::{STANDING_DISCLOSURE_ITEMS, STANDING_DISCLOSURES};

#[test]
fn cli_board_unwired_prints_honest_0_of_16_markdown_without_oracle_or_iceoryx2_qm() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let output = Command::new(bin)
        .args(["--board", "--unwired"])
        .output()
        .expect("run up-tck-matrix --board --unwired");
    assert!(
        output.status.success(),
        "expected exit 0 from --board --unwired"
    );
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    assert!(stdout.contains(STANDING_DISCLOSURES));
    assert!(stdout.contains(
        "Compatibility: **0/16 PASS** (0 FAIL, 16 NOT_RUN) · Verification: **0/16 COMPLETE** (0 PARTIAL, 16 NOT_RUN)"
    ));
    assert!(stdout.contains("| Copy Assertion (Probe-Declared) |"));
    assert!(
        stdout
            .contains("| Planned Tools | Executed Tools | Compatibility | Verification | Detail |")
    );
    assert_eq!(stdout.matches("| NOT_RUN | NOT_RUN |").count(), 16);
    assert_eq!(stdout.matches("| PASS |").count(), 0);
    assert!(
        !stdout.contains("Oracle"),
        "bogus Oracle tag must be pruned"
    );
    assert!(
        !stdout.contains("iceoryx2(QM)"),
        "iceoryx2 must never be labeled QM"
    );
    assert!(stdout.contains("StaticVectors"));
    assert!(stdout.contains("2-Proc"));
    assert!(!stdout.contains('!'));
}

#[test]
fn cli_board_live_default_prints_2_of_16_markdown_with_m03_and_m08_pass_partial() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let output = Command::new(bin)
        .arg("--board")
        .output()
        .expect("run up-tck-matrix --board");
    assert!(output.status.success(), "expected exit 0 from --board");
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    assert!(stdout.contains(STANDING_DISCLOSURES));
    assert!(stdout.contains(
        "Compatibility: **2/16 PASS** (0 FAIL, 14 NOT_RUN) · Verification: **0/16 COMPLETE** (2 PARTIAL, 14 NOT_RUN)"
    ));
    assert_eq!(stdout.matches("| PASS |").count(), 2);
    assert_eq!(stdout.matches("| NOT_RUN | NOT_RUN |").count(), 14);
    assert!(stdout.contains(
        "| 2-Proc | PASS | PARTIAL (1/6: 2-Proc; not run: StaticVectors, Miri, Kani, Aeneas, ELF-QEMU) |"
    ));
    assert!(stdout.contains(
        "| 2-Proc | PASS | PARTIAL (1/5: 2-Proc; not run: StaticVectors, Stateright, Miri, Aeneas) |"
    ));
    assert!(!stdout.contains("Oracle"));
    assert!(!stdout.contains("iceoryx2(QM)"));
    assert!(!stdout.contains('!'));
}

#[test]
fn cli_board_unwired_json_parses_cleanly_with_serde_json_and_unknown_flag_fails_closed() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let ok = Command::new(bin)
        .args(["--board", "--unwired", "--format", "json"])
        .output()
        .expect("run up-tck-matrix --board --unwired --format json");
    assert!(ok.status.success());
    let stdout = String::from_utf8(ok.stdout).expect("valid UTF-8 json stdout");
    assert!(!stdout.contains('!'));

    let doc: Value = serde_json::from_str(&stdout).expect("board JSON must parse with serde_json");
    let disclosures = doc["standing_disclosures"]
        .as_array()
        .expect("standing_disclosures array");
    let expected_disclosures: Vec<Value> = STANDING_DISCLOSURE_ITEMS
        .iter()
        .map(|s| Value::String((*s).to_owned()))
        .collect();
    assert_eq!(disclosures, &expected_disclosures);

    assert_eq!(doc["summary"]["pass"], 0);
    assert_eq!(doc["summary"]["fail"], 0);
    assert_eq!(doc["summary"]["not_run"], 16);
    assert_eq!(doc["summary"]["total"], 16);
    assert_eq!(doc["summary"]["verification_complete"], 0);
    assert_eq!(doc["summary"]["verification_partial"], 0);
    assert_eq!(doc["summary"]["verification_not_run"], 16);

    let rows = doc["rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 16);
    assert_eq!(rows[0]["id"], "M01");
    assert_eq!(rows[15]["id"], "M16");

    for row in rows {
        assert_eq!(row["compatibility"], "NOT_RUN");
        assert_eq!(row["verification"], "NOT_RUN");
        assert_eq!(row["status"], "NOT_RUN");
        assert_eq!(row["copy_count_source"], "probe_declared");
        let path = row["path"].as_str().expect("row path string");
        assert!(
            !path.contains("iceoryx2(QM)") && !path.contains("LoLa(QM)"),
            "safety SHM transport must never be labeled QM in {path}"
        );
        let planned = row["planned_tools"]
            .as_array()
            .expect("planned_tools array");
        assert!(!planned.is_empty());
        assert!(
            planned.iter().all(|t| t.as_str() != Some("Oracle")),
            "bogus Oracle tag must never appear in planned_tools"
        );
        let executed = row["executed_tools"]
            .as_array()
            .expect("executed_tools array");
        assert!(
            executed.is_empty(),
            "NOT_RUN rows must report empty executed_tools"
        );
        let unrun = row["unrun_planned_tools"]
            .as_array()
            .expect("unrun_planned_tools array");
        assert_eq!(unrun, planned);
    }

    let bad = Command::new(bin)
        .arg("--bogus")
        .output()
        .expect("run up-tck-matrix --bogus");
    assert!(!bad.status.success(), "unknown flag must fail closed");

    let unwired_only = Command::new(bin)
        .arg("--unwired")
        .output()
        .expect("run up-tck-matrix --unwired without --board");
    assert_eq!(unwired_only.status.code(), Some(2));
}

#[test]
fn cli_board_live_json_exits_zero_on_pass_and_nonzero_on_failed_row() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");

    // 1. Live --board --json exits 0 when evaluated rows pass and remaining rows are NOT_RUN.
    let ok = Command::new(bin)
        .args(["--board", "--json"])
        .output()
        .expect("run up-tck-matrix --board --json");
    assert!(
        ok.status.success(),
        "expected exit 0 from passing live --board --json, stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_stdout = String::from_utf8(ok.stdout).expect("valid UTF-8 json stdout");
    assert!(!ok_stdout.contains('!'));
    let ok_doc: Value = serde_json::from_str(&ok_stdout).expect("valid passing board JSON");
    assert_eq!(ok_doc["summary"]["pass"], 2);
    assert_eq!(ok_doc["summary"]["fail"], 0);
    assert_eq!(ok_doc["summary"]["not_run"], 14);
    assert_eq!(ok_doc["summary"]["total"], 16);
    assert_eq!(ok_doc["summary"]["verification_complete"], 0);
    assert_eq!(ok_doc["summary"]["verification_partial"], 2);
    assert_eq!(ok_doc["summary"]["verification_not_run"], 14);
    assert_eq!(ok_doc["rows"][2]["id"], "M03");
    assert_eq!(ok_doc["rows"][2]["compatibility"], "PASS");
    assert_eq!(ok_doc["rows"][2]["verification"], "PARTIAL");
    assert_eq!(ok_doc["rows"][7]["id"], "M08");
    assert_eq!(ok_doc["rows"][7]["compatibility"], "PASS");
    assert_eq!(ok_doc["rows"][7]["verification"], "PARTIAL");

    // 2. Planted live board failure (invalid worker executable override) prints the JSON board
    //    with summary.fail == 2 and exits non-zero.
    let fail_json = Command::new(bin)
        .args(["--board", "--json"])
        .env("UP_TCK_MATRIX_BIN", "/nonexistent/up-tck-matrix-fail-probe")
        .output()
        .expect("run failing up-tck-matrix --board --json");
    assert_eq!(
        fail_json.status.code(),
        Some(1),
        "expected exit 1 when live board reports summary.fail > 0"
    );
    let fail_stdout = String::from_utf8(fail_json.stdout).expect("valid UTF-8 failing json");
    assert!(!fail_stdout.contains('!'));
    let fail_doc: Value = serde_json::from_str(&fail_stdout).expect("valid failing board JSON");
    assert_eq!(fail_doc["summary"]["pass"], 0);
    assert_eq!(fail_doc["summary"]["fail"], 2);
    assert_eq!(fail_doc["summary"]["not_run"], 14);
    assert_eq!(fail_doc["summary"]["total"], 16);
    assert_eq!(fail_doc["rows"][2]["id"], "M03");
    assert_eq!(fail_doc["rows"][2]["compatibility"], "FAIL");
    assert_eq!(fail_doc["rows"][2]["verification"], "NOT_RUN");
    assert_eq!(fail_doc["rows"][7]["id"], "M08");
    assert_eq!(fail_doc["rows"][7]["compatibility"], "FAIL");
    assert_eq!(fail_doc["rows"][7]["verification"], "NOT_RUN");

    // 3. Same planted failure in Markdown mode also exits non-zero after printing the board.
    let fail_md = Command::new(bin)
        .arg("--board")
        .env("UP_TCK_MATRIX_BIN", "/nonexistent/up-tck-matrix-fail-probe")
        .output()
        .expect("run failing up-tck-matrix --board");
    assert_eq!(
        fail_md.status.code(),
        Some(1),
        "expected exit 1 from failing Markdown --board"
    );
    let fail_md_stdout = String::from_utf8(fail_md.stdout).expect("valid UTF-8 failing markdown");
    assert!(fail_md_stdout.contains("0/16 PASS"));
    assert!(fail_md_stdout.contains("2 FAIL"));
    assert!(!fail_md_stdout.contains('!'));

    // 4. --board --unwired spawns zero children and exits 0 regardless of UP_TCK_MATRIX_BIN.
    let unwired = Command::new(bin)
        .args(["--board", "--unwired", "--json"])
        .env("UP_TCK_MATRIX_BIN", "/nonexistent/up-tck-matrix-fail-probe")
        .output()
        .expect("run up-tck-matrix --board --unwired --json");
    assert!(unwired.status.success());
}
