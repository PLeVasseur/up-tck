// SPDX-License-Identifier: Apache-2.0

//! Subprocess CLI verification for `up-tck-matrix --board` (Markdown and JSON),
//! parsing JSON output structurally via `serde_json` rather than substring matching.

use std::process::Command;

use serde_json::Value;
use up_tck_matrix::model::{STANDING_DISCLOSURE_ITEMS, STANDING_DISCLOSURES};

#[test]
fn cli_board_prints_honest_0_of_16_markdown_without_oracle_or_iceoryx2_qm() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let output = Command::new(bin)
        .arg("--board")
        .output()
        .expect("run up-tck-matrix --board");
    assert!(output.status.success(), "expected exit 0 from --board");
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    assert!(stdout.contains(STANDING_DISCLOSURES));
    assert!(stdout.contains("**0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
    assert!(stdout.contains("| Planned Tools | Executed Tools |"));
    assert_eq!(stdout.matches("| NOT_RUN |").count(), 16);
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
fn cli_board_json_parses_cleanly_with_serde_json_and_unknown_flag_fails_closed() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let ok = Command::new(bin)
        .args(["--board", "--format", "json"])
        .output()
        .expect("run up-tck-matrix --board --format json");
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

    let rows = doc["rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 16);
    assert_eq!(rows[0]["id"], "M01");
    assert_eq!(rows[15]["id"], "M16");

    for row in rows {
        assert_eq!(row["status"], "NOT_RUN");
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
    }

    let bad = Command::new(bin)
        .arg("--bogus")
        .output()
        .expect("run up-tck-matrix --bogus");
    assert!(!bad.status.success(), "unknown flag must fail closed");
}
