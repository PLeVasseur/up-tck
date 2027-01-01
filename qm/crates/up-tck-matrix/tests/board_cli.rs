// SPDX-License-Identifier: Apache-2.0

//! Subprocess CLI verification for `up-tck-matrix --board` (Markdown and JSON).

use std::process::Command;

use up_tck_matrix::model::STANDING_DISCLOSURES;

#[test]
fn cli_board_prints_honest_0_of_16_markdown_without_oracle_tags() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let output = Command::new(bin)
        .arg("--board")
        .output()
        .expect("run up-tck-matrix --board");
    assert!(output.status.success(), "expected exit 0 from --board");
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    assert!(stdout.contains(STANDING_DISCLOSURES));
    assert!(stdout.contains("**0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
    assert_eq!(stdout.matches("| NOT_RUN |").count(), 16);
    assert_eq!(stdout.matches("| PASS |").count(), 0);
    assert!(
        !stdout.contains("Oracle"),
        "bogus Oracle tag must be pruned"
    );
    assert!(stdout.contains("StaticVectors"));
    assert!(stdout.contains("2-Proc"));
    assert!(!stdout.contains('!'));
}

#[test]
fn cli_board_json_and_unknown_flag_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let ok = Command::new(bin)
        .args(["--board", "--format", "json"])
        .output()
        .expect("run up-tck-matrix --board --format json");
    assert!(ok.status.success());
    let stdout = String::from_utf8(ok.stdout).expect("valid UTF-8 json stdout");
    assert!(stdout.contains("\"pass\": 0, \"fail\": 0, \"not_run\": 16, \"total\": 16"));
    assert!(stdout.contains("\"id\": \"M01\""));
    assert!(stdout.contains("\"id\": \"M16\""));
    assert!(!stdout.contains("\"Oracle\""));
    assert!(stdout.contains("\"StaticVectors\""));
    assert!(stdout.contains("\"2-Proc\""));

    let bad = Command::new(bin)
        .arg("--bogus")
        .output()
        .expect("run up-tck-matrix --bogus");
    assert!(!bad.status.success(), "unknown flag must fail closed");
}
