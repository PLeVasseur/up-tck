// SPDX-License-Identifier: Apache-2.0

//! Subprocess CLI verification for `up-tck-matrix --board` (Markdown and JSON),
//! parsing JSON output structurally via `serde_json` and asserting the three
//! separated sections: Compatibility, Capability Conformance, and Verification.

use std::process::Command;

use serde_json::Value;
use up_tck_matrix::model::{STANDING_DISCLOSURE_ITEMS, STANDING_DISCLOSURES};

#[test]
fn cli_board_unwired_prints_separated_sections_and_not_implemented_qm_capabilities() {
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
    assert!(stdout.contains("- **Compatibility:** **0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
    assert!(stdout.contains(
        "- **Capability Conformance:** **0/10 PASS** (0 FAIL, 7 NOT_RUN, 3 NOT_IMPLEMENTED)"
    ));
    assert!(stdout.contains("- **Verification:** **0/16 COMPLETE** (0 PARTIAL, 16 NOT_RUN)"));
    assert!(stdout.contains("## Compatibility (M01..M16)"));
    assert!(stdout.contains("## Capability Conformance"));
    assert!(stdout.contains("## Verification (M01..M16)"));
    assert!(stdout.contains("| Measured API-Level Passes & Alloc |"));
    assert_eq!(stdout.matches("| NOT_IMPLEMENTED |").count(), 3);
    assert_eq!(stdout.matches("| PASS |").count(), 0);
    assert!(!stdout.contains("probe_declared"));
    assert!(!stdout.contains("Oracle"));
    assert!(!stdout.contains("iceoryx2(QM)"));
    assert!(!stdout.contains('!'));
}

#[test]
fn cli_board_live_default_prints_6_of_16_compatibility_with_m01_m02_m03_m06_m08_m09_pass() {
    let bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let output = Command::new(bin)
        .arg("--board")
        .output()
        .expect("run up-tck-matrix --board");
    assert!(
        output.status.success(),
        "expected exit 0 from --board, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8 stdout");
    assert!(stdout.contains(STANDING_DISCLOSURES));
    assert!(stdout.contains("- **Compatibility:** **6/16 PASS** (0 FAIL, 10 NOT_RUN)"));
    assert!(stdout.contains(
        "- **Capability Conformance:** **7/10 PASS** (0 FAIL, 0 NOT_RUN, 3 NOT_IMPLEMENTED)"
    ));
    assert!(stdout.contains("- **Verification:** **0/16 COMPLETE** (6 PARTIAL, 10 NOT_RUN)"));
    assert!(stdout.contains(
        "| M01 | StaticVectors, Miri, Loom, Kani, ELF-QEMU, 2-Proc | 2-Proc | PARTIAL (1/6: 2-Proc; not run: StaticVectors, Miri, Loom, Kani, ELF-QEMU) |"
    ));
    assert!(stdout.contains(
        "| M02 | StaticVectors, Stateright, Miri, Kani, Aeneas, ELF-QEMU, 2-Proc | 2-Proc | PARTIAL (1/7: 2-Proc; not run: StaticVectors, Stateright, Miri, Kani, Aeneas, ELF-QEMU) |"
    ));
    assert!(stdout.contains(
        "| M03 | StaticVectors, Miri, Kani, Aeneas, ELF-QEMU, 2-Proc | 2-Proc | PARTIAL (1/6: 2-Proc; not run: StaticVectors, Miri, Kani, Aeneas, ELF-QEMU) |"
    ));
    assert!(stdout.contains(
        "| M06 | StaticVectors, Stateright, Miri, Kani, 2-Proc | 2-Proc | PARTIAL (1/5: 2-Proc; not run: StaticVectors, Stateright, Miri, Kani) |"
    ));
    assert!(stdout.contains(
        "| M08 | StaticVectors, Stateright, Miri, Aeneas, 2-Proc | 2-Proc | PARTIAL (1/5: 2-Proc; not run: StaticVectors, Stateright, Miri, Aeneas) |"
    ));
    assert!(stdout.contains(
        "| M09 | StaticVectors, Stateright, Aeneas, 2-Proc | 2-Proc | PARTIAL (1/4: 2-Proc; not run: StaticVectors, Stateright, Aeneas) |"
    ));
    assert!(stdout.contains(
        "| C04 | QM Classic Transport | up_rust::{UTransport, TransportIdentity} | up_transport_zenoh::ZenohTransport | PASS |"
    ));
    assert!(stdout.contains(
        "| C05 | QM AttributesCodec | up_rust::AttributesCodec | up_wire_protobuf::ProtobufAttributesCodec | PASS |"
    ));
    assert!(stdout.contains(
        "| C06 | QM Owned Transport | up_rust::UOwnedTransport | none | NOT_IMPLEMENTED |"
    ));
    assert!(stdout.contains("| C07 | QM Byte-Loan Transport | up_rust::UZeroCopyByteTransport | none | NOT_IMPLEMENTED |"));
    assert!(stdout.contains("| C08 | QM Typed Zero-Copy Transport | up_rust::{UTypedZeroCopyTransport, UpNativeLayout} | none | NOT_IMPLEMENTED |"));
    assert!(stdout.contains("max_hot_global_alloc_calls=0"));
    assert!(stdout.contains("held_ptr_identities=2"));
    assert!(!stdout.contains("probe_declared"));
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

    assert_eq!(
        doc["instrumentation_scope"],
        "api_level_passes_and_rust_global_alloc"
    );
    assert_eq!(doc["summary"]["compatibility"]["pass"], 0);
    assert_eq!(doc["summary"]["compatibility"]["fail"], 0);
    assert_eq!(doc["summary"]["compatibility"]["not_run"], 16);
    assert_eq!(doc["summary"]["compatibility"]["total"], 16);
    assert_eq!(doc["summary"]["capability_conformance"]["pass"], 0);
    assert_eq!(doc["summary"]["capability_conformance"]["not_run"], 7);
    assert_eq!(
        doc["summary"]["capability_conformance"]["not_implemented"],
        3
    );
    assert_eq!(doc["summary"]["verification"]["complete"], 0);
    assert_eq!(doc["summary"]["verification"]["partial"], 0);
    assert_eq!(doc["summary"]["verification"]["not_run"], 16);

    let rows = doc["compatibility_rows"].as_array().expect("rows array");
    assert_eq!(rows.len(), 16);
    assert_eq!(rows[0]["id"], "M01");
    assert_eq!(rows[15]["id"], "M16");
    for row in rows {
        assert_eq!(row["compatibility"], "NOT_RUN");
        assert_eq!(
            row["instrumentation_scope"],
            "api_level_passes_and_rust_global_alloc"
        );
        let path = row["path"].as_str().expect("row path string");
        assert!(
            !path.contains("iceoryx2(QM)") && !path.contains("LoLa(QM)"),
            "safety SHM transport must never be labeled QM in {path}"
        );
    }

    let ver_rows = doc["verification_rows"].as_array().expect("ver rows");
    assert_eq!(ver_rows.len(), 16);
    for vrow in ver_rows {
        assert_eq!(vrow["verification"], "NOT_RUN");
        assert!(vrow["executed_tools"].as_array().unwrap().is_empty());
        assert_eq!(vrow["unrun_planned_tools"], vrow["planned_tools"]);
    }

    let caps = doc["capability_conformance"].as_array().expect("caps");
    assert_eq!(caps.len(), 10);
    assert_eq!(caps[5]["status"], "NOT_IMPLEMENTED");
    assert_eq!(caps[6]["status"], "NOT_IMPLEMENTED");
    assert_eq!(caps[7]["status"], "NOT_IMPLEMENTED");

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
    assert_eq!(ok_doc["summary"]["compatibility"]["pass"], 6);
    assert_eq!(ok_doc["summary"]["compatibility"]["fail"], 0);
    assert_eq!(ok_doc["summary"]["compatibility"]["not_run"], 10);
    assert_eq!(ok_doc["summary"]["capability_conformance"]["pass"], 7);
    assert_eq!(ok_doc["summary"]["capability_conformance"]["fail"], 0);
    assert_eq!(ok_doc["summary"]["capability_conformance"]["not_run"], 0);
    assert_eq!(
        ok_doc["summary"]["capability_conformance"]["not_implemented"],
        3
    );
    assert_eq!(ok_doc["summary"]["verification"]["complete"], 0);
    assert_eq!(ok_doc["summary"]["verification"]["partial"], 6);
    assert_eq!(ok_doc["summary"]["verification"]["not_run"], 10);
    for (idx, row_id) in [
        (0, "M01"),
        (1, "M02"),
        (2, "M03"),
        (5, "M06"),
        (7, "M08"),
        (8, "M09"),
    ] {
        assert_eq!(ok_doc["compatibility_rows"][idx]["id"], row_id);
        assert_eq!(ok_doc["compatibility_rows"][idx]["compatibility"], "PASS");
        assert_eq!(ok_doc["verification_rows"][idx]["verification"], "PARTIAL");
    }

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
    assert_eq!(fail_doc["summary"]["compatibility"]["pass"], 0);
    assert_eq!(fail_doc["summary"]["compatibility"]["fail"], 6);
    assert_eq!(fail_doc["summary"]["compatibility"]["not_run"], 10);
    assert_eq!(fail_doc["summary"]["capability_conformance"]["fail"], 7);
    assert_eq!(fail_doc["summary"]["verification"]["partial"], 0);
    assert_eq!(fail_doc["summary"]["verification"]["not_run"], 16);
    for (idx, row_id) in [
        (0, "M01"),
        (1, "M02"),
        (2, "M03"),
        (5, "M06"),
        (7, "M08"),
        (8, "M09"),
    ] {
        assert_eq!(fail_doc["compatibility_rows"][idx]["id"], row_id);
        assert_eq!(fail_doc["compatibility_rows"][idx]["compatibility"], "FAIL");
        assert_eq!(
            fail_doc["verification_rows"][idx]["verification"],
            "NOT_RUN"
        );
    }

    // Existing executable with missing interpreter must also render 0 PARTIAL / 16 NOT_RUN.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = up_tck_matrix::PrivateTempDir::new("cli-unstartable-worker").expect("temp dir");
        let bad_script = tmp.path().join("unstartable-worker");
        std::fs::write(&bad_script, "#!/nonexistent/up-tck-missing-interpreter\n")
            .expect("write bad script");
        let mut perms = std::fs::metadata(&bad_script)
            .expect("metadata")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bad_script, perms).expect("chmod 755");

        let unstartable_json = Command::new(bin)
            .args(["--board", "--json"])
            .env("UP_TCK_MATRIX_BIN", &bad_script)
            .output()
            .expect("run unstartable-worker --board --json");
        assert_eq!(unstartable_json.status.code(), Some(1));
        let doc: Value =
            serde_json::from_slice(&unstartable_json.stdout).expect("valid unstartable board JSON");
        assert_eq!(doc["summary"]["compatibility"]["fail"], 6);
        assert_eq!(doc["summary"]["verification"]["partial"], 0);
        assert_eq!(doc["summary"]["verification"]["not_run"], 16);
    }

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
    assert!(fail_md_stdout.contains("6 FAIL"));
    assert!(!fail_md_stdout.contains('!'));

    let unwired = Command::new(bin)
        .args(["--board", "--unwired", "--json"])
        .env("UP_TCK_MATRIX_BIN", "/nonexistent/up-tck-matrix-fail-probe")
        .output()
        .expect("run up-tck-matrix --board --unwired --json");
    assert!(unwired.status.success());
}
