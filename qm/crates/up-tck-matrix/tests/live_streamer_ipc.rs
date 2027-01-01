// SPDX-License-Identifier: Apache-2.0

//! Two-process Unix domain socket IPC compatibility smoke tests and real
//! spawned-child break-tests (`LOCAL_IPC_ONLY`).
//!
//! Standalone tests run with zero external checkout or `UP_STREAMER_BIN`
//! requirement by spawning internal child-process fixtures (`silent-drop`,
//! `echo-leak`, `stuck-child`, `missing-refusal-telemetry`, `valid-forwarder`)
//! through the exact same child-spawn + ready-file + Unix socket harness.
//!
//! Tests requiring an external compiled `up-streamer` binary are explicitly
//! marked `#[ignore = "requires UP_STREAMER_BIN external binary"]`.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;
use up_tck_matrix::ipc_smoke::{
    ChildCommandSpec, ExclusiveTempDir, IPC_SMOKE_SCOPE, IpcSmokeError, TimeoutPhase,
    execute_child_session, fresh_disallowed_frame, fresh_valid_frame,
    run_live_streamer_ipc_smoke_with_fixture, run_planted_bug_break_test_with_fixture_bin,
};
use up_tck_matrix::model::STANDING_DISCLOSURES;

fn matrix_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_up-tck-matrix"))
}

#[test]
fn spawned_faulty_silent_drop_and_echo_leak_children_fail_red_through_same_harness() {
    let disallowed = fresh_disallowed_frame();
    let valid = fresh_valid_frame();
    let receipt = run_planted_bug_break_test_with_fixture_bin(matrix_bin(), &disallowed, &valid)
        .expect("spawned faulty-child break-tests must catch silent-drop and echo-leak");

    let harness_pid = std::process::id();
    assert_ne!(
        receipt.silent_drop_child_pid, harness_pid,
        "silent-drop break-test must spawn a distinct child PID"
    );
    assert_ne!(
        receipt.echo_leak_child_pid, harness_pid,
        "echo-leak break-test must spawn a distinct child PID"
    );
    assert_ne!(
        receipt.silent_drop_child_pid, receipt.echo_leak_child_pid,
        "each faulty-child break-test must spawn its own process"
    );
    assert!(receipt.silent_drop_error.contains("observed 0 frames"));
    assert!(receipt.echo_leak_error.contains("leaked"));
}

#[test]
fn spawned_stuck_child_is_killed_and_reaped_within_bounded_deadline() {
    let cmd = ChildCommandSpec::internal_fixture(matrix_bin().to_path_buf(), "stuck-child");
    let disallowed = fresh_disallowed_frame();
    let valid = fresh_valid_frame();

    let start = Instant::now();
    let err = execute_child_session(&cmd, &disallowed, &valid, Duration::from_millis(350))
        .expect_err("stuck child must time out and be killed");
    let elapsed = start.elapsed();

    assert!(err.0.is_some(), "stuck child must have spawned");
    assert!(
        matches!(
            err.1,
            IpcSmokeError::Timeout {
                phase: TimeoutPhase::ChildExit,
                ..
            }
        ),
        "expected ChildExit Timeout error, got: {}",
        err.1
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "bounded child wait must not hang; elapsed={elapsed:?}"
    );
}

#[test]
fn spawned_child_without_refusal_telemetry_fails_closed() {
    let cmd =
        ChildCommandSpec::internal_fixture(matrix_bin().to_path_buf(), "missing-refusal-telemetry");
    let disallowed = fresh_disallowed_frame();
    let valid = fresh_valid_frame();

    let err = execute_child_session(&cmd, &disallowed, &valid, Duration::from_secs(5))
        .expect_err("missing refusal telemetry must fail closed in smoke harness");
    assert!(
        matches!(err.1, IpcSmokeError::RefusalTelemetryMismatch { .. }),
        "expected RefusalTelemetryMismatch, got: {}",
        err.1
    );
}

#[test]
fn self_contained_cli_ipc_smoke_and_board_json_parse_cleanly_without_external_binary() {
    // Create an executable wrapper script inside an exclusive temp dir that `exec`s
    // our built-in `valid-forwarder` fixture (preserving exact OS PID == child PID).
    let tmp = ExclusiveTempDir::new("self-contained-cli").expect("exclusive temp dir");
    let wrapper_path = tmp.path().join("valid-forwarder-fixture.sh");
    let script = format!(
        "#!/bin/sh\nexec '{}' --internal-ipc-fixture valid-forwarder \"$@\"\n",
        matrix_bin().display()
    );
    fs::write(&wrapper_path, script).expect("write fixture wrapper");
    let mut perms = fs::metadata(&wrapper_path).expect("stat").permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&wrapper_path, perms).expect("chmod 0700");

    // 1. Markdown `--ipc-smoke <wrapper> --board` evaluates wired M03 and M08 live
    //    (2/16 PASS) and leaves the remaining 14 rows untouched by `LOCAL_IPC_ONLY`.
    let md_out = Command::new(matrix_bin())
        .arg("--ipc-smoke")
        .arg(&wrapper_path)
        .arg("--board")
        .output()
        .expect("run --ipc-smoke <wrapper> --board");
    assert!(
        md_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8(md_out.stdout).expect("valid UTF-8 markdown");
    assert!(md.contains(STANDING_DISCLOSURES));
    assert!(md.contains(
        "Compatibility: **2/16 PASS** (0 FAIL, 14 NOT_RUN) · Verification: **0/16 COMPLETE** (2 PARTIAL, 14 NOT_RUN)"
    ));
    assert!(md.contains("## Live Streamer IPC Smoke (LOCAL_IPC_ONLY)"));
    assert!(md.contains("forwarded=1"));
    assert!(md.contains("refused=1"));
    assert!(md.contains("FAILED_RED_AS_EXPECTED"));
    assert!(!md.contains("Oracle"));
    assert!(!md.contains("iceoryx2(QM)"));
    assert!(!md.contains('!'));

    // 2. JSON `ipc-smoke --streamer-bin <wrapper> --board --json` parsed structurally with serde_json,
    //    and run twice to confirm deterministic canonical `rows` + `ipc_smoke` vs volatile `ipc_smoke_runtime`.
    let run_json = || {
        let out = Command::new(matrix_bin())
            .arg("ipc-smoke")
            .arg("--streamer-bin")
            .arg(&wrapper_path)
            .arg("--board")
            .arg("--json")
            .output()
            .expect("run ipc-smoke --streamer-bin <wrapper> --board --json");
        assert!(
            out.status.success(),
            "expected exit 0, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).expect("valid UTF-8 json");
        assert!(!text.contains('!'));
        serde_json::from_str::<Value>(&text).expect("valid JSON report")
    };
    let doc = run_json();
    let doc2 = run_json();

    assert_eq!(doc["standing_disclosures"], doc2["standing_disclosures"]);
    assert_eq!(doc["summary"], doc2["summary"]);
    assert_eq!(doc["rows"], doc2["rows"]);
    assert_eq!(doc["ipc_smoke"], doc2["ipc_smoke"]);
    assert_ne!(
        doc["ipc_smoke_runtime"]["tck_pid"],
        doc2["ipc_smoke_runtime"]["tck_pid"]
    );

    assert_eq!(doc["summary"]["pass"], 2);
    assert_eq!(doc["summary"]["fail"], 0);
    assert_eq!(doc["summary"]["not_run"], 14);
    assert_eq!(doc["summary"]["total"], 16);
    assert_eq!(doc["summary"]["verification_complete"], 0);
    assert_eq!(doc["summary"]["verification_partial"], 2);
    assert_eq!(doc["summary"]["verification_not_run"], 14);

    let smoke = &doc["ipc_smoke"];
    assert_eq!(smoke["status"], "PASS");
    assert_eq!(smoke["scope"], IPC_SMOKE_SCOPE);
    assert_eq!(smoke["disallowed_egress_bytes"], 0);
    assert_eq!(smoke["delivered_frames"], 1);
    assert_eq!(smoke["byte_equal"], true);
    assert_eq!(smoke["telemetry_forwarded"], 1);
    assert_eq!(smoke["telemetry_refused"], 1);
    assert_eq!(
        smoke["streamer_bin_sha256"]
            .as_str()
            .expect("sha256 str")
            .len(),
        64
    );
    for volatile_key in [
        "tck_pid",
        "streamer_pid",
        "planted_bug_silent_drop_child_pid",
        "planted_bug_echo_leak_child_pid",
        "streamer_stderr",
        "streamer_bin",
    ] {
        assert!(
            smoke.get(volatile_key).is_none(),
            "volatile key '{volatile_key}' must be separated into ipc_smoke_runtime"
        );
    }

    let runtime = &doc["ipc_smoke_runtime"];
    assert_ne!(runtime["tck_pid"], runtime["streamer_pid"]);
    assert_ne!(
        runtime["tck_pid"],
        runtime["planted_bug_silent_drop_child_pid"]
    );
    assert_ne!(
        runtime["tck_pid"],
        runtime["planted_bug_echo_leak_child_pid"]
    );
    assert!(
        runtime["streamer_bin"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(runtime["streamer_stderr"].as_str().is_some());
}

#[test]
fn cli_ipc_smoke_fails_closed_when_binary_missing_unset_or_non_executable() {
    // 1. No path and no UP_STREAMER_BIN env var -> exit 2.
    let unset = Command::new(matrix_bin())
        .arg("--ipc-smoke")
        .env_remove("UP_STREAMER_BIN")
        .output()
        .expect("run up-tck-matrix --ipc-smoke without path");
    assert_eq!(unset.status.code(), Some(2));

    // 2. Missing path -> fail closed (non-zero).
    let missing = Command::new(matrix_bin())
        .args(["--ipc-smoke", "/nonexistent/path/to/up-streamer"])
        .output()
        .expect("run up-tck-matrix --ipc-smoke missing");
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("missing or non-executable up-streamer binary"));

    // 3. Non-executable file inside an exclusive temp dir -> fail closed (non-zero).
    let tmp = ExclusiveTempDir::new("nonexec-cli").expect("exclusive temp dir");
    let nonexec_path = tmp.path().join("up-streamer-nonexec");
    fs::write(&nonexec_path, b"not executable").expect("write dummy file");
    let mut perms = fs::metadata(&nonexec_path).expect("meta").permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&nonexec_path, perms).expect("chmod 0644");

    let nonexec = Command::new(matrix_bin())
        .arg("--ipc-smoke")
        .arg(&nonexec_path)
        .output()
        .expect("run up-tck-matrix --ipc-smoke nonexec");
    assert!(!nonexec.status.success());
    let nonexec_stderr = String::from_utf8_lossy(&nonexec.stderr);
    assert!(nonexec_stderr.contains("does not have executable permission bits set"));
}

#[test]
#[ignore = "requires UP_STREAMER_BIN external binary"]
fn external_up_streamer_ipc_smoke_verifies_refusal_byte_equality_and_telemetry() {
    let raw = env::var_os("UP_STREAMER_BIN")
        .filter(|v| !v.is_empty())
        .expect("UP_STREAMER_BIN must be set when running ignored external up-streamer test");
    let streamer_bin = PathBuf::from(raw);

    let report = run_live_streamer_ipc_smoke_with_fixture(&streamer_bin, matrix_bin())
        .unwrap_or_else(|err| {
            panic!(
                "live up-streamer IPC smoke failed closed for '{}': {err}",
                streamer_bin.display()
            )
        });

    assert_eq!(report.scope, IPC_SMOKE_SCOPE);
    assert_ne!(report.tck_pid, report.streamer_pid);
    assert_eq!(report.disallowed_egress_bytes, 0);
    assert_eq!(report.delivered_frames, 1);
    assert!(report.byte_equal);
    assert_eq!(report.telemetry.forwarded, 1);
    assert_eq!(report.telemetry.refused, 1);
    assert_eq!(report.streamer_bin_sha256.len(), 64);
}
