// SPDX-License-Identifier: Apache-2.0

//! Live two-process compatibility integration tests spawning the REAL compiled
//! `up-streamer` binary over Unix domain sockets (`LOCAL_IPC_ONLY`).

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use up_tck_matrix::ipc_smoke::{IPC_SMOKE_SCOPE, run_live_streamer_ipc_smoke};
use up_tck_matrix::model::STANDING_DISCLOSURES;

/// Resolves the real compiled `up-streamer` binary path.
///
/// Honors `UP_STREAMER_BIN` verbatim when set (no fallback if invalid). When
/// unset (e.g. under `up verify --fast`), targets the local sibling build at
/// `/home/pete/uprotocol/up-streamer-rust/qm/target/debug/up-streamer` and
/// fails closed if missing or non-executable (never silently skips).
fn resolve_streamer_bin() -> PathBuf {
    if let Some(raw) = env::var_os("UP_STREAMER_BIN") {
        return PathBuf::from(raw);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../up-streamer-rust/qm/target/debug/up-streamer")
}

#[test]
fn live_up_streamer_ipc_smoke_verifies_refusal_byte_equality_and_break_test() {
    let streamer_bin = resolve_streamer_bin();
    let report = run_live_streamer_ipc_smoke(&streamer_bin).unwrap_or_else(|err| {
        panic!(
            "live up-streamer IPC smoke failed closed for '{}': {err}",
            streamer_bin.display()
        )
    });

    assert_eq!(report.scope, IPC_SMOKE_SCOPE);
    assert_ne!(
        report.tck_pid, report.streamer_pid,
        "up-streamer must run as a distinct OS PID"
    );
    assert_eq!(
        report.disallowed_egress_bytes, 0,
        "disallowed encoding must produce 0 egress bytes"
    );
    assert_eq!(report.delivered_frames, 1);
    assert!(report.byte_equal);
    assert!(report.metadata_bytes > 0);
    assert!(report.payload_bytes > 0);
    assert_eq!(
        report.wire_bytes,
        32 + report.metadata_bytes + report.payload_bytes
    );
    assert!(
        report
            .planted_bug
            .silent_drop_error
            .contains("observed 0 frames")
    );
    assert!(report.planted_bug.echo_leak_error.contains("leaked"));
    assert!(
        report.streamer_stderr.contains("forwarded=1")
            && report.streamer_stderr.contains("refused=1"),
        "expected streamer stderr telemetry showing forwarded=1 refused=1, got: {}",
        report.streamer_stderr
    );

    eprintln!(
        "LIVE_IPC_SMOKE scope={} tck_pid={} tck_rev={} streamer_pid={} streamer_rev={} disallowed_egress_bytes={} delivered_frames={} wire_bytes={} metadata_bytes={} payload_bytes={} byte_equal={}",
        report.scope,
        report.tck_pid,
        report.tck_revision,
        report.streamer_pid,
        report.streamer_revision,
        report.disallowed_egress_bytes,
        report.delivered_frames,
        report.wire_bytes,
        report.metadata_bytes,
        report.payload_bytes,
        report.byte_equal,
    );
}

#[test]
fn cli_ipc_smoke_with_board_keeps_m01_m16_at_0_of_16_and_reports_local_ipc_only() {
    let tck_bin = env!("CARGO_BIN_EXE_up-tck-matrix");
    let streamer_bin = resolve_streamer_bin();

    // Markdown output via `--ipc-smoke <bin> --board`.
    let md_out = Command::new(tck_bin)
        .arg("--ipc-smoke")
        .arg(&streamer_bin)
        .arg("--board")
        .output()
        .expect("run up-tck-matrix --ipc-smoke <bin> --board");
    assert!(
        md_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8(md_out.stdout).expect("valid UTF-8 markdown");
    assert!(md.contains(STANDING_DISCLOSURES));
    assert!(md.contains("**0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
    assert_eq!(md.matches("| NOT_RUN |").count(), 16);
    assert_eq!(md.matches("| PASS |").count(), 0);
    assert!(md.contains("## Live Streamer IPC Smoke (LOCAL_IPC_ONLY)"));
    assert!(md.contains("`IPC_SMOKE`: `PASS`"));
    assert!(md.contains("byte_equal=true"));
    assert!(md.contains("FAILED_RED_AS_EXPECTED"));
    assert!(!md.contains("Oracle"));
    assert!(!md.contains('!'));

    // JSON output via `ipc-smoke --streamer-bin <bin> --board --json`.
    let json_out = Command::new(tck_bin)
        .arg("ipc-smoke")
        .arg("--streamer-bin")
        .arg(&streamer_bin)
        .arg("--board")
        .arg("--json")
        .output()
        .expect("run up-tck-matrix ipc-smoke --streamer-bin <bin> --board --json");
    assert!(
        json_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json = String::from_utf8(json_out.stdout).expect("valid UTF-8 json");
    assert!(json.contains("\"pass\": 0, \"fail\": 0, \"not_run\": 16, \"total\": 16"));
    assert!(json.contains("\"ipc_smoke\": {\"status\": \"PASS\", \"scope\": \"LOCAL_IPC_ONLY\""));
    assert!(json.contains("\"disallowed_egress_bytes\": 0"));
    assert!(json.contains("\"delivered_frames\": 1"));
    assert!(json.contains("\"byte_equal\": true"));
    assert!(!json.contains("\"Oracle\""));
    assert!(!json.contains('!'));
}

#[test]
fn cli_ipc_smoke_fails_closed_when_binary_missing_unset_or_non_executable() {
    let tck_bin = env!("CARGO_BIN_EXE_up-tck-matrix");

    // 1. No path and no UP_STREAMER_BIN env var -> exit 2.
    let unset = Command::new(tck_bin)
        .arg("--ipc-smoke")
        .env_remove("UP_STREAMER_BIN")
        .output()
        .expect("run up-tck-matrix --ipc-smoke without path");
    assert_eq!(unset.status.code(), Some(2));

    // 2. Missing path -> fail closed (non-zero).
    let missing = Command::new(tck_bin)
        .args(["--ipc-smoke", "/nonexistent/path/to/up-streamer"])
        .output()
        .expect("run up-tck-matrix --ipc-smoke missing");
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("missing or non-executable up-streamer binary"));

    // 3. Non-executable file -> fail closed (non-zero).
    let tmp_dir = env::temp_dir().join(format!("up-tck-nonexec-cli-{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let nonexec_path = tmp_dir.join("up-streamer-nonexec");
    fs::write(&nonexec_path, b"not executable").expect("write dummy file");
    let mut perms = fs::metadata(&nonexec_path).expect("meta").permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&nonexec_path, perms).expect("chmod 0644");

    let nonexec = Command::new(tck_bin)
        .arg("--ipc-smoke")
        .arg(&nonexec_path)
        .output()
        .expect("run up-tck-matrix --ipc-smoke nonexec");
    let _ = fs::remove_dir_all(&tmp_dir);

    assert!(!nonexec.status.success());
    let nonexec_stderr = String::from_utf8_lossy(&nonexec.stderr);
    assert!(nonexec_stderr.contains("does not have executable permission bits set"));
}
