// SPDX-License-Identifier: Apache-2.0

//! Markdown and deterministic `serde_json` renderers for the capability board
//! and standalone `LOCAL_IPC_ONLY` live `up-streamer` smoke receipts.
//!
//! All summary totals are computed dynamically from evaluated row statuses, and
//! `planned_tools` are always rendered separately from `executed_tools`.

use std::fmt::Write as _;

use serde::Serialize;

use crate::evaluator::CapabilityBoard;
use crate::ipc_smoke::IpcSmokeReport;
use crate::model::{
    BoardSummary, CopyExpectation, MatrixRowResult, RowStatus, STANDING_DISCLOSURE_ITEMS,
    STANDING_DISCLOSURES,
};

/// Output format for the `up-tck-matrix` CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardFormat {
    /// Human-readable GitHub-flavored Markdown table.
    Markdown,
    /// Deterministic RFC 8259 JSON payload.
    Json,
}

#[derive(Serialize)]
struct SummaryJson {
    pass: usize,
    fail: usize,
    not_run: usize,
    total: usize,
}

#[derive(Serialize)]
struct RowJson<'a> {
    id: &'a str,
    category: &'a str,
    path: &'a str,
    wire_and_safety_mode: &'a str,
    copy_rule: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_copies: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_copies: Option<u32>,
    copy_assertion: &'a str,
    required_subcases: Vec<&'a str>,
    required_faults: Vec<&'a str>,
    planted_fault_expectation: &'a str,
    planned_tools: Vec<&'a str>,
    executed_tools: Vec<&'a str>,
    status: &'a str,
    detail: String,
}

#[derive(Serialize)]
struct IpcSmokeJson<'a> {
    status: &'static str,
    scope: &'a str,
    streamer_bin: String,
    streamer_bin_sha256: &'a str,
    tck_pid: u32,
    streamer_pid: u32,
    tck_revision: &'a str,
    streamer_revision: &'a str,
    disallowed_egress_bytes: usize,
    delivered_frames: usize,
    wire_bytes: usize,
    metadata_bytes: usize,
    payload_bytes: usize,
    byte_equal: bool,
    telemetry_forwarded: u64,
    telemetry_refused: u64,
    planted_bug_silent_drop_child_pid: u32,
    planted_bug_silent_drop_error: &'a str,
    planted_bug_echo_leak_child_pid: u32,
    planted_bug_echo_leak_error: &'a str,
    streamer_stderr: &'a str,
}

#[derive(Serialize)]
struct BoardJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    summary: SummaryJson,
    rows: Vec<RowJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipc_smoke: Option<IpcSmokeJson<'a>>,
}

#[derive(Serialize)]
struct IpcSmokeOnlyJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    ipc_smoke: IpcSmokeJson<'a>,
}

impl CapabilityBoard {
    /// Renders the capability board in Markdown or JSON.
    #[must_use]
    pub fn render(&self, format: BoardFormat) -> String {
        match format {
            BoardFormat::Markdown => self.render_markdown(),
            BoardFormat::Json => self.render_json(),
        }
    }

    /// Renders the capability board optionally accompanied by a separate
    /// `LOCAL_IPC_ONLY` live streamer IPC smoke section. `M01..M16` totals are
    /// computed dynamically from `self.summary()` and remain unaffected by `ipc_smoke`.
    #[must_use]
    pub fn render_with_ipc_smoke(
        &self,
        format: BoardFormat,
        ipc_smoke: Option<&IpcSmokeReport>,
    ) -> String {
        match (format, ipc_smoke) {
            (BoardFormat::Markdown, None) => self.render_markdown(),
            (BoardFormat::Json, None) => self.render_json(),
            (BoardFormat::Markdown, Some(report)) => {
                let summary = self.summary();
                let mut out = self.render_markdown();
                out.push('\n');
                write_ipc_smoke_markdown_section(&mut out, report, Some(summary));
                out
            }
            (BoardFormat::Json, Some(report)) => self.render_json_with_ipc_smoke(Some(report)),
        }
    }

    /// Renders a Markdown capability board including all five standing disclosures verbatim.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let summary = self.summary();
        let mut out = String::new();
        let _ = writeln!(out, "> {STANDING_DISCLOSURES}");
        let _ = writeln!(out);
        let _ = writeln!(out, "# up-tck 2x2x2 + Streamer Capability Board");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Summary: **{}/{} PASS** ({} FAIL, {} NOT_RUN)",
            summary.pass, summary.total, summary.fail, summary.not_run
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Row | Path | Wire + Safety Mode | Copy Assertion | Planted-Fault Break-Test | Planned Tools | Executed Tools | Status | Detail |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|---|---|");

        for row in &self.rows {
            let planned: Vec<&str> = row.spec.planned_tools.iter().map(|t| t.as_str()).collect();
            let executed: Vec<&str> = row
                .status
                .executed_tools()
                .iter()
                .map(|t| t.as_str())
                .collect();
            let executed_cell = if executed.is_empty() {
                "none".to_owned()
            } else {
                executed.join(", ")
            };
            let detail = status_detail(&row.status);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                row.spec.id,
                escape_md_cell(row.spec.path),
                escape_md_cell(row.spec.wire_and_safety_mode),
                escape_md_cell(row.spec.copy_assertion_summary),
                escape_md_cell(row.spec.planted_fault_summary),
                escape_md_cell(&planned.join(", ")),
                escape_md_cell(&executed_cell),
                row.status.label(),
                escape_md_cell(&detail),
            );
        }
        out
    }

    /// Renders a deterministic RFC 8259 JSON capability board via `serde_json`.
    #[must_use]
    pub fn render_json(&self) -> String {
        self.render_json_with_ipc_smoke(None)
    }

    fn render_json_with_ipc_smoke(&self, ipc_smoke: Option<&IpcSmokeReport>) -> String {
        let summary = self.summary();
        let payload = BoardJson {
            standing_disclosures: &STANDING_DISCLOSURE_ITEMS,
            summary: SummaryJson {
                pass: summary.pass,
                fail: summary.fail,
                not_run: summary.not_run,
                total: summary.total,
            },
            rows: self.rows.iter().map(row_to_json).collect(),
            ipc_smoke: ipc_smoke.map(ipc_smoke_to_json),
        };
        let mut rendered =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
        rendered.push('\n');
        rendered
    }
}

/// Renders a standalone `LOCAL_IPC_ONLY` live streamer IPC smoke report
/// (when `--ipc-smoke` is run without `--board`).
#[must_use]
pub fn render_ipc_smoke_only(report: &IpcSmokeReport, format: BoardFormat) -> String {
    match format {
        BoardFormat::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "> {STANDING_DISCLOSURES}");
            let _ = writeln!(out);
            write_ipc_smoke_markdown_section(&mut out, report, None);
            out
        }
        BoardFormat::Json => {
            let payload = IpcSmokeOnlyJson {
                standing_disclosures: &STANDING_DISCLOSURE_ITEMS,
                ipc_smoke: ipc_smoke_to_json(report),
            };
            let mut rendered =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
            rendered.push('\n');
            rendered
        }
    }
}

fn write_ipc_smoke_markdown_section(
    out: &mut String,
    report: &IpcSmokeReport,
    summary: Option<BoardSummary>,
) {
    let _ = writeln!(out, "## Live Streamer IPC Smoke ({})", report.scope);
    let _ = writeln!(out);
    match summary {
        Some(s) => {
            let _ = writeln!(
                out,
                "Scope: `{}` (local Unix domain socket opaque frame forwarding; zero safety, zero-copy, or SHM claim; evaluated `M01..M16` matrix totals: `{}/{} PASS`, `{} FAIL`, `{} NOT_RUN`).",
                report.scope, s.pass, s.total, s.fail, s.not_run
            );
        }
        None => {
            let _ = writeln!(
                out,
                "Scope: `{}` (local Unix domain socket opaque frame forwarding; zero safety, zero-copy, or SHM claim; standalone smoke run without evaluating `M01..M16`).",
                report.scope
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "- `IPC_SMOKE`: `PASS`");
    let _ = writeln!(
        out,
        "- Harness (`up-tck`) PID / rev: `{}` / `{}`",
        report.tck_pid, report.tck_revision
    );
    let _ = writeln!(
        out,
        "- Child (`up-streamer`) PID / inferred rev: `{}` / `{}`",
        report.streamer_pid, report.streamer_revision
    );
    let _ = writeln!(
        out,
        "- Streamer binary: `{}` (sha256=`{}`)",
        report.streamer_bin.display(),
        report.streamer_bin_sha256
    );
    let _ = writeln!(
        out,
        "- Disallowed-encoding probe: `{}` egress bytes observed (child refusal telemetry: `forwarded={}`, `refused={}`)",
        report.disallowed_egress_bytes, report.telemetry.forwarded, report.telemetry.refused
    );
    let _ = writeln!(
        out,
        "- Valid opaque frame delivery: `{}` frame received, `wire_bytes={}`, `metadata_bytes={}`, `payload_bytes={}`, `byte_equal={}`",
        report.delivered_frames,
        report.wire_bytes,
        report.metadata_bytes,
        report.payload_bytes,
        report.byte_equal
    );
    let _ = writeln!(
        out,
        "- Planted-bug break-test (spawned silent-drop child pid=`{}`): `FAILED_RED_AS_EXPECTED` (`{}`)",
        report.planted_bug.silent_drop_child_pid, report.planted_bug.silent_drop_error
    );
    let _ = writeln!(
        out,
        "- Planted-bug break-test (spawned echo-leak child pid=`{}`): `FAILED_RED_AS_EXPECTED` (`{}`)",
        report.planted_bug.echo_leak_child_pid, report.planted_bug.echo_leak_error
    );
    if !report.streamer_stderr.is_empty() {
        let _ = writeln!(
            out,
            "- Child stderr telemetry: `{}`",
            report.streamer_stderr.replace('\n', " | ")
        );
    }
}

fn ipc_smoke_to_json(report: &IpcSmokeReport) -> IpcSmokeJson<'_> {
    IpcSmokeJson {
        status: "PASS",
        scope: report.scope,
        streamer_bin: report.streamer_bin.display().to_string(),
        streamer_bin_sha256: &report.streamer_bin_sha256,
        tck_pid: report.tck_pid,
        streamer_pid: report.streamer_pid,
        tck_revision: &report.tck_revision,
        streamer_revision: &report.streamer_revision,
        disallowed_egress_bytes: report.disallowed_egress_bytes,
        delivered_frames: report.delivered_frames,
        wire_bytes: report.wire_bytes,
        metadata_bytes: report.metadata_bytes,
        payload_bytes: report.payload_bytes,
        byte_equal: report.byte_equal,
        telemetry_forwarded: report.telemetry.forwarded,
        telemetry_refused: report.telemetry.refused,
        planted_bug_silent_drop_child_pid: report.planted_bug.silent_drop_child_pid,
        planted_bug_silent_drop_error: &report.planted_bug.silent_drop_error,
        planted_bug_echo_leak_child_pid: report.planted_bug.echo_leak_child_pid,
        planted_bug_echo_leak_error: &report.planted_bug.echo_leak_error,
        streamer_stderr: &report.streamer_stderr,
    }
}

fn row_to_json(row: &MatrixRowResult) -> RowJson<'_> {
    let (max_copies, expected_copies) = match row.spec.copy_expectation {
        CopyExpectation::MaxCopies { max_copies } => (Some(max_copies), None),
        CopyExpectation::ExactCopies { expected_copies } => (None, Some(expected_copies)),
        CopyExpectation::ZeroCopy | CopyExpectation::ZeroEgressBytes => (Some(0), None),
        CopyExpectation::ZeroDelivery => (None, None),
    };
    RowJson {
        id: row.spec.id,
        category: row.spec.category.as_str(),
        path: row.spec.path,
        wire_and_safety_mode: row.spec.wire_and_safety_mode,
        copy_rule: row.spec.copy_expectation.rule_kind(),
        max_copies,
        expected_copies,
        copy_assertion: row.spec.copy_assertion_summary,
        required_subcases: row.spec.required_subcases.iter().map(|s| s.id).collect(),
        required_faults: row
            .spec
            .required_faults
            .iter()
            .map(|f| f.fault.as_str())
            .collect(),
        planted_fault_expectation: row.spec.planted_fault_summary,
        planned_tools: row.spec.planned_tools.iter().map(|t| t.as_str()).collect(),
        executed_tools: row
            .status
            .executed_tools()
            .iter()
            .map(|t| t.as_str())
            .collect(),
        status: row.status.label(),
        detail: status_detail(&row.status),
    }
}

fn status_detail(status: &RowStatus) -> String {
    match status {
        RowStatus::Pass {
            verified_subcases,
            max_observed_copies,
            total_observed_deliveries,
            total_observed_bytes,
            verified_fault_hooks,
            ..
        } => format!(
            "{verified_subcases} subcase(s) + {verified_fault_hooks} fault break-test(s) passed; deliveries={total_observed_deliveries}, bytes={total_observed_bytes}, max_copies={max_observed_copies}"
        ),
        RowStatus::Fail { reason, .. } => reason.to_string(),
        RowStatus::NotRun { reason } => reason.clone(),
    }
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::DayOneUnwiredAdapter;
    use crate::ipc_smoke::{IPC_SMOKE_SCOPE, PlantedBugReceipt, StreamerTelemetry};
    use crate::model::{FailReason, VerificationTool};
    use std::path::PathBuf;

    #[test]
    fn day_one_markdown_and_json_boards_separate_planned_from_executed_tools_and_drop_iceoryx2_qm()
    {
        let board = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
        let md = board.render_markdown();
        assert!(md.contains(STANDING_DISCLOSURES));
        assert!(md.contains("**0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
        assert!(md.contains("| Planned Tools | Executed Tools |"));
        assert!(md.contains("| M01 |"));
        assert!(md.contains("| M16 |"));
        assert!(!md.contains("Oracle"));
        assert!(!md.contains("iceoryx2(QM)"));
        assert!(!md.contains('!'));

        let json_text = board.render_json();
        assert!(!json_text.contains('!'));
        let parsed: serde_json::Value =
            serde_json::from_str(&json_text).expect("rendered JSON must parse cleanly");
        assert_eq!(parsed["summary"]["pass"], 0);
        assert_eq!(parsed["summary"]["fail"], 0);
        assert_eq!(parsed["summary"]["not_run"], 16);
        assert_eq!(parsed["summary"]["total"], 16);

        let rows = parsed["rows"].as_array().expect("rows array");
        assert_eq!(rows.len(), 16);
        for row in rows {
            assert_eq!(row["status"], "NOT_RUN");
            assert!(
                row["executed_tools"]
                    .as_array()
                    .expect("executed_tools array")
                    .is_empty(),
                "unrun row must have empty executed_tools"
            );
            let planned = row["planned_tools"]
                .as_array()
                .expect("planned_tools array");
            assert!(!planned.is_empty());
            for tool in planned {
                assert_ne!(tool, "Oracle");
            }
            assert!(
                !row["path"]
                    .as_str()
                    .expect("path str")
                    .contains("iceoryx2(QM)")
            );
        }
    }

    #[test]
    fn ipc_smoke_markdown_section_computes_dynamic_board_totals_instead_of_hardcoding() {
        let mut board = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
        board.rows[0].status = RowStatus::Pass {
            verified_subcases: 1,
            max_observed_copies: 0,
            total_observed_deliveries: 1,
            total_observed_bytes: 64,
            verified_fault_hooks: 1,
            executed_tools: vec![VerificationTool::TwoProc],
        };
        board.rows[1].status = RowStatus::Fail {
            reason: FailReason::ZeroSentAttempted {
                subcase_id: "iceoryx2_native_e2e_p1".to_owned(),
            },
            executed_tools: vec![VerificationTool::TwoProc],
        };

        let fake_report = IpcSmokeReport {
            scope: IPC_SMOKE_SCOPE,
            streamer_bin: PathBuf::from("/tmp/fake-streamer"),
            streamer_bin_sha256: "0".repeat(64),
            tck_pid: 100,
            streamer_pid: 200,
            tck_revision: "abc1234".to_owned(),
            streamer_revision: "def5678".to_owned(),
            disallowed_egress_bytes: 0,
            delivered_frames: 1,
            wire_bytes: 96,
            metadata_bytes: 8,
            payload_bytes: 56,
            byte_equal: true,
            telemetry: StreamerTelemetry {
                forwarded: 1,
                refused: 1,
            },
            planted_bug: PlantedBugReceipt {
                silent_drop_child_pid: 201,
                silent_drop_error: "missing delivery: observed 0 frames".to_owned(),
                echo_leak_child_pid: 202,
                echo_leak_error: "disallowed frame leaked 89 bytes".to_owned(),
            },
            streamer_stderr: "forwarded=1 refused=1".to_owned(),
        };

        let md = board.render_with_ipc_smoke(BoardFormat::Markdown, Some(&fake_report));
        assert!(md.contains("`1/16 PASS`, `1 FAIL`, `14 NOT_RUN`"));
        assert!(!md.contains("`0/16 PASS`, `16 NOT_RUN`"));
    }
}
