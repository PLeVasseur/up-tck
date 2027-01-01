// SPDX-License-Identifier: Apache-2.0

//! Markdown and deterministic `serde_json` renderers for the capability board
//! and standalone `LOCAL_IPC_ONLY` live `up-streamer` smoke receipts.
//!
//! All compatibility and verification totals are computed dynamically from
//! evaluated row results, `planned_tools` are rendered separately from
//! `executed_tools` and `unrun_planned_tools`, copy counts are explicitly
//! labelled as probe-declared, and volatile IPC smoke runtime diagnostics
//! (PIDs, host paths, stderr text) are separated into `ipc_smoke_runtime` so
//! canonical JSON remains deterministic across runs.

use std::fmt::Write as _;

use serde::Serialize;

use crate::evaluator::CapabilityBoard;
use crate::ipc_smoke::IpcSmokeReport;
use crate::model::{
    BoardSummary, CopyExpectation, MatrixRowResult, RowStatus, STANDING_DISCLOSURE_ITEMS,
    STANDING_DISCLOSURES, VerificationStatus,
};
use crate::scenario::ScenarioConfig;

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
    verification_complete: usize,
    verification_partial: usize,
    verification_not_run: usize,
}

#[derive(Serialize)]
struct RowJson<'a> {
    id: &'a str,
    category: &'a str,
    path: &'a str,
    wire_and_safety_mode: &'a str,
    copy_rule: &'a str,
    copy_count_source: &'static str,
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
    unrun_planned_tools: Vec<&'a str>,
    compatibility: &'a str,
    verification: &'a str,
    status: &'a str,
    detail: String,
}

#[derive(Serialize)]
struct IpcSmokeJson<'a> {
    status: &'static str,
    scope: &'a str,
    streamer_bin_sha256: &'a str,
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
    planted_bug_silent_drop_error: &'a str,
    planted_bug_echo_leak_error: &'a str,
}

#[derive(Serialize)]
struct IpcSmokeRuntimeJson<'a> {
    streamer_bin: String,
    tck_pid: u32,
    streamer_pid: u32,
    planted_bug_silent_drop_child_pid: u32,
    planted_bug_echo_leak_child_pid: u32,
    streamer_stderr: &'a str,
}

#[derive(Serialize)]
struct BoardJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    summary: SummaryJson,
    rows: Vec<RowJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipc_smoke: Option<IpcSmokeJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipc_smoke_runtime: Option<IpcSmokeRuntimeJson<'a>>,
}

#[derive(Serialize)]
struct IpcSmokeOnlyJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    ipc_smoke: IpcSmokeJson<'a>,
    ipc_smoke_runtime: IpcSmokeRuntimeJson<'a>,
}

#[derive(Serialize)]
struct ScenarioMetaJson<'a> {
    name: &'a str,
    row_id: &'a str,
    topology: &'a str,
    wire: &'a str,
    verify_outer_metadata_equality: bool,
}

#[derive(Serialize)]
struct ScenarioResultJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    scenario: ScenarioMetaJson<'a>,
    row: RowJson<'a>,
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
            "Compatibility: **{}/{} PASS** ({} FAIL, {} NOT_RUN) · Verification: **{}/{} COMPLETE** ({} PARTIAL, {} NOT_RUN)",
            summary.pass,
            summary.total,
            summary.fail,
            summary.not_run,
            summary.verification_complete,
            summary.total,
            summary.verification_partial,
            summary.verification_not_run,
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Row | Path | Wire + Safety Mode | Copy Assertion (Probe-Declared) | Planted-Fault Break-Test | Planned Tools | Executed Tools | Compatibility | Verification | Detail |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|---|---|---|");

        for row in &self.rows {
            write_markdown_row(&mut out, row);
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
                verification_complete: summary.verification_complete,
                verification_partial: summary.verification_partial,
                verification_not_run: summary.verification_not_run,
            },
            rows: self.rows.iter().map(row_to_json).collect(),
            ipc_smoke: ipc_smoke.map(ipc_smoke_to_json),
            ipc_smoke_runtime: ipc_smoke.map(ipc_smoke_runtime_to_json),
        };
        let mut rendered =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
        rendered.push('\n');
        rendered
    }
}

/// Renders a single evaluated declarative scenario result (for `--scenario <PATH>`)
/// in Markdown or deterministic RFC 8259 JSON.
#[must_use]
pub fn render_scenario_result(
    scenario: &ScenarioConfig,
    row: &MatrixRowResult,
    format: BoardFormat,
) -> String {
    match format {
        BoardFormat::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "> {STANDING_DISCLOSURES}");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "# up-tck Scenario Result: {} ({})",
                scenario.name, row.spec.id
            );
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "Topology: `{}` · Wire: `{}` · Outer Metadata Equality: `{}`",
                scenario.topology.as_str(),
                scenario.wire.as_str(),
                scenario.verify_outer_metadata_equality,
            );
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "| Row | Path | Wire + Safety Mode | Copy Assertion (Probe-Declared) | Planted-Fault Break-Test | Planned Tools | Executed Tools | Compatibility | Verification | Detail |"
            );
            let _ = writeln!(out, "|---|---|---|---|---|---|---|---|---|---|");
            write_markdown_row(&mut out, row);
            out
        }
        BoardFormat::Json => {
            let payload = ScenarioResultJson {
                standing_disclosures: &STANDING_DISCLOSURE_ITEMS,
                scenario: ScenarioMetaJson {
                    name: &scenario.name,
                    row_id: &scenario.row_id,
                    topology: scenario.topology.as_str(),
                    wire: scenario.wire.as_str(),
                    verify_outer_metadata_equality: scenario.verify_outer_metadata_equality,
                },
                row: row_to_json(row),
            };
            let mut rendered =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
            rendered.push('\n');
            rendered
        }
    }
}

fn write_markdown_row(out: &mut String, row: &MatrixRowResult) {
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
    let verification = verification_cell(row);
    let detail = status_detail(&row.status);
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
        row.spec.id,
        escape_md_cell(row.spec.path),
        escape_md_cell(row.spec.wire_and_safety_mode),
        escape_md_cell(row.spec.copy_assertion_summary),
        escape_md_cell(row.spec.planted_fault_summary),
        escape_md_cell(&planned.join(", ")),
        escape_md_cell(&executed_cell),
        row.status.label(),
        escape_md_cell(&verification),
        escape_md_cell(&detail),
    );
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
                ipc_smoke_runtime: ipc_smoke_runtime_to_json(report),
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
                "Scope: `{}` (local Unix domain socket opaque frame forwarding; zero safety, zero-copy, or SHM claim; evaluated `M01..M16` matrix totals: Compatibility `{}/{} PASS`, `{} FAIL`, `{} NOT_RUN`; Verification `{}/{} COMPLETE`, `{} PARTIAL`, `{} NOT_RUN`).",
                report.scope,
                s.pass,
                s.total,
                s.fail,
                s.not_run,
                s.verification_complete,
                s.total,
                s.verification_partial,
                s.verification_not_run,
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
        streamer_bin_sha256: &report.streamer_bin_sha256,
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
        planted_bug_silent_drop_error: &report.planted_bug.silent_drop_error,
        planted_bug_echo_leak_error: &report.planted_bug.echo_leak_error,
    }
}

fn ipc_smoke_runtime_to_json(report: &IpcSmokeReport) -> IpcSmokeRuntimeJson<'_> {
    IpcSmokeRuntimeJson {
        streamer_bin: report.streamer_bin.display().to_string(),
        tck_pid: report.tck_pid,
        streamer_pid: report.streamer_pid,
        planted_bug_silent_drop_child_pid: report.planted_bug.silent_drop_child_pid,
        planted_bug_echo_leak_child_pid: report.planted_bug.echo_leak_child_pid,
        streamer_stderr: &report.streamer_stderr,
    }
}

fn verification_cell(row: &MatrixRowResult) -> String {
    let planned_count = row.spec.planned_tools.len();
    match row.verification {
        VerificationStatus::NotRun => "NOT_RUN".to_owned(),
        VerificationStatus::Complete => format!("COMPLETE ({planned_count}/{planned_count})"),
        VerificationStatus::Partial => {
            let ran: Vec<&str> = row
                .spec
                .planned_tools
                .iter()
                .filter(|tool| !row.unrun_planned_tools.contains(tool))
                .map(|tool| tool.as_str())
                .collect();
            let unrun: Vec<&str> = row
                .unrun_planned_tools
                .iter()
                .map(|tool| tool.as_str())
                .collect();
            let ran_summary = if ran.is_empty() {
                "none of planned".to_owned()
            } else {
                ran.join(", ")
            };
            format!(
                "PARTIAL ({}/{}: {ran_summary}; not run: {})",
                ran.len(),
                planned_count,
                unrun.join(", ")
            )
        }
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
        copy_count_source: "probe_declared",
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
        unrun_planned_tools: row.unrun_planned_tools.iter().map(|t| t.as_str()).collect(),
        compatibility: row.status.label(),
        verification: row.verification.label(),
        status: row.status.label(),
        detail: status_detail(&row.status),
    }
}

fn status_detail(status: &RowStatus) -> String {
    match status {
        RowStatus::Pass {
            verified_subcases,
            max_declared_hop_copies,
            total_observed_deliveries,
            total_observed_bytes,
            verified_fault_hooks,
            ..
        } => format!(
            "{verified_subcases} subcase(s) + {verified_fault_hooks} fault break-test(s) passed; observed_deliveries={total_observed_deliveries}, observed_bytes={total_observed_bytes}, max_probe_declared_copies_per_hop={max_declared_hop_copies}"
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
    use crate::evaluator::{ProbeAdapter, UnwiredAdapter};
    use crate::ipc_smoke::{IPC_SMOKE_SCOPE, PlantedBugReceipt, StreamerTelemetry};
    use crate::model::{
        AbortScrubEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind,
        HopCopyCount, MatrixRowSpec, ProbeEvidence, ProbeOutcome, SubcaseKind, SubcaseObservation,
        VerificationTool,
    };
    use std::path::PathBuf;

    fn sample_ipc_report(
        bin: &str,
        tck_pid: u32,
        streamer_pid: u32,
        silent_pid: u32,
        echo_pid: u32,
        stderr: &str,
    ) -> IpcSmokeReport {
        IpcSmokeReport {
            scope: IPC_SMOKE_SCOPE,
            streamer_bin: PathBuf::from(bin),
            streamer_bin_sha256: "0".repeat(64),
            tck_pid,
            streamer_pid,
            tck_revision: "abc1234".to_owned(),
            streamer_revision: "def5678".to_owned(),
            disallowed_egress_bytes: 0,
            delivered_frames: 1,
            wire_bytes: 96,
            metadata_bytes: 16,
            payload_bytes: 48,
            byte_equal: true,
            telemetry: StreamerTelemetry {
                forwarded: 1,
                refused: 1,
            },
            planted_bug: PlantedBugReceipt {
                silent_drop_child_pid: silent_pid,
                silent_drop_error: "missing delivery: expected 1 frame (96 wire bytes), observed 0 frames (0 raw bytes)".to_owned(),
                echo_leak_child_pid: echo_pid,
                echo_leak_error: "disallowed-encoding frame leaked 83 bytes on egress (expected 0)".to_owned(),
            },
            streamer_stderr: stderr.to_owned(),
        }
    }

    struct SplitDemoAdapter;

    impl ProbeAdapter for SplitDemoAdapter {
        fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
            match spec.id {
                // M01: PASS + COMPLETE (all planned tools executed)
                "M01" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: vec![SubcaseObservation {
                        subcase_id: "iceoryx2_native_plain".to_owned(),
                        observed_sent: 1,
                        expected_payload_bytes: b"m01-native".to_vec(),
                        deliveries: vec![DeliveryObservation {
                            recipient_id: "sub-1".to_owned(),
                            observed_payload_bytes: b"m01-native".to_vec(),
                        }],
                        declared_hop_copies: vec![HopCopyCount {
                            hop_id: "shm-direct".to_owned(),
                            declared_copies: 0,
                        }],
                        observed_egress_bytes: 10,
                        observed_refusal_cause: None,
                        replay_window: None,
                        black_channel_frames: None,
                    }],
                    planted_fault_checks: spec
                        .required_faults
                        .iter()
                        .map(|req| FaultCheckEvidence {
                            fault: req.fault,
                            injected_events: 1,
                            observed_deliveries: 0,
                            observed_egress_bytes: 0,
                            observed_refusal_cause: Some(req.expected_refusal_cause),
                            abort_scrub: None,
                            detail: "rejected".to_owned(),
                        })
                        .collect(),
                    executed_tools: spec.planned_tools.to_vec(),
                }),
                // M02: FAIL + NOT_RUN (empty executed_tools)
                "M02" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: Vec::new(),
                    planted_fault_checks: Vec::new(),
                    executed_tools: Vec::new(),
                }),
                // M03: PASS + PARTIAL (only 2-Proc executed)
                "M03" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: spec
                        .required_subcases
                        .iter()
                        .map(|sub| {
                            let SubcaseKind::PositiveDelivery {
                                required_copy_hops, ..
                            } = sub.kind
                            else {
                                unreachable!()
                            };
                            SubcaseObservation {
                                subcase_id: sub.id.to_owned(),
                                observed_sent: 1,
                                expected_payload_bytes: b"m03-proto".to_vec(),
                                deliveries: vec![DeliveryObservation {
                                    recipient_id: "sub-1".to_owned(),
                                    observed_payload_bytes: b"m03-proto".to_vec(),
                                }],
                                declared_hop_copies: (1..=required_copy_hops)
                                    .map(|i| HopCopyCount {
                                        hop_id: format!("shm-hop-{i}"),
                                        declared_copies: 1,
                                    })
                                    .collect(),
                                observed_egress_bytes: 9,
                                observed_refusal_cause: None,
                                replay_window: None,
                                black_channel_frames: None,
                            }
                        })
                        .collect(),
                    planted_fault_checks: spec
                        .required_faults
                        .iter()
                        .map(|req| FaultCheckEvidence {
                            fault: req.fault,
                            injected_events: 1,
                            observed_deliveries: 0,
                            observed_egress_bytes: 0,
                            observed_refusal_cause: Some(req.expected_refusal_cause),
                            abort_scrub: (req.fault == FaultInjectionKind::CodecAbortAfterReserve)
                                .then(|| AbortScrubEvidence {
                                    slot_bytes_readback: vec![0_u8; 32],
                                    sender_counter_before: 10,
                                    sender_counter_after: 11,
                                }),
                            detail: "scrubbed".to_owned(),
                        })
                        .collect(),
                    executed_tools: vec![VerificationTool::TwoProc],
                }),
                _ => ProbeOutcome::NotRun {
                    reason: spec.unwired_not_run_reason.to_owned(),
                },
            }
        }
    }

    #[test]
    fn unwired_markdown_and_json_boards_separate_planned_from_executed_tools_and_drop_iceoryx2_qm()
    {
        let board = CapabilityBoard::evaluate(&UnwiredAdapter);
        let md = board.render_markdown();
        assert!(md.contains(STANDING_DISCLOSURES));
        assert!(md.contains(
            "Compatibility: **0/16 PASS** (0 FAIL, 16 NOT_RUN) · Verification: **0/16 COMPLETE** (0 PARTIAL, 16 NOT_RUN)"
        ));
        assert!(md.contains("| Copy Assertion (Probe-Declared) |"));
        assert!(md.contains(
            "| Planned Tools | Executed Tools | Compatibility | Verification | Detail |"
        ));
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
        assert_eq!(parsed["summary"]["verification_complete"], 0);
        assert_eq!(parsed["summary"]["verification_partial"], 0);
        assert_eq!(parsed["summary"]["verification_not_run"], 16);

        let rows = parsed["rows"].as_array().expect("rows array");
        assert_eq!(rows.len(), 16);
        for row in rows {
            assert_eq!(row["compatibility"], "NOT_RUN");
            assert_eq!(row["verification"], "NOT_RUN");
            assert_eq!(row["status"], "NOT_RUN");
            assert_eq!(row["copy_count_source"], "probe_declared");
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
            let unrun = row["unrun_planned_tools"]
                .as_array()
                .expect("unrun_planned_tools array");
            assert!(!planned.is_empty());
            assert_eq!(unrun, planned);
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
    fn split_status_renders_partial_vs_complete_verification_and_probe_declared_copy_detail() {
        let board = CapabilityBoard::evaluate(&SplitDemoAdapter);
        let md = board.render_markdown();
        assert!(!md.contains('!'));
        assert!(md.contains(
            "Compatibility: **2/16 PASS** (1 FAIL, 13 NOT_RUN) · Verification: **1/16 COMPLETE** (1 PARTIAL, 14 NOT_RUN)"
        ));
        assert!(md.contains("| PASS | COMPLETE (6/6) |"));
        assert!(md.contains(
            "| PASS | PARTIAL (1/6: 2-Proc; not run: StaticVectors, Miri, Kani, Aeneas, ELF-QEMU) |"
        ));
        assert!(md.contains("max_probe_declared_copies_per_hop=1"));
        assert!(md.contains("max_probe_declared_copies_per_hop=0"));

        let json_text = board.render_json();
        assert!(!json_text.contains('!'));
        let doc: serde_json::Value =
            serde_json::from_str(&json_text).expect("rendered split JSON must parse");
        assert_eq!(doc["summary"]["pass"], 2);
        assert_eq!(doc["summary"]["fail"], 1);
        assert_eq!(doc["summary"]["not_run"], 13);
        assert_eq!(doc["summary"]["verification_complete"], 1);
        assert_eq!(doc["summary"]["verification_partial"], 1);
        assert_eq!(doc["summary"]["verification_not_run"], 14);

        let m01 = &doc["rows"][0];
        assert_eq!(m01["compatibility"], "PASS");
        assert_eq!(m01["verification"], "COMPLETE");
        assert_eq!(m01["status"], "PASS");
        assert!(m01["unrun_planned_tools"].as_array().unwrap().is_empty());

        let m02 = &doc["rows"][1];
        assert_eq!(m02["compatibility"], "FAIL");
        assert_eq!(m02["verification"], "NOT_RUN");
        assert_eq!(m02["status"], "FAIL");

        let m03 = &doc["rows"][2];
        assert_eq!(m03["compatibility"], "PASS");
        assert_eq!(m03["verification"], "PARTIAL");
        assert_eq!(m03["status"], "PASS");
        assert_eq!(
            m03["unrun_planned_tools"],
            serde_json::json!(["StaticVectors", "Miri", "Kani", "Aeneas", "ELF-QEMU"])
        );
    }

    #[test]
    fn ipc_smoke_markdown_and_json_separate_volatile_runtime_from_deterministic_canonical_fields() {
        let board = CapabilityBoard::evaluate(&SplitDemoAdapter);
        let report_a = sample_ipc_report(
            "/tmp/host-a/up-streamer",
            100,
            200,
            201,
            202,
            "run-a: forwarded=1 refused=1",
        );
        let report_b = sample_ipc_report(
            "/opt/host-b/up-streamer",
            9100,
            9200,
            9201,
            9202,
            "run-b: forwarded=1 refused=1",
        );

        let md = board.render_with_ipc_smoke(BoardFormat::Markdown, Some(&report_a));
        assert!(md.contains(
            "Compatibility `2/16 PASS`, `1 FAIL`, `13 NOT_RUN`; Verification `1/16 COMPLETE`, `1 PARTIAL`, `14 NOT_RUN`"
        ));
        assert!(!md.contains('!'));

        let json_a_str = board.render_with_ipc_smoke(BoardFormat::Json, Some(&report_a));
        let json_b_str = board.render_with_ipc_smoke(BoardFormat::Json, Some(&report_b));
        let doc_a: serde_json::Value = serde_json::from_str(&json_a_str).expect("parse json_a");
        let doc_b: serde_json::Value = serde_json::from_str(&json_b_str).expect("parse json_b");

        // Canonical board + ipc_smoke JSON must be byte-identical across volatile runtime changes.
        assert_eq!(doc_a["standing_disclosures"], doc_b["standing_disclosures"]);
        assert_eq!(doc_a["summary"], doc_b["summary"]);
        assert_eq!(doc_a["rows"], doc_b["rows"]);
        assert_eq!(doc_a["ipc_smoke"], doc_b["ipc_smoke"]);

        // Volatile fields must live exclusively in ipc_smoke_runtime.
        for volatile_key in [
            "tck_pid",
            "streamer_pid",
            "planted_bug_silent_drop_child_pid",
            "planted_bug_echo_leak_child_pid",
            "streamer_stderr",
            "streamer_bin",
        ] {
            assert!(
                doc_a["ipc_smoke"].get(volatile_key).is_none(),
                "volatile key '{volatile_key}' must not appear in deterministic ipc_smoke block"
            );
            assert!(
                doc_a["ipc_smoke_runtime"].get(volatile_key).is_some(),
                "volatile key '{volatile_key}' must be preserved in ipc_smoke_runtime"
            );
        }
        assert_ne!(doc_a["ipc_smoke_runtime"], doc_b["ipc_smoke_runtime"]);

        // Standalone --ipc-smoke --json follows the exact same deterministic/runtime split.
        let only_a: serde_json::Value =
            serde_json::from_str(&render_ipc_smoke_only(&report_a, BoardFormat::Json))
                .expect("parse standalone json_a");
        let only_b: serde_json::Value =
            serde_json::from_str(&render_ipc_smoke_only(&report_b, BoardFormat::Json))
                .expect("parse standalone json_b");
        assert_eq!(only_a["ipc_smoke"], only_b["ipc_smoke"]);
        assert_ne!(only_a["ipc_smoke_runtime"], only_b["ipc_smoke_runtime"]);
    }
}
