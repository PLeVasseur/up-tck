// SPDX-License-Identifier: Apache-2.0

//! Markdown and deterministic `serde_json` renderers for the separated
//! **Compatibility**, **Capability Conformance**, and **Verification** board.
//!
//! All totals are computed dynamically from evaluated results. Owned,
//! byte-loan, and typed QM capabilities render `NOT_IMPLEMENTED`. Pass and
//! allocation metrics are explicitly labeled as API-level wrapper counts and
//! Rust `GlobalAlloc` counts, never hardware `memcpy` counts.

use std::fmt::Write as _;

use serde::Serialize;

use crate::evaluator::CapabilityBoard;
use crate::model::{
    ApiPassExpectation, CapabilityConformanceRow, MatrixRowResult, RowStatus,
    STANDING_DISCLOSURE_ITEMS, STANDING_DISCLOSURES, VerificationStatus,
};
use crate::scenario::ScenarioConfig;

const INSTRUMENTATION_SCOPE: &str = "api_level_passes_and_rust_global_alloc";

/// Output format for the `up-tck-matrix` CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardFormat {
    /// Human-readable GitHub-flavored Markdown tables.
    Markdown,
    /// Deterministic RFC 8259 JSON payload.
    Json,
}

#[derive(Serialize)]
struct CompatibilitySummaryJson {
    pass: usize,
    fail: usize,
    not_run: usize,
    total: usize,
}

#[derive(Serialize)]
struct CapabilitySummaryJson {
    pass: usize,
    fail: usize,
    not_run: usize,
    not_implemented: usize,
    total: usize,
}

#[derive(Serialize)]
struct VerificationSummaryJson {
    complete: usize,
    partial: usize,
    not_run: usize,
    total: usize,
}

#[derive(Serialize)]
struct BoardSummaryJson {
    compatibility: CompatibilitySummaryJson,
    capability_conformance: CapabilitySummaryJson,
    verification: VerificationSummaryJson,
}

#[derive(Serialize)]
struct CompatibilityRowJson<'a> {
    id: &'a str,
    category: &'a str,
    path: &'a str,
    wire_and_safety_mode: &'a str,
    api_pass_rule: &'a str,
    instrumentation_scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_copy_out_calls: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_copy_out_calls: Option<u32>,
    api_pass_expectation: &'a str,
    required_subcases: Vec<&'a str>,
    required_faults: Vec<&'a str>,
    planted_fault_expectation: &'a str,
    compatibility: &'a str,
    detail: String,
}

#[derive(Serialize)]
struct CapabilityConformanceRowJson<'a> {
    id: &'a str,
    capability: &'a str,
    contract: &'a str,
    implementors: &'a str,
    status: &'a str,
    detail: &'a str,
}

#[derive(Serialize)]
struct VerificationRowJson<'a> {
    id: &'a str,
    planned_tools: Vec<&'a str>,
    executed_tools: Vec<&'a str>,
    unrun_planned_tools: Vec<&'a str>,
    verification: &'a str,
}

#[derive(Serialize)]
struct BoardJson<'a> {
    standing_disclosures: &'static [&'static str; 5],
    instrumentation_scope: &'static str,
    summary: BoardSummaryJson,
    compatibility_rows: Vec<CompatibilityRowJson<'a>>,
    capability_conformance: Vec<CapabilityConformanceRowJson<'a>>,
    verification_rows: Vec<VerificationRowJson<'a>>,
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
    instrumentation_scope: &'static str,
    scenario: ScenarioMetaJson<'a>,
    compatibility_row: CompatibilityRowJson<'a>,
    verification_row: VerificationRowJson<'a>,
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

    /// Renders a Markdown board separating Compatibility, Capability
    /// Conformance, and Verification with all five standing disclosures verbatim.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let summary = self.summary();
        let mut out = String::new();
        let _ = writeln!(out, "> {STANDING_DISCLOSURES}");
        let _ = writeln!(out);
        let _ = writeln!(out, "# up-tck 2x2x2 + Streamer Board");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- **Compatibility:** **{}/{} PASS** ({} FAIL, {} NOT_RUN)",
            summary.pass, summary.total, summary.fail, summary.not_run
        );
        let _ = writeln!(
            out,
            "- **Capability Conformance:** **{}/{} PASS** ({} FAIL, {} NOT_RUN, {} NOT_IMPLEMENTED)",
            summary.capabilities.pass,
            summary.capabilities.total,
            summary.capabilities.fail,
            summary.capabilities.not_run,
            summary.capabilities.not_implemented,
        );
        let _ = writeln!(
            out,
            "- **Verification:** **{}/{} COMPLETE** ({} PARTIAL, {} NOT_RUN)",
            summary.verification_complete,
            summary.total,
            summary.verification_partial,
            summary.verification_not_run,
        );
        let _ = writeln!(
            out,
            "- **Instrumentation Scope:** API-level wrapper pass counts (`Tx::slot_mut`, `Rx::payload`, `Rx::copy_payload_into`), `Held` pointer identity, and Rust `GlobalAlloc` counts (not raw hardware `memcpy` counts)."
        );

        let _ = writeln!(out);
        let _ = writeln!(out, "## Compatibility (M01..M16)");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Row | Path | Wire + Safety Mode | Measured API-Level Passes & Alloc | Planted-Fault Break-Test | Compatibility | Detail |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|");
        for row in &self.rows {
            write_compatibility_markdown_row(&mut out, row);
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Capability Conformance");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| ID | Capability | SDK Contract | Shipping Implementors | Status | Detail |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|");
        for cap in &self.capabilities {
            write_capability_markdown_row(&mut out, cap);
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Verification (M01..M16)");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Row | Planned Tools | Executed Tools | Verification |"
        );
        let _ = writeln!(out, "|---|---|---|---|");
        for row in &self.rows {
            write_verification_markdown_row(&mut out, row);
        }

        out
    }

    /// Renders a deterministic RFC 8259 JSON board via `serde_json`.
    #[must_use]
    pub fn render_json(&self) -> String {
        let summary = self.summary();
        let payload = BoardJson {
            standing_disclosures: &STANDING_DISCLOSURE_ITEMS,
            instrumentation_scope: INSTRUMENTATION_SCOPE,
            summary: BoardSummaryJson {
                compatibility: CompatibilitySummaryJson {
                    pass: summary.pass,
                    fail: summary.fail,
                    not_run: summary.not_run,
                    total: summary.total,
                },
                capability_conformance: CapabilitySummaryJson {
                    pass: summary.capabilities.pass,
                    fail: summary.capabilities.fail,
                    not_run: summary.capabilities.not_run,
                    not_implemented: summary.capabilities.not_implemented,
                    total: summary.capabilities.total,
                },
                verification: VerificationSummaryJson {
                    complete: summary.verification_complete,
                    partial: summary.verification_partial,
                    not_run: summary.verification_not_run,
                    total: summary.total,
                },
            },
            compatibility_rows: self.rows.iter().map(compatibility_row_to_json).collect(),
            capability_conformance: self
                .capabilities
                .iter()
                .map(capability_row_to_json)
                .collect(),
            verification_rows: self.rows.iter().map(verification_row_to_json).collect(),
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
            let _ = writeln!(out, "## Compatibility");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "| Row | Path | Wire + Safety Mode | Measured API-Level Passes & Alloc | Planted-Fault Break-Test | Compatibility | Detail |"
            );
            let _ = writeln!(out, "|---|---|---|---|---|---|---|");
            write_compatibility_markdown_row(&mut out, row);
            let _ = writeln!(out);
            let _ = writeln!(out, "## Verification");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "| Row | Planned Tools | Executed Tools | Verification |"
            );
            let _ = writeln!(out, "|---|---|---|---|");
            write_verification_markdown_row(&mut out, row);
            out
        }
        BoardFormat::Json => {
            let payload = ScenarioResultJson {
                standing_disclosures: &STANDING_DISCLOSURE_ITEMS,
                instrumentation_scope: INSTRUMENTATION_SCOPE,
                scenario: ScenarioMetaJson {
                    name: &scenario.name,
                    row_id: &scenario.row_id,
                    topology: scenario.topology.as_str(),
                    wire: scenario.wire.as_str(),
                    verify_outer_metadata_equality: scenario.verify_outer_metadata_equality,
                },
                compatibility_row: compatibility_row_to_json(row),
                verification_row: verification_row_to_json(row),
            };
            let mut rendered =
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
            rendered.push('\n');
            rendered
        }
    }
}

fn write_compatibility_markdown_row(out: &mut String, row: &MatrixRowResult) {
    let detail = status_detail(&row.status);
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} | {} |",
        row.spec.id,
        escape_md_cell(row.spec.path),
        escape_md_cell(row.spec.wire_and_safety_mode),
        escape_md_cell(row.spec.api_pass_summary),
        escape_md_cell(row.spec.planted_fault_summary),
        row.status.label(),
        escape_md_cell(&detail),
    );
}

fn write_capability_markdown_row(out: &mut String, cap: &CapabilityConformanceRow) {
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} |",
        cap.id,
        escape_md_cell(cap.capability),
        escape_md_cell(cap.contract),
        escape_md_cell(cap.implementors),
        cap.status.label(),
        escape_md_cell(&cap.detail),
    );
}

fn write_verification_markdown_row(out: &mut String, row: &MatrixRowResult) {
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
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} |",
        row.spec.id,
        escape_md_cell(&planned.join(", ")),
        escape_md_cell(&executed_cell),
        escape_md_cell(&verification),
    );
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

fn compatibility_row_to_json(row: &MatrixRowResult) -> CompatibilityRowJson<'_> {
    let (max_copy_out_calls, expected_copy_out_calls) = match row.spec.api_pass_expectation {
        ApiPassExpectation::MaxCopyOut { max_copy_out_calls } => (Some(max_copy_out_calls), None),
        ApiPassExpectation::SourceAccessToHeld {
            expected_copy_out_calls,
        } => (None, Some(expected_copy_out_calls)),
        ApiPassExpectation::ZeroCopyHeld
        | ApiPassExpectation::SingleWriteBoundedSlot
        | ApiPassExpectation::ZeroEgressBytes => (Some(0), None),
        ApiPassExpectation::ZeroDelivery => (None, None),
    };
    CompatibilityRowJson {
        id: row.spec.id,
        category: row.spec.category.as_str(),
        path: row.spec.path,
        wire_and_safety_mode: row.spec.wire_and_safety_mode,
        api_pass_rule: row.spec.api_pass_expectation.rule_kind(),
        instrumentation_scope: INSTRUMENTATION_SCOPE,
        max_copy_out_calls,
        expected_copy_out_calls,
        api_pass_expectation: row.spec.api_pass_summary,
        required_subcases: row.spec.required_subcases.iter().map(|s| s.id).collect(),
        required_faults: row
            .spec
            .required_faults
            .iter()
            .map(|f| f.fault.as_str())
            .collect(),
        planted_fault_expectation: row.spec.planted_fault_summary,
        compatibility: row.status.label(),
        detail: status_detail(&row.status),
    }
}

fn capability_row_to_json(cap: &CapabilityConformanceRow) -> CapabilityConformanceRowJson<'_> {
    CapabilityConformanceRowJson {
        id: cap.id,
        capability: cap.capability,
        contract: cap.contract,
        implementors: cap.implementors,
        status: cap.status.label(),
        detail: &cap.detail,
    }
}

fn verification_row_to_json(row: &MatrixRowResult) -> VerificationRowJson<'_> {
    VerificationRowJson {
        id: row.spec.id,
        planned_tools: row.spec.planned_tools.iter().map(|t| t.as_str()).collect(),
        executed_tools: row
            .status
            .executed_tools()
            .iter()
            .map(|t| t.as_str())
            .collect(),
        unrun_planned_tools: row.unrun_planned_tools.iter().map(|t| t.as_str()).collect(),
        verification: row.verification.label(),
    }
}

fn status_detail(status: &RowStatus) -> String {
    match status {
        RowStatus::Pass {
            verified_subcases,
            max_hot_alloc_calls,
            total_tx_slot_writes,
            total_rx_payload_borrows,
            total_rx_copy_out_calls,
            held_pointer_identities_verified,
            total_observed_deliveries,
            total_observed_bytes,
            verified_fault_hooks,
            ..
        } => format!(
            "{verified_subcases} subcase(s) + {verified_fault_hooks} fault break-test(s) passed; deliveries={total_observed_deliveries}, bytes={total_observed_bytes}, api_tx_slot_writes={total_tx_slot_writes}, api_rx_payload_borrows={total_rx_payload_borrows}, api_rx_copy_out_calls={total_rx_copy_out_calls}, held_ptr_identities={held_pointer_identities_verified}, max_hot_global_alloc_calls={max_hot_alloc_calls}"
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
    use crate::instrumentation::PointerIdentityObservation;
    use crate::model::{
        AbortScrubEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind,
        HopInstrumentation, MatrixRowSpec, ProbeEvidence, ProbeOutcome, SubcaseKind,
        SubcaseObservation, SubcaseProtection, TraitOp, TraitPathRefusalEvidence,
        TraitRefusalOutcome, VerificationTool,
    };
    use crate::wires::e2e::PROTOBUF_E2E_PROFILE1_ENCODING;
    use crate::wires::native::{NATIVE_PLAIN_ENCODING, NATIVE_VALUE_SIZE};
    use crate::wires::protobuf::PROTOBUF_ENCODING;
    use up_core::frame::LoanAccessClass;

    struct SplitDemoAdapter;

    impl ProbeAdapter for SplitDemoAdapter {
        fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
            match spec.id {
                "M01" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: vec![SubcaseObservation {
                        subcase_id: "iceoryx2_native_plain".to_owned(),
                        observed_sent: 1,
                        expected_payload_bytes: vec![0xA5_u8; NATIVE_VALUE_SIZE],
                        deliveries: vec![DeliveryObservation {
                            recipient_id: "sub-1".to_owned(),
                            observed_payload_bytes: vec![0xA5_u8; NATIVE_VALUE_SIZE],
                        }],
                        hop_instrumentation: vec![HopInstrumentation {
                            hop_id: "shm-direct".to_owned(),
                            sender_origin: 1,
                            receiver_origin: 2,
                            tx_prepare_calls: 1,
                            tx_reserve_calls: 1,
                            tx_slot_mut_calls: 1,
                            tx_commit_calls: 1,
                            tx_abort_calls: 0,
                            rx_prepare_calls: 1,
                            rx_poll_hits: 1,
                            rx_payload_borrow_calls: 1,
                            rx_copy_payload_into_calls: 0,
                            rx_held_evidence_calls: 1,
                            rx_source_access_evidence_calls: 0,
                            rx_release_calls: 1,
                            tx_hot_alloc_calls: 0,
                            rx_hot_alloc_calls: 0,
                            tx_cold_alloc_calls: 41,
                            rx_cold_alloc_calls: 8,
                            held_pointer_identity: Some(PointerIdentityObservation {
                                borrowed_ptr_addr: 0x1000,
                                evidence_payload_base: 0x1000,
                                evidence_payload_align: 8,
                                evidence_extent: u32::try_from(NATIVE_VALUE_SIZE).unwrap(),
                                observed_len: NATIVE_VALUE_SIZE,
                                evidence_initialized_len: u32::try_from(NATIVE_VALUE_SIZE).unwrap(),
                            }),
                        }],
                        frame_observations: Vec::new(),
                        qm_restart: None,
                        observed_egress_bytes: NATIVE_VALUE_SIZE,
                        observed_encoding_id: Some(NATIVE_PLAIN_ENCODING.0),
                        expected_data_id: None,
                        observed_data_id: None,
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
                            trait_path_refusal: (req.fault == FaultInjectionKind::TraitPathRefusal)
                                .then_some(TraitPathRefusalEvidence {
                                    inherent_ready_probes: 1,
                                    failed_op: TraitOp::Poll,
                                    outcome: TraitRefusalOutcome::PollReturnedError,
                                    poll_calls: 1,
                                    poll_hits: 0,
                                    expected_refusal_status_code: 14,
                                    refused_status_code: 14,
                                    requested_ingress_access_class: Some(LoanAccessClass::Held),
                                }),
                            replay_window: None,
                            replay_restart: None,
                            wrong_data_id: None,
                            cancel_recovery: None,
                            key_mutation: None,
                            bit_flip: None,
                            pre_fault_e2e: None,
                            mid_copy_source_mutation: None,
                            detail: "rejected".to_owned(),
                        })
                        .collect(),
                    executed_tools: spec.planned_tools.to_vec(),
                }),
                "M02" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: Vec::new(),
                    planted_fault_checks: Vec::new(),
                    executed_tools: Vec::new(),
                }),
                "M03" => ProbeOutcome::Executed(ProbeEvidence {
                    subcases: spec
                        .required_subcases
                        .iter()
                        .map(|sub| {
                            let SubcaseKind::PositiveDelivery {
                                protection,
                                expected_encoding_id,
                                required_hops,
                                ..
                            } = sub.kind
                            else {
                                unreachable!()
                            };
                            let wire_len = 9 + protection.envelope_overhead_bytes();
                            let enc = expected_encoding_id.unwrap_or(match protection {
                                SubcaseProtection::Plain => PROTOBUF_ENCODING.0,
                                SubcaseProtection::E2eProfile1 => PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            });
                            let data_id = match protection {
                                SubcaseProtection::Plain => None,
                                SubcaseProtection::E2eProfile1 => Some(0x1234_5678),
                            };
                            SubcaseObservation {
                                subcase_id: sub.id.to_owned(),
                                observed_sent: 1,
                                expected_payload_bytes: b"m03-proto".to_vec(),
                                deliveries: vec![DeliveryObservation {
                                    recipient_id: "sub-1".to_owned(),
                                    observed_payload_bytes: b"m03-proto".to_vec(),
                                }],
                                hop_instrumentation: (1..=required_hops)
                                    .map(|i| HopInstrumentation {
                                        hop_id: format!("shm-hop-{i}"),
                                        sender_origin: 1,
                                        receiver_origin: 2,
                                        tx_prepare_calls: 1,
                                        tx_reserve_calls: 1,
                                        tx_slot_mut_calls: 1,
                                        tx_commit_calls: 1,
                                        tx_abort_calls: 0,
                                        rx_prepare_calls: 1,
                                        rx_poll_hits: 1,
                                        rx_payload_borrow_calls: 1,
                                        rx_copy_payload_into_calls: 0,
                                        rx_held_evidence_calls: 1,
                                        rx_source_access_evidence_calls: 0,
                                        rx_release_calls: 1,
                                        tx_hot_alloc_calls: 0,
                                        rx_hot_alloc_calls: 0,
                                        tx_cold_alloc_calls: 41,
                                        rx_cold_alloc_calls: 8,
                                        held_pointer_identity: Some(PointerIdentityObservation {
                                            borrowed_ptr_addr: 0x2000,
                                            evidence_payload_base: 0x2000,
                                            evidence_payload_align: 8,
                                            evidence_extent: u32::try_from(wire_len).unwrap(),
                                            observed_len: wire_len,
                                            evidence_initialized_len: u32::try_from(wire_len)
                                                .unwrap(),
                                        }),
                                    })
                                    .collect(),
                                frame_observations: Vec::new(),
                                qm_restart: None,
                                observed_egress_bytes: 9,
                                observed_encoding_id: Some(enc),
                                expected_data_id: data_id,
                                observed_data_id: data_id,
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
                            trait_path_refusal: (req.fault == FaultInjectionKind::TraitPathRefusal)
                                .then_some(TraitPathRefusalEvidence {
                                    inherent_ready_probes: 1,
                                    failed_op: TraitOp::Poll,
                                    outcome: TraitRefusalOutcome::PollReturnedError,
                                    poll_calls: 1,
                                    poll_hits: 0,
                                    expected_refusal_status_code: 14,
                                    refused_status_code: 14,
                                    requested_ingress_access_class: Some(LoanAccessClass::Held),
                                }),
                            replay_window: None,
                            replay_restart: None,
                            wrong_data_id: None,
                            cancel_recovery: None,
                            key_mutation: None,
                            bit_flip: None,
                            pre_fault_e2e: None,
                            mid_copy_source_mutation: None,
                            detail: "rejected".to_owned(),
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
    fn unwired_board_separates_compatibility_capability_and_verification_with_not_implemented_qm_rows()
     {
        let board = CapabilityBoard::evaluate(&UnwiredAdapter);
        let md = board.render_markdown();
        assert!(md.contains(STANDING_DISCLOSURES));
        assert!(md.contains("- **Compatibility:** **0/16 PASS** (0 FAIL, 16 NOT_RUN)"));
        assert!(md.contains(
            "- **Capability Conformance:** **0/10 PASS** (0 FAIL, 7 NOT_RUN, 3 NOT_IMPLEMENTED)"
        ));
        assert!(md.contains("- **Verification:** **0/16 COMPLETE** (0 PARTIAL, 16 NOT_RUN)"));
        assert!(md.contains("## Compatibility (M01..M16)"));
        assert!(md.contains("## Capability Conformance"));
        assert!(md.contains("## Verification (M01..M16)"));
        assert!(md.contains("QM Owned Transport"));
        assert!(md.contains("QM Byte-Loan Transport"));
        assert!(md.contains("QM Typed Zero-Copy Transport"));
        assert_eq!(md.matches("| NOT_IMPLEMENTED |").count(), 3);
        assert!(!md.contains("probe_declared"));
        assert!(!md.contains("Oracle"));
        assert!(!md.contains("iceoryx2(QM)"));
        assert!(!md.contains('!'));

        let json_text = board.render_json();
        assert!(!json_text.contains('!'));
        let parsed: serde_json::Value =
            serde_json::from_str(&json_text).expect("rendered JSON must parse cleanly");
        assert_eq!(parsed["instrumentation_scope"], INSTRUMENTATION_SCOPE);
        assert_eq!(parsed["summary"]["compatibility"]["pass"], 0);
        assert_eq!(parsed["summary"]["compatibility"]["not_run"], 16);
        assert_eq!(
            parsed["summary"]["capability_conformance"]["not_implemented"],
            3
        );
        assert_eq!(parsed["summary"]["verification"]["not_run"], 16);

        let caps = parsed["capability_conformance"].as_array().expect("caps");
        assert_eq!(caps.len(), 10);
        assert_eq!(caps[5]["status"], "NOT_IMPLEMENTED");
        assert_eq!(caps[6]["status"], "NOT_IMPLEMENTED");
        assert_eq!(caps[7]["status"], "NOT_IMPLEMENTED");
    }

    #[test]
    fn split_status_renders_all_three_sections_and_measured_api_pass_detail() {
        let board = CapabilityBoard::evaluate(&SplitDemoAdapter);
        let md = board.render_markdown();
        assert!(!md.contains('!'));
        assert!(md.contains("- **Compatibility:** **2/16 PASS** (1 FAIL, 13 NOT_RUN)"));
        assert!(md.contains(
            "- **Capability Conformance:** **1/10 PASS** (3 FAIL, 3 NOT_RUN, 3 NOT_IMPLEMENTED)"
        ));
        assert!(md.contains("- **Verification:** **1/16 COMPLETE** (1 PARTIAL, 14 NOT_RUN)"));
        assert!(md.contains("max_hot_global_alloc_calls=0"));
        assert!(md.contains("api_rx_copy_out_calls=0"));
        assert!(md.contains("held_ptr_identities=2"));

        let json_text = board.render_json();
        assert!(!json_text.contains('!'));
        let doc: serde_json::Value =
            serde_json::from_str(&json_text).expect("rendered split JSON must parse");
        assert_eq!(doc["summary"]["compatibility"]["pass"], 2);
        assert_eq!(doc["summary"]["compatibility"]["fail"], 1);
        assert_eq!(doc["summary"]["capability_conformance"]["pass"], 1);
        assert_eq!(doc["summary"]["capability_conformance"]["fail"], 3);
        assert_eq!(
            doc["summary"]["capability_conformance"]["not_implemented"],
            3
        );
        assert_eq!(doc["summary"]["verification"]["complete"], 1);
        assert_eq!(doc["summary"]["verification"]["partial"], 1);
    }
}
