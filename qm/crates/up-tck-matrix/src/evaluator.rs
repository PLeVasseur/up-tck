// SPDX-License-Identifier: Apache-2.0

//! Fail-closed matrix scoring engine derived strictly from observed subcase
//! deliveries, payload equality, recipient fan-out counts, refusal causes,
//! replay state snapshots, Black-Channel boundary frame equality, planted-fault
//! observations (including post-abort SHM slot scrub readback and trait-path
//! refusal), executed-tool guards, and per-hop shipping trait-path +
//! `GlobalAlloc` + pointer-identity instrumentation (zero adapter-supplied pass
//! booleans and zero probe-declared copy counts).

use std::collections::{BTreeMap, BTreeSet};

use up_core::attributes::EncodingClass;
use up_core::frame::LoanAccessClass;
use up_core::wire::WireCodec;
use up_core::{EncodingId, UAttributes, UMessageType, UStatusCode, UUID};
use up_transport_zenoh::build_publish_key_expr;
use up_wire_e2e::{
    AdmitError, DataId, E2eError, E2eProfile1, FrameKind, ReplayRefusal, ReplayRoute, ReplayWindow,
    SequenceStamp, SlotExpectation,
};
use up_wire_protobuf_core::ProtobufAttributesCodec;

use crate::capability::{evaluate_capability_conformance, summarize_capabilities};
use crate::catalog::matrix_catalog;
use crate::model::{
    ApiPassExpectation, BlackChannelFrameEvidence, BoardSummary, CapabilityConformanceRow,
    FailReason, FaultEgressRule, FaultFrameExchangeEvidence, FaultInjectionKind,
    HopInstrumentation, MatrixRowResult, MatrixRowSpec, ObservedReplayRefusal,
    PreFaultE2eFrameEvidence, ProbeEvidence, ProbeOutcome, QmRestartEvidence, RefusalEgressRule,
    ReplayWindowRule, ReplayWindowState, RequiredFaultSpec, RowCategory, RowStatus, SubcaseKind,
    SubcaseObservation, SubcaseProtection, SubcaseSpec, TraitOp, TraitRefusalOutcome,
    VerificationStatus, VerificationTool,
};
use crate::wires::e2e::derive_publish_data_id;
use crate::wires::native::{
    NATIVE_COVERED_BYTES_LEN, NATIVE_COVERED_FLIP_WIRE_OFFSET, NATIVE_COVERED_SPANS,
    NATIVE_E2E_PROFILE1_ENCODING, NATIVE_PROTECTED_OUTER_LEN, build_native_protected_wire,
};
use crate::wires::protobuf::{encode_attributes_wire, verify_unknown_uattributes_suffix};

/// Pluggable probe executor invoked per matrix row.
pub trait ProbeAdapter {
    /// Executes or declines a single matrix row.
    fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome;
}

/// Unwired adapter reporting `NotRun` for every matrix row without spawning probes.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnwiredAdapter;

impl ProbeAdapter for UnwiredAdapter {
    fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
        ProbeOutcome::NotRun {
            reason: spec.unwired_not_run_reason.to_owned(),
        }
    }
}

/// Live matrix adapter dispatching wired rows declaratively through the
/// built-in scenario registry (`scenario::builtin_scenario_for_row` ->
/// `runner::run_scenario`) and honestly reporting `NotRun` for all unwired
/// rows.
#[derive(Debug, Default, Clone, Copy)]
pub struct LiveMatrixAdapter;

impl ProbeAdapter for LiveMatrixAdapter {
    fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
        match crate::scenario::builtin_scenario_for_row(spec.id) {
            Some(Ok(scenario)) => crate::runner::run_scenario(spec, &scenario),
            Some(Err(detail)) => ProbeOutcome::InvalidScenario { detail },
            None => ProbeOutcome::NotRun {
                reason: spec.unwired_not_run_reason.to_owned(),
            },
        }
    }
}

/// Evaluated capability board over all matrix rows and advertised SDK capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityBoard {
    /// Scored compatibility and verification rows in canonical `M01..M16` order.
    pub rows: Vec<MatrixRowResult>,
    /// Separated shipping SDK capability conformance rows (`C01..C08`).
    pub capabilities: Vec<CapabilityConformanceRow>,
}

impl CapabilityBoard {
    /// Runs `adapter` across all `M01..M16` specs and enforces fail-closed scoring.
    #[must_use]
    pub fn evaluate<A: ProbeAdapter>(adapter: &A) -> Self {
        let rows: Vec<MatrixRowResult> = matrix_catalog()
            .into_iter()
            .map(|spec| {
                let outcome = adapter.run_row(&spec);
                evaluate_row(spec, outcome)
            })
            .collect();
        let capabilities = evaluate_capability_conformance(&rows);
        Self { rows, capabilities }
    }

    /// Computes exact compatibility, capability conformance, and verification totals dynamically.
    #[must_use]
    pub fn summary(&self) -> BoardSummary {
        let mut pass = 0usize;
        let mut fail = 0usize;
        let mut not_run = 0usize;
        let mut verification_complete = 0usize;
        let mut verification_partial = 0usize;
        let mut verification_not_run = 0usize;
        for row in &self.rows {
            match row.status {
                RowStatus::Pass { .. } => pass += 1,
                RowStatus::Fail { .. } => fail += 1,
                RowStatus::NotRun { .. } => not_run += 1,
            }
            match row.verification {
                VerificationStatus::Complete => verification_complete += 1,
                VerificationStatus::Partial => verification_partial += 1,
                VerificationStatus::NotRun => verification_not_run += 1,
            }
        }
        BoardSummary {
            pass,
            fail,
            not_run,
            total: self.rows.len(),
            capabilities: summarize_capabilities(&self.capabilities),
            verification_complete,
            verification_partial,
            verification_not_run,
        }
    }
}

/// Derives [`VerificationStatus`] and canonical `unrun_planned_tools` strictly
/// from validated `executed_tools` vs `planned_tools`.
///
/// Any `RowStatus::NotRun` or `RowStatus::Fail` caused by a rejected/malformed
/// `executed_tools` list is reported as [`VerificationStatus::NotRun`] with the
/// full `planned_tools` slice unrun.
#[must_use]
pub fn derive_verification(
    planned_tools: &[VerificationTool],
    status: &RowStatus,
) -> (VerificationStatus, Vec<VerificationTool>) {
    let invalid_or_not_run = match status {
        RowStatus::NotRun { .. } => true,
        RowStatus::Fail { reason, .. } => reason.is_invalid_executed_tools(),
        RowStatus::Pass { .. } => false,
    };
    let executed = status.executed_tools();
    if invalid_or_not_run || executed.is_empty() {
        return (VerificationStatus::NotRun, planned_tools.to_vec());
    }
    let unrun_planned_tools: Vec<VerificationTool> = planned_tools
        .iter()
        .copied()
        .filter(|tool| !executed.contains(tool))
        .collect();
    let verification = if unrun_planned_tools.is_empty() {
        VerificationStatus::Complete
    } else {
        VerificationStatus::Partial
    };
    (verification, unrun_planned_tools)
}

/// Scores a single matrix row strictly fail-closed from observed evidence and
/// real per-hop API-level / `GlobalAlloc` / pointer-identity instrumentation.
#[must_use]
pub fn evaluate_row(spec: MatrixRowSpec, outcome: ProbeOutcome) -> MatrixRowResult {
    let status = match outcome {
        ProbeOutcome::NotRun { reason } => RowStatus::NotRun { reason },
        ProbeOutcome::InvalidScenario { detail } => RowStatus::Fail {
            reason: FailReason::InvalidScenario { detail },
            executed_tools: Vec::new(),
        },
        ProbeOutcome::Executed(ev) => score_evidence(&spec, &ev),
    };
    let (verification, unrun_planned_tools) = derive_verification(spec.planned_tools, &status);
    MatrixRowResult {
        spec,
        status,
        verification,
        unrun_planned_tools,
    }
}

fn validate_executed_tools(
    spec: &MatrixRowSpec,
    executed_tools: &[VerificationTool],
) -> Result<(), FailReason> {
    if executed_tools.is_empty() {
        return Err(FailReason::EmptyExecutedTools);
    }
    let mut seen: BTreeSet<VerificationTool> = BTreeSet::new();
    for &tool in executed_tools {
        if !seen.insert(tool) {
            return Err(FailReason::DuplicateExecutedTool { tool });
        }
        if !spec.planned_tools.contains(&tool) {
            return Err(FailReason::UnexpectedExecutedTool { tool });
        }
    }
    if spec.planned_tools.contains(&VerificationTool::TwoProc)
        && !seen.contains(&VerificationTool::TwoProc)
    {
        return Err(FailReason::MissingRequiredTool {
            tool: VerificationTool::TwoProc,
        });
    }
    Ok(())
}

#[derive(Default)]
struct SubcaseScoreTotals {
    max_hot_alloc_calls: usize,
    tx_slot_writes: u32,
    rx_payload_borrows: u32,
    rx_copy_out_calls: u32,
    held_pointer_identities_verified: usize,
    deliveries: u32,
    bytes: usize,
}

fn score_evidence(spec: &MatrixRowSpec, ev: &ProbeEvidence) -> RowStatus {
    let executed_tools = ev.executed_tools.clone();
    let fail = |reason: FailReason| RowStatus::Fail {
        reason,
        executed_tools: executed_tools.clone(),
    };

    // 1. Validate executed_tools (non-empty, dup-free, subset of planned, TwoProc required).
    if let Err(reason) = validate_executed_tools(spec, &ev.executed_tools) {
        return RowStatus::Fail {
            reason,
            executed_tools: Vec::new(),
        };
    }

    // 2. Validate subcase coverage (no missing, no duplicates, no unexpected IDs).
    let expected_subcases: BTreeMap<&str, SubcaseSpec> =
        spec.required_subcases.iter().map(|s| (s.id, *s)).collect();
    let mut observed_subcases: BTreeMap<&str, &SubcaseObservation> = BTreeMap::new();
    for obs in &ev.subcases {
        if !expected_subcases.contains_key(obs.subcase_id.as_str()) {
            return fail(FailReason::UnexpectedSubcaseRecord {
                subcase_id: obs.subcase_id.clone(),
            });
        }
        if observed_subcases
            .insert(obs.subcase_id.as_str(), obs)
            .is_some()
        {
            return fail(FailReason::DuplicateSubcaseRecord {
                subcase_id: obs.subcase_id.clone(),
            });
        }
    }

    let missing_subcases: Vec<String> = spec
        .required_subcases
        .iter()
        .filter(|req| !observed_subcases.contains_key(req.id))
        .map(|req| req.id.to_owned())
        .collect();
    if !missing_subcases.is_empty() {
        return fail(FailReason::MissingSubcaseCoverage {
            missing: missing_subcases,
        });
    }

    // 3. Score every required subcase strictly from observed counts, payloads,
    //    catalog protection mode and wire encoding/Data-ID, recipients,
    //    refusal causes, replay snapshots, Black-Channel frame equality, and
    //    real per-hop trait-path / GlobalAlloc / pointer-identity
    //    instrumentation.
    let mut totals = SubcaseScoreTotals::default();
    for req in spec.required_subcases {
        let obs = observed_subcases[req.id];
        match score_subcase(spec.id, spec.category, *req, obs) {
            Ok(sub_totals) => {
                totals.max_hot_alloc_calls = totals
                    .max_hot_alloc_calls
                    .max(sub_totals.max_hot_alloc_calls);
                totals.tx_slot_writes = totals
                    .tx_slot_writes
                    .saturating_add(sub_totals.tx_slot_writes);
                totals.rx_payload_borrows = totals
                    .rx_payload_borrows
                    .saturating_add(sub_totals.rx_payload_borrows);
                totals.rx_copy_out_calls = totals
                    .rx_copy_out_calls
                    .saturating_add(sub_totals.rx_copy_out_calls);
                totals.held_pointer_identities_verified = totals
                    .held_pointer_identities_verified
                    .saturating_add(sub_totals.held_pointer_identities_verified);
                totals.deliveries = totals.deliveries.saturating_add(sub_totals.deliveries);
                totals.bytes = totals.bytes.saturating_add(sub_totals.bytes);
            }
            Err(reason) => return fail(reason),
        }
    }

    // 4. Validate planted-fault hook coverage and observed rejections.
    if spec.required_faults.is_empty() || ev.planted_fault_checks.is_empty() {
        return fail(FailReason::MissingFaultHookCoverage {
            missing: spec.required_faults.iter().map(|f| f.fault).collect(),
        });
    }

    let expected_faults: BTreeMap<FaultInjectionKind, RequiredFaultSpec> =
        spec.required_faults.iter().map(|f| (f.fault, *f)).collect();
    let mut seen_faults: BTreeSet<FaultInjectionKind> = BTreeSet::new();
    for check in &ev.planted_fault_checks {
        if !expected_faults.contains_key(&check.fault) {
            return fail(FailReason::UnexpectedFaultHookRecord { fault: check.fault });
        }
        if !seen_faults.insert(check.fault) {
            return fail(FailReason::DuplicateFaultHookRecord { fault: check.fault });
        }
    }

    let missing_faults: Vec<FaultInjectionKind> = spec
        .required_faults
        .iter()
        .filter(|req| !seen_faults.contains(&req.fault))
        .map(|req| req.fault)
        .collect();
    if !missing_faults.is_empty() {
        return fail(FailReason::MissingFaultHookCoverage {
            missing: missing_faults,
        });
    }

    for check in &ev.planted_fault_checks {
        let req = expected_faults[&check.fault];
        if let Err(reason) = score_fault_check(
            spec.id,
            spec.category,
            spec.api_pass_expectation,
            req,
            check,
        ) {
            return fail(reason);
        }
    }

    RowStatus::Pass {
        verified_subcases: spec.required_subcases.len(),
        max_hot_alloc_calls: totals.max_hot_alloc_calls,
        total_tx_slot_writes: totals.tx_slot_writes,
        total_rx_payload_borrows: totals.rx_payload_borrows,
        total_rx_copy_out_calls: totals.rx_copy_out_calls,
        held_pointer_identities_verified: totals.held_pointer_identities_verified,
        total_observed_deliveries: totals.deliveries,
        total_observed_bytes: totals.bytes,
        verified_fault_hooks: ev.planted_fault_checks.len(),
        executed_tools,
    }
}

fn score_fault_check(
    row_id: &str,
    row_category: RowCategory,
    row_expectation: ApiPassExpectation,
    req: RequiredFaultSpec,
    check: &crate::model::FaultCheckEvidence,
) -> Result<(), FailReason> {
    if check.injected_events == 0 {
        return Err(FailReason::FalseGreenDetected {
            fault: check.fault,
            detail: "fault hook was never injected (injected_events == 0)".to_owned(),
        });
    }
    if check.observed_deliveries > 0 {
        return Err(FailReason::FalseGreenDetected {
            fault: check.fault,
            detail: format!(
                "faulted run delivered {} message(s) instead of rejecting ({})",
                check.observed_deliveries, check.detail
            ),
        });
    }
    if req.egress_rule == FaultEgressRule::MustBeZeroEgress && check.observed_egress_bytes > 0 {
        return Err(FailReason::FalseGreenDetected {
            fault: check.fault,
            detail: format!(
                "faulted run emitted {} egress bytes (expected 0; {})",
                check.observed_egress_bytes, check.detail
            ),
        });
    }
    match check.observed_refusal_cause {
        Some(observed) if observed == req.expected_refusal_cause => {}
        Some(observed) => {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong refusal cause observed: expected '{}', observed '{}' ({})",
                    req.expected_refusal_cause.as_str(),
                    observed.as_str(),
                    check.detail
                ),
            });
        }
        None => {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "no refusal cause observed (expected '{}'; {})",
                    req.expected_refusal_cause.as_str(),
                    check.detail
                ),
            });
        }
    }

    if req.fault == FaultInjectionKind::CodecAbortAfterReserve {
        let Some(scrub) = check.abort_scrub.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing abort_scrub readback evidence for CodecAbortAfterReserve ({})",
                    check.detail
                ),
            });
        };
        if scrub.slot_bytes_readback.is_empty() {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "empty slot_bytes_readback in abort_scrub evidence ({})",
                    check.detail
                ),
            });
        }
        if let Some((offset, byte)) = scrub
            .slot_bytes_readback
            .iter()
            .copied()
            .enumerate()
            .find(|&(_, b)| b != 0)
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "aborted slot readback contains nonzero byte 0x{byte:02x} at offset {offset} ({})",
                    check.detail
                ),
            });
        }
        if scrub.sender_counter_before.checked_add(1) != Some(scrub.sender_counter_after) {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "sender counter did not advance by exactly 1 on abort: before={}, after={} ({})",
                    scrub.sender_counter_before, scrub.sender_counter_after, check.detail
                ),
            });
        }
    }

    if req.fault == FaultInjectionKind::TraitPathRefusal {
        let Some(refusal) = check.trait_path_refusal else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing trait_path_refusal evidence proving inherent port readiness while armed Rx::poll refused ({})",
                    check.detail
                ),
            });
        };
        if refusal.inherent_ready_probes == 0 {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal recorded 0 successful inherent readiness probes ({})",
                    check.detail
                ),
            });
        }
        if refusal.failed_op != TraitOp::Poll {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal failed at '{}' instead of 'Rx::poll' ({})",
                    refusal.failed_op.as_str(),
                    check.detail
                ),
            });
        }
        if refusal.outcome != TraitRefusalOutcome::PollReturnedError {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal outcome '{}' is not an armed Rx::poll error ({})",
                    refusal.outcome.as_str(),
                    check.detail
                ),
            });
        }
        if refusal.poll_calls == 0 || refusal.poll_hits != 0 {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal requires poll_calls >= 1 and poll_hits == 0, observed poll_calls={} poll_hits={} ({})",
                    refusal.poll_calls, refusal.poll_hits, check.detail
                ),
            });
        }
        if refusal.expected_refusal_status_code == 0
            || refusal.refused_status_code == 0
            || refusal.refused_status_code != refusal.expected_refusal_status_code
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal status mismatch: expected {}, observed {} ({})",
                    refusal.expected_refusal_status_code, refusal.refused_status_code, check.detail
                ),
            });
        }
        let access_class_ok = match row_expectation {
            ApiPassExpectation::SourceAccessToHeld { .. } => {
                refusal.requested_ingress_access_class == Some(LoanAccessClass::SourceAccess)
            }
            ApiPassExpectation::ZeroCopyHeld | ApiPassExpectation::SingleWriteBoundedSlot => {
                refusal.requested_ingress_access_class == Some(LoanAccessClass::Held)
            }
            ApiPassExpectation::MaxCopyOut { .. } => {
                if row_category == RowCategory::CrossDomainBlackChannel {
                    refusal.requested_ingress_access_class == Some(LoanAccessClass::SourceAccess)
                } else {
                    refusal.requested_ingress_access_class.is_some()
                }
            }
            ApiPassExpectation::ZeroEgressBytes | ApiPassExpectation::ZeroDelivery => true,
        };
        if !access_class_ok {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal requested prepare_rx ingress access class {:?} violates row expectation {:?} ({})",
                    refusal.requested_ingress_access_class, row_expectation, check.detail
                ),
            });
        }
    }

    let require_pre_fault_e2e = row_category == RowCategory::CrossDomainBlackChannel
        && matches!(
            req.fault,
            FaultInjectionKind::Replay
                | FaultInjectionKind::KeyMutation
                | FaultInjectionKind::UnknownMetadata
                | FaultInjectionKind::WithheldRelease
                | FaultInjectionKind::CancelBeforeExposure
                | FaultInjectionKind::CancelAfterExposure
                | FaultInjectionKind::ForcedClassicFallbackOnLoan
                | FaultInjectionKind::TraitPathRefusal
        );
    let pre_fault_meta = if require_pre_fault_e2e || check.pre_fault_e2e.is_some() {
        let Some(pre) = check.pre_fault_e2e.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing pre_fault_e2e frame evidence proving valid pre-fault baseline ({})",
                    check.detail
                ),
            });
        };
        let allow_unknown_meta_suffix = req.fault == FaultInjectionKind::UnknownMetadata;
        Some(verify_pre_fault_e2e_frame(
            check.fault,
            pre,
            allow_unknown_meta_suffix,
            &check.detail,
        )?)
    } else {
        None
    };

    if matches!(
        req.fault,
        FaultInjectionKind::CancelBeforeExposure | FaultInjectionKind::CancelAfterExposure
    ) {
        let Some(rec) = check.cancel_recovery.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing cancel_recovery evidence for '{}' ({})",
                    req.fault.as_str(),
                    check.detail
                ),
            });
        };
        let expect_uncertain = req.fault == FaultInjectionKind::CancelAfterExposure;
        let expected_handoffs = u32::from(expect_uncertain);
        let expected_first_rx = u32::from(expect_uncertain);
        if rec.uncertain_exposure != expect_uncertain
            || rec.cancelled_frame_attempts != 1
            || rec.cancelled_frame_handoffs != expected_handoffs
            || rec.first_frame_receiver_observations != expected_first_rx
            || rec.aggregate_failed_loss_count != 1
            || !rec.kernel_slots_clean
            || rec.followup_deliveries != 1
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "cancel_recovery contract violated: uncertain={} (expected {}), attempts={} (expected 1), handoffs={} (expected {}), first_rx={} (expected {}), aggregate_loss={} (expected 1), slots_clean={}, followup_deliveries={} (expected 1) ({})",
                    rec.uncertain_exposure,
                    expect_uncertain,
                    rec.cancelled_frame_attempts,
                    rec.cancelled_frame_handoffs,
                    expected_handoffs,
                    rec.first_frame_receiver_observations,
                    expected_first_rx,
                    rec.aggregate_failed_loss_count,
                    rec.kernel_slots_clean,
                    rec.followup_deliveries,
                    check.detail
                ),
            });
        }
        if expect_uncertain {
            let Some(f1) = rec.first_frame_evidence.as_ref() else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "CancelAfterExposure missing first_frame_evidence binding exposed frame-1 wire bytes and outer metadata ({})",
                        check.detail
                    ),
                });
            };
            if f1.first_shm_egress_bytes.is_empty()
                || f1.first_outer_metadata_bytes.is_empty()
                || f1.first_shm_egress_bytes != f1.last_shm_ingress_bytes
                || f1.first_outer_metadata_bytes != f1.last_outer_metadata_bytes
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "CancelAfterExposure frame-1 wire bytes or outer metadata mismatch: tx_wire={} rx_wire={} tx_meta={} rx_meta={} ({})",
                        f1.first_shm_egress_bytes.len(),
                        f1.last_shm_ingress_bytes.len(),
                        f1.first_outer_metadata_bytes.len(),
                        f1.last_outer_metadata_bytes.len(),
                        check.detail
                    ),
                });
            }
            if let Some(pre) = check.pre_fault_e2e.as_ref()
                && (f1.first_shm_egress_bytes != pre.frame_bytes
                    || f1.last_shm_ingress_bytes != pre.frame_bytes
                    || f1.first_outer_metadata_bytes != pre.outer_metadata_bytes
                    || f1.last_outer_metadata_bytes != pre.outer_metadata_bytes)
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "CancelAfterExposure frame-1 evidence disagrees with sender pre_fault_e2e baseline ({})",
                        check.detail
                    ),
                });
            }
        } else if rec.first_frame_evidence.is_some() {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "CancelBeforeExposure must not record frame-1 wire/metadata observations ({})",
                    check.detail
                ),
            });
        }
    }

    if req.fault == FaultInjectionKind::KeyMutation {
        let Some(km) = check.key_mutation.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing key_mutation evidence proving decodable metadata and exact keyexpr discrepancy ({})",
                    check.detail
                ),
            });
        };
        if km.malformed_dropped == 0
            || km.published_key_expr.is_empty()
            || km.expected_key_expr.is_empty()
            || km.published_key_expr == km.expected_key_expr
            || km.published_metadata_bytes.is_empty()
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation evidence invalid: malformed_dropped={} published_key='{}' expected_key='{}' meta_len={} ({})",
                    km.malformed_dropped,
                    km.published_key_expr,
                    km.expected_key_expr,
                    km.published_metadata_bytes.len(),
                    check.detail
                ),
            });
        }
        let pub_segments: Vec<&str> = km.published_key_expr.split('/').collect();
        if pub_segments.len() != 11
            || pub_segments[0] != "up"
            || pub_segments[6..11] != ["{}", "{}", "{}", "{}", "{}"]
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation published_key_expr '{}' is not a canonical 11-segment uProtocol Publish key ({})",
                    km.published_key_expr, check.detail
                ),
            });
        }
        let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
        if let Err(code) = ProtobufAttributesCodec::<0, 0>::CURRENT
            .decode_into(&km.published_metadata_bytes, &mut decoded_attrs)
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation published_metadata_bytes failed ProtobufAttributesCodec decode ({code:?}; {})",
                    check.detail
                ),
            });
        }
        let attrs_ref = decoded_attrs.as_attributes_ref();
        if let Err(err) = attrs_ref.validate(true) {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation decoded UAttributes failed validation ({err:?}; {})",
                    check.detail
                ),
            });
        }
        if attrs_ref.kind != Some(UMessageType::Publish) {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation decoded kind is {:?}, expected Publish ({})",
                    attrs_ref.kind, check.detail
                ),
            });
        }
        if !attrs_ref
            .encoding
            .is_some_and(|enc| matches!(enc.class(), EncodingClass::PrivateUse))
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation decoded encoding {:?} is not private-use E2E ({})",
                    attrs_ref.encoding, check.detail
                ),
            });
        }
        if attrs_ref.priority != km.published_priority {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation priority mismatch: outer frame priority={} vs decoded metadata priority={} ({})",
                    km.published_priority, attrs_ref.priority, check.detail
                ),
            });
        }
        let canonical_pub_meta = match encode_attributes_wire(&decoded_attrs) {
            Ok(bytes) => bytes,
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "key_mutation published metadata canonical re-encode failed ({err}; {})",
                        check.detail
                    ),
                });
            }
        };
        if km.published_metadata_bytes != canonical_pub_meta.as_slice() {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation published metadata is non-canonical (observed_len={}, canonical_len={}; {})",
                    km.published_metadata_bytes.len(),
                    canonical_pub_meta.len(),
                    check.detail
                ),
            });
        }
        if km.key_only_witness_delivered != 1
            || km.key_only_witness_malformed_dropped != 0
            || km.observed_wire_priority != Some(attrs_ref.priority)
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation independent wire QoS / key-only witness failed: delivered={} (expected 1), malformed={} (expected 0), observed_wire_priority={:?} (expected Some({})); {}",
                    km.key_only_witness_delivered,
                    km.key_only_witness_malformed_dropped,
                    km.observed_wire_priority,
                    attrs_ref.priority,
                    check.detail
                ),
            });
        }
        let (Some(kind), Some(source)) = (attrs_ref.kind, attrs_ref.source) else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation decoded attributes missing kind or source ({})",
                    check.detail
                ),
            });
        };
        let local_auth = if source.has_unnamed_authority() {
            "local"
        } else {
            source.authority().as_str()
        };
        let derived_key = match build_publish_key_expr(local_auth, kind, source, attrs_ref.sink) {
            Ok(key) => key,
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "key_mutation failed deriving canonical keyexpr from decoded attributes ({err}; {})",
                        check.detail
                    ),
                });
            }
        };
        if derived_key != km.expected_key_expr || km.published_key_expr == derived_key {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "key_mutation keyexpr mismatch: published='{}' reported_expected='{}' derived_expected='{}' ({})",
                    km.published_key_expr, km.expected_key_expr, derived_key, check.detail
                ),
            });
        }
        if let Some(orig_meta) = pre_fault_meta.as_ref() {
            let orig_ref = orig_meta.as_attributes_ref();
            let Some(orig_source) = orig_ref.source else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "key_mutation pre-fault metadata missing source ({})",
                        check.detail
                    ),
                });
            };
            let orig_local_auth = if orig_source.has_unnamed_authority() {
                "local"
            } else {
                orig_source.authority().as_str()
            };
            let orig_key = match build_publish_key_expr(
                orig_local_auth,
                UMessageType::Publish,
                orig_source,
                orig_ref.sink,
            ) {
                Ok(key) => key,
                Err(err) => {
                    return Err(FailReason::FalseGreenDetected {
                        fault: check.fault,
                        detail: format!(
                            "key_mutation pre-fault keyexpr derivation failed ({err}; {})",
                            check.detail
                        ),
                    });
                }
            };
            if orig_key != km.published_key_expr {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "key_mutation published_key_expr '{}' disagrees with pre-fault route key '{}' ({})",
                        km.published_key_expr, orig_key, check.detail
                    ),
                });
            }
            if attrs_ref.source == orig_ref.source
                || attrs_ref.id != orig_ref.id
                || attrs_ref.priority != orig_ref.priority
                || attrs_ref.ttl != orig_ref.ttl
                || attrs_ref.encoding != orig_ref.encoding
                || attrs_ref.sink != orig_ref.sink
                || attrs_ref.permission_level != orig_ref.permission_level
                || attrs_ref.request_id != orig_ref.request_id
                || attrs_ref.commstatus != orig_ref.commstatus
                || attrs_ref.traceparent != orig_ref.traceparent
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "key_mutation mutated non-key attributes or failed to mutate source relative to pre-fault baseline ({})",
                        check.detail
                    ),
                });
            }
        }
    }

    if req.fault == FaultInjectionKind::BitFlip
        && (row_category == RowCategory::CrossDomainBlackChannel || check.bit_flip.is_some())
    {
        let Some(bf) = check.bit_flip.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing bit_flip before/after wire frame evidence ({})",
                    check.detail
                ),
            });
        };
        if bf.source_outer_metadata_bytes.is_empty()
            || bf.source_outer_metadata_bytes != bf.observed_outer_metadata_bytes
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "bit_flip outer metadata missing or mutated: source_len={} observed_len={} ({})",
                    bf.source_outer_metadata_bytes.len(),
                    bf.observed_outer_metadata_bytes.len(),
                    check.detail
                ),
            });
        }

        // Verify the pre-flip frame itself is a valid, E2E-verifiable Profile 1
        // Topic frame matching the expected DataId, sender counter, plaintext
        // payload bytes, and canonical outer Publish metadata BEFORE the bit flip.
        let _ = verify_pre_fault_e2e_slices(
            check.fault,
            PreFaultE2eSlices {
                expected_data_id: bf.expected_data_id,
                expected_sender_counter: bf.expected_sender_counter,
                expected_payload_bytes: &bf.expected_payload_bytes,
                frame_bytes: &bf.source_frame_bytes,
                outer_metadata_bytes: &bf.source_outer_metadata_bytes,
            },
            false,
            &check.detail,
        )?;

        if bf.source_frame_bytes.len() != bf.corrupted_frame_bytes.len() {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "bit_flip frame length mismatch: source={} corrupted={} ({})",
                    bf.source_frame_bytes.len(),
                    bf.corrupted_frame_bytes.len(),
                    check.detail
                ),
            });
        }
        let header_size = FrameKind::Topic.header_size();
        if bf.expected_flip_offset < header_size
            || bf.expected_flip_offset >= bf.source_frame_bytes.len()
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "bit_flip offset {} lies outside CRC-covered payload range {}..{} ({})",
                    bf.expected_flip_offset,
                    header_size,
                    bf.source_frame_bytes.len(),
                    check.detail
                ),
            });
        }
        let mut diffs = Vec::new();
        for (idx, (&a, &b)) in bf
            .source_frame_bytes
            .iter()
            .zip(bf.corrupted_frame_bytes.iter())
            .enumerate()
        {
            if a != b {
                diffs.push((idx, a ^ b));
            }
        }
        if diffs.len() != 1 || diffs[0].0 != bf.expected_flip_offset || diffs[0].1.count_ones() != 1
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "bit_flip expected exact 1-bit XOR at offset {}, observed diffs={diffs:?} ({})",
                    bf.expected_flip_offset, check.detail
                ),
            });
        }

        // Verify the post-flip frame fails E2E Profile 1 verification with the
        // exact expected CRC/integrity error (`E2eError::Corrupt` -> `DATA_LOSS`).
        let expected_id = DataId::new(bf.expected_data_id);
        let declared = [expected_id];
        match E2eProfile1::verify_serialized(
            FrameKind::Topic,
            expected_id,
            &declared,
            &bf.corrupted_frame_bytes,
        ) {
            Err(E2eError::Corrupt) => {
                debug_assert_eq!(E2eError::Corrupt.to_status_code(), UStatusCode::DATA_LOSS);
            }
            Ok(_) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "bit_flip post-flip frame unexpectedly passed E2eProfile1::verify_serialized ({})",
                        check.detail
                    ),
                });
            }
            Err(other) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "bit_flip post-flip frame failed with unexpected E2eError::{other:?} instead of E2eError::Corrupt ({})",
                        check.detail
                    ),
                });
            }
        }
    }

    if req.fault == FaultInjectionKind::MidCopySourceMutation {
        let Some(mc) = check.mid_copy_source_mutation.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing mid_copy_source_mutation before/after /dev/shm frame evidence ({})",
                    check.detail
                ),
            });
        };
        if mc.source_outer_metadata_bytes.is_empty()
            || mc.source_outer_metadata_bytes != mc.observed_outer_metadata_bytes
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation outer metadata missing or mutated (source_len={}, observed_len={}; {})",
                    mc.source_outer_metadata_bytes.len(),
                    mc.observed_outer_metadata_bytes.len(),
                    check.detail
                ),
            });
        }
        let mut decoded_meta = UAttributes::<0, 0>::EMPTY;
        if let Err(code) = ProtobufAttributesCodec::<0, 0>::CURRENT
            .decode_into(&mc.source_outer_metadata_bytes, &mut decoded_meta)
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation outer metadata decode failed ({code:?}; {})",
                    check.detail
                ),
            });
        }
        let attrs_ref = decoded_meta.as_attributes_ref();
        if let Err(err) = attrs_ref.validate(true) {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation outer metadata invalid ({err:?}; {})",
                    check.detail
                ),
            });
        }
        if attrs_ref.kind != Some(UMessageType::Publish)
            || attrs_ref.encoding != Some(NATIVE_E2E_PROFILE1_ENCODING)
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation outer metadata kind/encoding mismatch (kind={:?}, encoding={:?}; {})",
                    attrs_ref.kind, attrs_ref.encoding, check.detail
                ),
            });
        }
        let Some(source_uri) = attrs_ref.source else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation outer metadata missing source ({})",
                    check.detail
                ),
            });
        };
        let expected_id = DataId::new(mc.expected_data_id);
        match derive_publish_data_id(source_uri, source_uri.resource_id()) {
            Ok(derived) if derived == expected_id => {}
            Ok(derived) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation derived DataId 0x{:08x} != expected 0x{:08x} ({})",
                        derived.raw, expected_id.raw, check.detail
                    ),
                });
            }
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation DataId derivation failed ({err}; {})",
                        check.detail
                    ),
                });
            }
        }
        match encode_attributes_wire(&decoded_meta) {
            Ok(canonical) if canonical == mc.source_outer_metadata_bytes => {}
            Ok(canonical) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation outer metadata is non-canonical (observed_len={}, canonical_len={}; {})",
                        mc.source_outer_metadata_bytes.len(),
                        canonical.len(),
                        check.detail
                    ),
                });
            }
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation canonical re-encode failed ({err}; {})",
                        check.detail
                    ),
                });
            }
        }
        if mc.expected_sender_counter == 0
            || mc.expected_covered_payload_bytes.len() != NATIVE_COVERED_BYTES_LEN
            || mc.pre_mutation_frame_bytes.len() != NATIVE_PROTECTED_OUTER_LEN
            || mc.post_mutation_frame_bytes.len() != NATIVE_PROTECTED_OUTER_LEN
            || mc.observed_receiver_frame_bytes != mc.post_mutation_frame_bytes
            || mc.expected_flip_offset != NATIVE_COVERED_FLIP_WIRE_OFFSET
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation frame geometry or receiver parity invalid (counter={}, covered_len={}, pre_len={}, post_len={}, rx_matches_post={}, offset={}; {})",
                    mc.expected_sender_counter,
                    mc.expected_covered_payload_bytes.len(),
                    mc.pre_mutation_frame_bytes.len(),
                    mc.post_mutation_frame_bytes.len(),
                    mc.observed_receiver_frame_bytes == mc.post_mutation_frame_bytes,
                    mc.expected_flip_offset,
                    check.detail
                ),
            });
        }

        let declared = [expected_id];
        let wire = match build_native_protected_wire(&declared) {
            Ok(w) => w,
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation NativeWire setup failed ({err}; {})",
                        check.detail
                    ),
                });
            }
        };
        let verified = match E2eProfile1::verify_spans(
            FrameKind::Topic,
            expected_id,
            &declared,
            &mc.pre_mutation_frame_bytes,
            wire.covered_spans(),
        ) {
            Ok(v) => v,
            Err(err) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation pre-mutation frame failed E2eProfile1::verify_spans with {err:?} ({})",
                        check.detail
                    ),
                });
            }
        };
        if verified.data_id() != expected_id
            || verified.stamp().counter.get() != mc.expected_sender_counter
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation pre-mutation verified DataId/counter mismatch: data_id=0x{:08x} counter={} ({})",
                    verified.data_id().raw,
                    verified.stamp().counter.get(),
                    check.detail
                ),
            });
        }
        let mut verified_covered = Vec::with_capacity(NATIVE_COVERED_BYTES_LEN);
        for idx in 0..NATIVE_COVERED_SPANS.len() {
            let Some(span) = verified.span(idx) else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation pre-mutation missing verified span {idx} ({})",
                        check.detail
                    ),
                });
            };
            verified_covered.extend_from_slice(span);
        }
        if verified_covered != mc.expected_covered_payload_bytes {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation pre-mutation covered payload bytes mismatch ({})",
                    check.detail
                ),
            });
        }

        let mut diffs = Vec::new();
        for (idx, (&a, &b)) in mc
            .pre_mutation_frame_bytes
            .iter()
            .zip(mc.post_mutation_frame_bytes.iter())
            .enumerate()
        {
            if a != b {
                diffs.push((idx, a ^ b));
            }
        }
        if diffs.len() != 1 || diffs[0].0 != mc.expected_flip_offset || diffs[0].1.count_ones() != 1
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "mid_copy_source_mutation expected exact 1-bit XOR at covered offset {}, observed diffs={diffs:?} ({})",
                    mc.expected_flip_offset, check.detail
                ),
            });
        }

        match E2eProfile1::verify_spans(
            FrameKind::Topic,
            expected_id,
            &declared,
            &mc.post_mutation_frame_bytes,
            wire.covered_spans(),
        ) {
            Err(E2eError::Corrupt) => {
                debug_assert_eq!(E2eError::Corrupt.to_status_code(), UStatusCode::DATA_LOSS);
            }
            Ok(_) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation post-mutation bytes unexpectedly passed E2eProfile1::verify_spans ({})",
                        check.detail
                    ),
                });
            }
            Err(other) => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "mid_copy_source_mutation post-mutation bytes failed with unexpected E2eError::{other:?} instead of E2eError::Corrupt ({})",
                        check.detail
                    ),
                });
            }
        }
    }

    if req.fault == FaultInjectionKind::Replay {
        let Some(snap) = check.replay_window else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing replay_window snapshot for Replay fault ({})",
                    check.detail
                ),
            });
        };
        if snap.before_high_water == 0
            || snap.before_high_water != snap.after_high_water
            || snap.before_bitmap != snap.after_bitmap
            || (snap.before_bitmap & 1) == 0
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "replay_window mutated, empty, or uninitialized on Replay fault: before=({},{:#x}) after=({},{:#x}) ({})",
                    snap.before_high_water,
                    snap.before_bitmap,
                    snap.after_high_water,
                    snap.after_bitmap,
                    check.detail
                ),
            });
        }
        if row_category == RowCategory::CrossDomainBlackChannel || check.replay_restart.is_some() {
            let Some(rr) = check.replay_restart.as_ref() else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "missing replay_restart evidence for Black-Channel Replay fault on {row_id} ({})",
                        check.detail
                    ),
                });
            };
            validate_qm_restart_pids(&rr.qm_restart).map_err(|detail| {
                FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart QM restart check failed: {detail} ({})",
                        check.detail
                    ),
                }
            })?;
            let Some(pre) = check.pre_fault_e2e.as_ref() else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "missing pre_fault_e2e for replay_restart ({})",
                        check.detail
                    ),
                });
            };
            if pre_fault_meta.is_none() {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "missing verified pre-fault metadata for replay_restart ({})",
                        check.detail
                    ),
                });
            }
            let expected_id = DataId::new(pre.expected_data_id);
            let (seed_meta, seed_stamp) = verify_black_channel_fault_frame(
                &FaultFrameCheckSpec {
                    fault: check.fault,
                    label: "seed",
                    verify_data_id: expected_id,
                    expected_route_data_id: expected_id,
                    row_expectation,
                    expected_hop_ids: None,
                    detail: &check.detail,
                },
                &rr.seed_frame,
            )?;
            let seed_hop_ids: Vec<&str> = rr
                .seed_frame
                .hop_instrumentation
                .iter()
                .map(|h| h.hop_id.trim())
                .collect();
            if rr.seed_frame.expected_sender_counter != pre.expected_sender_counter
                || rr.seed_frame.expected_payload_bytes != pre.expected_payload_bytes
                || rr.seed_frame.black_channel_frames.first_shm_egress_bytes != pre.frame_bytes
                || rr.seed_frame.black_channel_frames.last_shm_ingress_bytes != pre.frame_bytes
                || rr
                    .seed_frame
                    .black_channel_frames
                    .first_outer_metadata_bytes
                    != pre.outer_metadata_bytes
                || rr.seed_frame.black_channel_frames.last_outer_metadata_bytes
                    != pre.outer_metadata_bytes
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart seed frame disagrees with pre_fault_e2e baseline ({})",
                        check.detail
                    ),
                });
            }
            let (replay_meta, replay_stamp) = verify_black_channel_fault_frame(
                &FaultFrameCheckSpec {
                    fault: check.fault,
                    label: "replay",
                    verify_data_id: expected_id,
                    expected_route_data_id: expected_id,
                    row_expectation,
                    expected_hop_ids: Some(&seed_hop_ids),
                    detail: &check.detail,
                },
                &rr.replay_frame,
            )?;
            if rr.replay_frame.black_channel_frames != rr.seed_frame.black_channel_frames
                || rr.replay_frame.expected_sender_counter != rr.seed_frame.expected_sender_counter
                || rr.replay_frame.expected_payload_bytes != rr.seed_frame.expected_payload_bytes
                || replay_stamp != seed_stamp
                || replay_meta.as_attributes_ref().id != seed_meta.as_attributes_ref().id
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart replayed frame diverged from actual receiver-admitted seed frame ({})",
                        check.detail
                    ),
                });
            }
            let (fu_meta, fu_stamp) = verify_black_channel_fault_frame(
                &FaultFrameCheckSpec {
                    fault: check.fault,
                    label: "followup",
                    verify_data_id: expected_id,
                    expected_route_data_id: expected_id,
                    row_expectation,
                    expected_hop_ids: Some(&seed_hop_ids),
                    detail: &check.detail,
                },
                &rr.followup_frame,
            )?;
            if fu_stamp.incarnation != seed_stamp.incarnation {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart follow-up incarnation 0x{:020x} disagrees with seed incarnation 0x{:020x} ({})",
                        fu_stamp.incarnation.get(),
                        seed_stamp.incarnation.get(),
                        check.detail
                    ),
                });
            }
            let seed_attrs = seed_meta.as_attributes_ref();
            let fu_attrs = fu_meta.as_attributes_ref();
            if fu_attrs.source != seed_attrs.source
                || fu_attrs.encoding != seed_attrs.encoding
                || fu_attrs.id == seed_attrs.id
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart follow-up route, encoding, or UUID invalid relative to seed ({})",
                        check.detail
                    ),
                });
            }

            let mut expected_win = ReplayWindow::start(seed_stamp.counter);
            let expected_seed_state = ReplayWindowState {
                floor: expected_win.floor().get(),
                high_water: expected_win.high().get(),
                seen_mask: expected_win.seen_mask(),
            };
            let observed_seed_state = ReplayWindowState {
                floor: rr.qm_restart.pre_restart_window_floor,
                high_water: rr.qm_restart.pre_restart_window_high,
                seen_mask: rr.qm_restart.pre_restart_window_bitmap,
            };
            let observed_post_refusal_state = ReplayWindowState {
                floor: rr.qm_restart.post_restart_window_floor,
                high_water: rr.qm_restart.post_restart_window_high,
                seen_mask: rr.qm_restart.post_restart_window_bitmap,
            };
            if observed_seed_state != expected_seed_state
                || rr.pre_judgment_window != expected_seed_state
                || observed_post_refusal_state != expected_seed_state
                || snap.before_high_water != expected_seed_state.high_water
                || snap.after_high_water != expected_seed_state.high_water
                || snap.before_bitmap != expected_seed_state.seen_mask
                || snap.after_bitmap != expected_seed_state.seen_mask
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart persistent window mismatch before/after refusal: expected=({},{},{:#x}) seed=({},{},{:#x}) pre_judge=({},{},{:#x}) post_refusal=({},{},{:#x}) snap=({},{:#x}->{},{:#x}) ({})",
                        expected_seed_state.floor,
                        expected_seed_state.high_water,
                        expected_seed_state.seen_mask,
                        observed_seed_state.floor,
                        observed_seed_state.high_water,
                        observed_seed_state.seen_mask,
                        rr.pre_judgment_window.floor,
                        rr.pre_judgment_window.high_water,
                        rr.pre_judgment_window.seen_mask,
                        observed_post_refusal_state.floor,
                        observed_post_refusal_state.high_water,
                        observed_post_refusal_state.seen_mask,
                        snap.before_high_water,
                        snap.before_bitmap,
                        snap.after_high_water,
                        snap.after_bitmap,
                        check.detail
                    ),
                });
            }
            if rr.observed_replay_refusal != ObservedReplayRefusal::Duplicate {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart requires Duplicate replay refusal, observed '{}' ({})",
                        rr.observed_replay_refusal.as_str(),
                        check.detail
                    ),
                });
            }
            match expected_win.judge(ReplayRoute::Topic, replay_stamp.counter) {
                Err(ReplayRefusal::Duplicate) => {}
                other => {
                    return Err(FailReason::FalseGreenDetected {
                        fault: check.fault,
                        detail: format!(
                            "replay_restart replayed counter {} produced {other:?} instead of Err(Duplicate) against seeded window ({})",
                            replay_stamp.counter.get(),
                            check.detail
                        ),
                    });
                }
            }
            if !rr.followup_valid_admitted {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart follow-up valid frame was not admitted ({})",
                        check.detail
                    ),
                });
            }
            if fu_stamp.counter.get() <= expected_seed_state.high_water {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart follow-up counter {} must exceed seeded high_water {} ({})",
                        fu_stamp.counter.get(),
                        expected_seed_state.high_water,
                        check.detail
                    ),
                });
            }
            if let Err(refusal) = expected_win.judge(ReplayRoute::Topic, fu_stamp.counter) {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart follow-up counter {} refused by reference ReplayWindow ({refusal:?}; {})",
                        fu_stamp.counter.get(),
                        check.detail
                    ),
                });
            }
            let expected_fu_state = ReplayWindowState {
                floor: expected_win.floor().get(),
                high_water: expected_win.high().get(),
                seen_mask: expected_win.seen_mask(),
            };
            if rr.followup_after_window != expected_fu_state {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "replay_restart post-followup window mismatch (possible reseed or mask loss): observed=(floor={},high={},mask={:#x}) expected=(floor={},high={},mask={:#x}) ({})",
                        rr.followup_after_window.floor,
                        rr.followup_after_window.high_water,
                        rr.followup_after_window.seen_mask,
                        expected_fu_state.floor,
                        expected_fu_state.high_water,
                        expected_fu_state.seen_mask,
                        check.detail
                    ),
                });
            }
        }
    }

    if req.fault == FaultInjectionKind::WrongDataId
        && (row_category == RowCategory::CrossDomainBlackChannel || check.wrong_data_id.is_some())
    {
        let Some(wd) = check.wrong_data_id.as_ref() else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing wrong_data_id evidence for WrongDataId fault on {row_id} ({})",
                    check.detail
                ),
            });
        };
        let Some(snap) = check.replay_window else {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "missing replay_window snapshot for WrongDataId fault ({})",
                    check.detail
                ),
            });
        };
        if snap.before_high_water == 0
            || snap.before_high_water != snap.after_high_water
            || snap.before_bitmap != snap.after_bitmap
            || (snap.before_bitmap & 1) == 0
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "replay_window mutated, empty, or uninitialized on WrongDataId fault: before=({},{:#x}) after=({},{:#x}) ({})",
                    snap.before_high_water,
                    snap.before_bitmap,
                    snap.after_high_water,
                    snap.after_bitmap,
                    check.detail
                ),
            });
        }
        if wd.expected_data_id == wd.wrong_data_id {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id equals expected_data_id 0x{:08x} ({})",
                    wd.expected_data_id, check.detail
                ),
            });
        }
        let expected_id = DataId::new(wd.expected_data_id);
        let wrong_id = DataId::new(wd.wrong_data_id);

        let (seed_meta, seed_stamp) = verify_black_channel_fault_frame(
            &FaultFrameCheckSpec {
                fault: check.fault,
                label: "seed",
                verify_data_id: expected_id,
                expected_route_data_id: expected_id,
                row_expectation,
                expected_hop_ids: None,
                detail: &check.detail,
            },
            &wd.seed_frame,
        )?;
        let seed_hop_ids: Vec<&str> = wd
            .seed_frame
            .hop_instrumentation
            .iter()
            .map(|h| h.hop_id.trim())
            .collect();
        let (wrong_meta, wrong_stamp) = verify_black_channel_fault_frame(
            &FaultFrameCheckSpec {
                fault: check.fault,
                label: "wrong_data_id",
                verify_data_id: wrong_id,
                expected_route_data_id: expected_id,
                row_expectation,
                expected_hop_ids: Some(&seed_hop_ids),
                detail: &check.detail,
            },
            &wd.wrong_id_frame,
        )?;
        let (fu_meta, fu_stamp) = verify_black_channel_fault_frame(
            &FaultFrameCheckSpec {
                fault: check.fault,
                label: "followup",
                verify_data_id: expected_id,
                expected_route_data_id: expected_id,
                row_expectation,
                expected_hop_ids: Some(&seed_hop_ids),
                detail: &check.detail,
            },
            &wd.followup_frame,
        )?;

        if wrong_stamp.incarnation != seed_stamp.incarnation {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id frame incarnation 0x{:020x} disagrees with seeded replay incarnation 0x{:020x} ({})",
                    wrong_stamp.incarnation.get(),
                    seed_stamp.incarnation.get(),
                    check.detail
                ),
            });
        }
        if fu_stamp.incarnation != seed_stamp.incarnation {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id follow-up incarnation 0x{:020x} disagrees with seeded replay incarnation 0x{:020x} ({})",
                    fu_stamp.incarnation.get(),
                    seed_stamp.incarnation.get(),
                    check.detail
                ),
            });
        }
        let seed_attrs = seed_meta.as_attributes_ref();
        let wrong_attrs = wrong_meta.as_attributes_ref();
        let fu_attrs = fu_meta.as_attributes_ref();
        if wrong_attrs.source != seed_attrs.source
            || fu_attrs.source != seed_attrs.source
            || wrong_attrs.encoding != seed_attrs.encoding
            || fu_attrs.encoding != seed_attrs.encoding
            || wrong_attrs.id == seed_attrs.id
            || fu_attrs.id == seed_attrs.id
            || fu_attrs.id == wrong_attrs.id
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id seed, fault, and follow-up must share declared route and encoding with distinct UUIDs ({})",
                    check.detail
                ),
            });
        }
        if wrong_stamp.counter.get() <= seed_stamp.counter.get() {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id frame counter {} must exceed seeded counter {} so DataId alone causes refusal ({})",
                    wrong_stamp.counter.get(),
                    seed_stamp.counter.get(),
                    check.detail
                ),
            });
        }
        if fu_stamp.counter != wrong_stamp.counter {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id follow-up counter {} must match refused wrong-ID counter {} ({})",
                    fu_stamp.counter.get(),
                    wrong_stamp.counter.get(),
                    check.detail
                ),
            });
        }

        // Under the legitimate route's `expected_id`, both direct E2E verification and
        // `ReplayWindow::admit` MUST reject specifically with `UndeclaredId` without mutating state.
        let mut expected_win = ReplayWindow::start(seed_stamp.counter);
        let expected_declared = [expected_id];
        match E2eProfile1::verify_serialized(
            FrameKind::Topic,
            expected_id,
            &expected_declared,
            &wd.wrong_id_frame
                .black_channel_frames
                .first_shm_egress_bytes,
        ) {
            Err(E2eError::UndeclaredId) => {}
            other => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "wrong_data_id frame under expected_data_id returned {other:?} instead of Err(UndeclaredId) ({})",
                        check.detail
                    ),
                });
            }
        }
        let slot = SlotExpectation {
            route: ReplayRoute::Topic,
            incarnation: seed_stamp.incarnation,
            source_id: expected_id,
            declared: &expected_declared,
        };
        match expected_win.admit(
            slot,
            &wd.wrong_id_frame
                .black_channel_frames
                .first_shm_egress_bytes,
        ) {
            Err(AdmitError::Frame(E2eError::UndeclaredId)) => {}
            other => {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "wrong_data_id ReplayWindow::admit under expected_data_id returned {other:?} instead of Err(Frame(UndeclaredId)) ({})",
                        check.detail
                    ),
                });
            }
        }

        let expected_seed_state = ReplayWindowState {
            floor: expected_win.floor().get(),
            high_water: expected_win.high().get(),
            seen_mask: expected_win.seen_mask(),
        };
        if wd.pre_judgment_window != expected_seed_state
            || snap.before_high_water != expected_seed_state.high_water
            || snap.after_high_water != expected_seed_state.high_water
            || snap.before_bitmap != expected_seed_state.seen_mask
            || snap.after_bitmap != expected_seed_state.seen_mask
        {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id persistent window mismatch before/after refusal: expected=({},{},{:#x}) pre_judge=({},{},{:#x}) snap=({},{:#x}->{},{:#x}) ({})",
                    expected_seed_state.floor,
                    expected_seed_state.high_water,
                    expected_seed_state.seen_mask,
                    wd.pre_judgment_window.floor,
                    wd.pre_judgment_window.high_water,
                    wd.pre_judgment_window.seen_mask,
                    snap.before_high_water,
                    snap.before_bitmap,
                    snap.after_high_water,
                    snap.after_bitmap,
                    check.detail
                ),
            });
        }
        if row_category == RowCategory::CrossDomainBlackChannel || wd.qm_restart.is_some() {
            let Some(restart) = wd.qm_restart else {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "missing qm_restart evidence on Black-Channel WrongDataId fault ({})",
                        check.detail
                    ),
                });
            };
            validate_qm_restart_pids(&restart).map_err(|detail| {
                FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "wrong_data_id QM restart check failed: {detail} ({})",
                        check.detail
                    ),
                }
            })?;
            let observed_seed_state = ReplayWindowState {
                floor: restart.pre_restart_window_floor,
                high_water: restart.pre_restart_window_high,
                seen_mask: restart.pre_restart_window_bitmap,
            };
            let observed_post_refusal_state = ReplayWindowState {
                floor: restart.post_restart_window_floor,
                high_water: restart.post_restart_window_high,
                seen_mask: restart.post_restart_window_bitmap,
            };
            if observed_seed_state != expected_seed_state
                || observed_post_refusal_state != expected_seed_state
            {
                return Err(FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: format!(
                        "wrong_data_id qm_restart window mismatch: expected=({},{},{:#x}) seed=({},{},{:#x}) post_refusal=({},{},{:#x}) ({})",
                        expected_seed_state.floor,
                        expected_seed_state.high_water,
                        expected_seed_state.seen_mask,
                        observed_seed_state.floor,
                        observed_seed_state.high_water,
                        observed_seed_state.seen_mask,
                        observed_post_refusal_state.floor,
                        observed_post_refusal_state.high_water,
                        observed_post_refusal_state.seen_mask,
                        check.detail
                    ),
                });
            }
        }
        if !wd.followup_valid_admitted {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id follow-up valid frame at counter {} was not admitted ({})",
                    fu_stamp.counter.get(),
                    check.detail
                ),
            });
        }
        if let Err(refusal) = expected_win.judge(ReplayRoute::Topic, fu_stamp.counter) {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id follow-up counter {} refused by reference ReplayWindow ({refusal:?}; {})",
                    fu_stamp.counter.get(),
                    check.detail
                ),
            });
        }
        let expected_fu_state = ReplayWindowState {
            floor: expected_win.floor().get(),
            high_water: expected_win.high().get(),
            seen_mask: expected_win.seen_mask(),
        };
        if wd.followup_after_window != expected_fu_state {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "wrong_data_id post-followup window mismatch (possible reseed or mask loss): observed=(floor={},high={},mask={:#x}) expected=(floor={},high={},mask={:#x}) ({})",
                    wd.followup_after_window.floor,
                    wd.followup_after_window.high_water,
                    wd.followup_after_window.seen_mask,
                    expected_fu_state.floor,
                    expected_fu_state.high_water,
                    expected_fu_state.seen_mask,
                    check.detail
                ),
            });
        }
    }

    Ok(())
}

struct FaultFrameCheckSpec<'a> {
    fault: FaultInjectionKind,
    label: &'a str,
    verify_data_id: DataId,
    expected_route_data_id: DataId,
    row_expectation: ApiPassExpectation,
    expected_hop_ids: Option<&'a [&'a str]>,
    detail: &'a str,
}

fn verify_black_channel_fault_frame(
    spec: &FaultFrameCheckSpec<'_>,
    frame: &FaultFrameExchangeEvidence,
) -> Result<(UAttributes<0, 0>, SequenceStamp), FailReason> {
    let fault = spec.fault;
    let label = spec.label;
    let detail = spec.detail;
    if frame.expected_sender_counter == 0 || frame.expected_payload_bytes.is_empty() {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} frame counter ({}) or expected payload ({} bytes) invalid ({detail})",
                frame.expected_sender_counter,
                frame.expected_payload_bytes.len()
            ),
        });
    }
    let bc = &frame.black_channel_frames;
    if bc.first_shm_egress_bytes.is_empty()
        || bc.first_shm_egress_bytes != bc.last_shm_ingress_bytes
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} wire frame empty or diverged across transit: first={} last={} ({detail})",
                bc.first_shm_egress_bytes.len(),
                bc.last_shm_ingress_bytes.len()
            ),
        });
    }
    if bc.first_outer_metadata_bytes.is_empty()
        || bc.first_outer_metadata_bytes != bc.last_outer_metadata_bytes
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} outer metadata empty or diverged across transit: first={} last={} ({detail})",
                bc.first_outer_metadata_bytes.len(),
                bc.last_outer_metadata_bytes.len()
            ),
        });
    }
    let mut decoded_meta = UAttributes::<0, 0>::EMPTY;
    if let Err(code) = ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(&bc.first_outer_metadata_bytes, &mut decoded_meta)
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("{label} outer metadata decode failed ({code:?}; {detail})"),
        });
    }
    let attrs_ref = decoded_meta.as_attributes_ref();
    if let Err(err) = attrs_ref.validate(true) {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("{label} outer metadata invalid ({err:?}; {detail})"),
        });
    }
    if attrs_ref.kind != Some(UMessageType::Publish)
        || !attrs_ref
            .encoding
            .is_some_and(|enc| matches!(enc.class(), EncodingClass::PrivateUse))
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} outer metadata must be Publish with private-use E2E encoding (kind={:?}, enc={:?}; {detail})",
                attrs_ref.kind, attrs_ref.encoding
            ),
        });
    }
    let Some(source_uri) = attrs_ref.source else {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("{label} outer metadata missing source topic ({detail})"),
        });
    };
    match derive_publish_data_id(source_uri, source_uri.resource_id()) {
        Ok(derived) if derived == spec.expected_route_data_id => {}
        Ok(derived) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "{label} outer metadata source derived DataId 0x{:08x} != expected 0x{:08x} ({detail})",
                    derived.raw, spec.expected_route_data_id.raw
                ),
            });
        }
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!("{label} DataId derivation failed ({err}; {detail})"),
            });
        }
    }
    match encode_attributes_wire(&decoded_meta) {
        Ok(canonical) if canonical == bc.first_outer_metadata_bytes => {}
        Ok(canonical) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "{label} outer metadata is non-canonical (observed={}, canonical={}; {detail})",
                    bc.first_outer_metadata_bytes.len(),
                    canonical.len()
                ),
            });
        }
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!("{label} canonical metadata re-encode failed ({err}; {detail})"),
            });
        }
    }
    let Some(uuid) = attrs_ref.id else {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("{label} outer metadata missing UUID ({detail})"),
        });
    };
    let created_ms = uuid.timestamp_ms();
    if frame.frame_ttl_ms == 0
        || frame.frame_created_ms != created_ms
        || frame.frame_ttl_ms != attrs_ref.ttl
        || frame.receiver_judged_at_ms < frame.frame_created_ms
        || frame.receiver_judged_at_ms
            > frame
                .frame_created_ms
                .saturating_add(u64::from(frame.frame_ttl_ms))
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} frame expired or TTL mismatch at judgment time: created={} (meta={}), ttl={} (meta={}), judged_at={} ({detail})",
                frame.frame_created_ms,
                created_ms,
                frame.frame_ttl_ms,
                attrs_ref.ttl,
                frame.receiver_judged_at_ms
            ),
        });
    }

    let expected_wire_len = frame
        .expected_payload_bytes
        .len()
        .checked_add(SubcaseProtection::E2eProfile1.envelope_overhead_bytes())
        .ok_or_else(|| FailReason::FalseGreenDetected {
            fault,
            detail: format!("{label} expected wire length overflow ({detail})"),
        })?;
    if bc.first_shm_egress_bytes.len() != expected_wire_len {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} wire frame length {} != expected {expected_wire_len} ({detail})",
                bc.first_shm_egress_bytes.len()
            ),
        });
    }

    let declared = [spec.verify_data_id];
    let verified = match E2eProfile1::verify_serialized(
        FrameKind::Topic,
        spec.verify_data_id,
        &declared,
        &bc.first_shm_egress_bytes,
    ) {
        Ok(v) => v,
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "{label} frame failed E2eProfile1::verify_serialized under DataId 0x{:08x} with {err:?} ({detail})",
                    spec.verify_data_id.raw
                ),
            });
        }
    };
    if verified.data_id() != spec.verify_data_id
        || verified.stamp().counter.get() != frame.expected_sender_counter
        || verified.payload() != frame.expected_payload_bytes.as_slice()
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "{label} verified DataId, counter, or plaintext payload mismatch ({detail})"
            ),
        });
    }

    if let Some(expected_ids) = spec.expected_hop_ids {
        let observed_ids: Vec<&str> = frame
            .hop_instrumentation
            .iter()
            .map(|h| h.hop_id.trim())
            .collect();
        if observed_ids.as_slice() != expected_ids {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "{label} hop_ids {observed_ids:?} disagree with seed hop_ids {expected_ids:?} ({detail})"
                ),
            });
        }
    }
    let hop_subcase_label = format!("fault:{}:{label}", fault.as_str());
    validate_positive_hop_instrumentation(
        &hop_subcase_label,
        HopValidationSpec {
            row_category: RowCategory::CrossDomainBlackChannel,
            require_held_egress: true,
            required_hops: 2,
            expectation: spec.row_expectation,
            expected_sent: 1,
            expected_deliveries: 1,
            expected_wire_len,
        },
        &frame.hop_instrumentation,
    )
    .map_err(|hop_err| FailReason::FalseGreenDetected {
        fault,
        detail: format!("{label} per-frame hop budget/custody violated: {hop_err} ({detail})"),
    })?;

    Ok((decoded_meta, verified.stamp()))
}

fn validate_qm_restart_pids(restart: &QmRestartEvidence) -> Result<(), String> {
    if !restart.pre_restart_workers_exited_cleanly {
        return Err(
            "pre-restart QM streamer workers did not retire cleanly before respawn".to_owned(),
        );
    }
    let pids = [
        ("persistent_receiver_pid", restart.persistent_receiver_pid),
        ("persistent_sender_pid", restart.persistent_sender_pid),
        ("pre_restart_ingress_pid", restart.pre_restart_ingress_pid),
        ("pre_restart_egress_pid", restart.pre_restart_egress_pid),
        ("post_restart_ingress_pid", restart.post_restart_ingress_pid),
        ("post_restart_egress_pid", restart.post_restart_egress_pid),
    ];
    let mut seen = BTreeSet::new();
    for (name, pid) in pids {
        if pid == 0 {
            return Err(format!("{name} must be non-zero"));
        }
        if !seen.insert(pid) {
            return Err(format!(
                "reused or duplicate OS PID {pid} detected at '{name}' across QM worker restart"
            ));
        }
    }
    if restart.pre_restart_window_floor == 0
        || restart.pre_restart_window_high < restart.pre_restart_window_floor
        || (restart.pre_restart_window_bitmap & 1) == 0
        || restart.post_restart_window_floor == 0
        || restart.post_restart_window_high < restart.post_restart_window_floor
        || (restart.post_restart_window_bitmap & 1) == 0
    {
        return Err(format!(
            "uninitialized or empty replay window state across restart: pre=({},{},{:#x}) post=({},{},{:#x})",
            restart.pre_restart_window_floor,
            restart.pre_restart_window_high,
            restart.pre_restart_window_bitmap,
            restart.post_restart_window_floor,
            restart.post_restart_window_high,
            restart.post_restart_window_bitmap
        ));
    }
    Ok(())
}

struct PreFaultE2eSlices<'a> {
    expected_data_id: u32,
    expected_sender_counter: u64,
    expected_payload_bytes: &'a [u8],
    frame_bytes: &'a [u8],
    outer_metadata_bytes: &'a [u8],
}

fn verify_pre_fault_e2e_frame(
    fault: FaultInjectionKind,
    ev: &PreFaultE2eFrameEvidence,
    allow_unknown_meta_suffix: bool,
    detail: &str,
) -> Result<UAttributes<0, 0>, FailReason> {
    verify_pre_fault_e2e_slices(
        fault,
        PreFaultE2eSlices {
            expected_data_id: ev.expected_data_id,
            expected_sender_counter: ev.expected_sender_counter,
            expected_payload_bytes: &ev.expected_payload_bytes,
            frame_bytes: &ev.frame_bytes,
            outer_metadata_bytes: &ev.outer_metadata_bytes,
        },
        allow_unknown_meta_suffix,
        detail,
    )
}

fn verify_pre_fault_e2e_slices(
    fault: FaultInjectionKind,
    ev: PreFaultE2eSlices<'_>,
    allow_unknown_meta_suffix: bool,
    detail: &str,
) -> Result<UAttributes<0, 0>, FailReason> {
    if ev.outer_metadata_bytes.is_empty() {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault outer metadata bytes are empty ({detail})"),
        });
    }
    let mut decoded_meta = UAttributes::<0, 0>::EMPTY;
    if let Err(code) = ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(ev.outer_metadata_bytes, &mut decoded_meta)
    {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault outer metadata failed ProtobufAttributesCodec decode ({code:?}; {detail})"
            ),
        });
    }
    let attrs_ref = decoded_meta.as_attributes_ref();
    if let Err(err) = attrs_ref.validate(true) {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault outer metadata failed validation ({err:?}; {detail})"),
        });
    }
    if attrs_ref.kind != Some(UMessageType::Publish) {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault outer metadata kind is {:?}, expected Publish ({detail})",
                attrs_ref.kind
            ),
        });
    }
    let Some(enc) = attrs_ref.encoding else {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault outer metadata missing encoding ({detail})"),
        });
    };
    if !matches!(enc.class(), EncodingClass::PrivateUse) {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault outer metadata encoding 0x{:04x} is not private-use E2E ({detail})",
                enc.0
            ),
        });
    }
    let Some(source_uri) = attrs_ref.source else {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault outer metadata missing source topic ({detail})"),
        });
    };
    let derived_id = match derive_publish_data_id(source_uri, source_uri.resource_id()) {
        Ok(id) => id,
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!("pre-fault DataId derivation failed ({err}; {detail})"),
            });
        }
    };
    let expected_id = DataId::new(ev.expected_data_id);
    if derived_id != expected_id {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault DataId mismatch: metadata source derived 0x{:08x}, expected 0x{:08x} ({detail})",
                derived_id.raw, expected_id.raw
            ),
        });
    }
    let canonical_meta = match encode_attributes_wire(&decoded_meta) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "pre-fault outer metadata canonical re-encode failed ({err}; {detail})"
                ),
            });
        }
    };
    if allow_unknown_meta_suffix {
        if ev.outer_metadata_bytes.len() <= canonical_meta.len()
            || !ev.outer_metadata_bytes.starts_with(&canonical_meta)
        {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "unknown-metadata outer metadata is not canonical base plus trailing unknown field bytes (observed_len={}, canonical_len={}; {detail})",
                    ev.outer_metadata_bytes.len(),
                    canonical_meta.len()
                ),
            });
        }
        if let Err(err) =
            verify_unknown_uattributes_suffix(&ev.outer_metadata_bytes[canonical_meta.len()..])
        {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "unknown-metadata trailing suffix is not a well-formed schema-absent Protobuf field: {err} ({detail})"
                ),
            });
        }
    } else if ev.outer_metadata_bytes != canonical_meta.as_slice() {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault outer metadata is non-canonical (observed_len={}, canonical_len={}; {detail})",
                ev.outer_metadata_bytes.len(),
                canonical_meta.len()
            ),
        });
    }

    if ev.expected_sender_counter == 0 {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault expected_sender_counter must be >= 1 ({detail})"),
        });
    }
    if ev.expected_payload_bytes.is_empty() {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!("pre-fault expected_payload_bytes must be non-empty ({detail})"),
        });
    }

    let declared = [expected_id];
    let verified = match E2eProfile1::verify_serialized(
        FrameKind::Topic,
        expected_id,
        &declared,
        ev.frame_bytes,
    ) {
        Ok(v) => v,
        Err(err) => {
            return Err(FailReason::FalseGreenDetected {
                fault,
                detail: format!(
                    "pre-fault E2E frame failed E2eProfile1::verify_serialized with {err:?} (status={:?}, len={}; {detail})",
                    err.to_status_code(),
                    ev.frame_bytes.len()
                ),
            });
        }
    };
    if verified.data_id() != expected_id {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault E2E verified DataId 0x{:08x} != expected 0x{:08x} ({detail})",
                verified.data_id().raw,
                expected_id.raw
            ),
        });
    }
    let observed_counter = verified.stamp().counter.get();
    if observed_counter != ev.expected_sender_counter {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault E2E sender counter mismatch: expected {}, observed {} ({detail})",
                ev.expected_sender_counter, observed_counter
            ),
        });
    }
    if verified.payload() != ev.expected_payload_bytes {
        return Err(FailReason::FalseGreenDetected {
            fault,
            detail: format!(
                "pre-fault E2E plaintext payload mismatch: expected {} bytes, observed {} bytes ({detail})",
                ev.expected_payload_bytes.len(),
                verified.payload().len()
            ),
        });
    }
    Ok(decoded_meta)
}

#[derive(Clone, Copy)]
struct PositiveSubcaseContract<'a> {
    row_id: &'a str,
    row_category: RowCategory,
    protection: SubcaseProtection,
    expected_encoding_id: Option<u16>,
    expected_wire_extent: Option<usize>,
    expected_recipients: u32,
    api_pass_expectation: ApiPassExpectation,
    required_hops: usize,
    require_black_channel_frame_match: bool,
}

fn score_subcase(
    row_id: &str,
    row_category: RowCategory,
    req: SubcaseSpec,
    obs: &SubcaseObservation,
) -> Result<SubcaseScoreTotals, FailReason> {
    if obs.observed_sent == 0 {
        return Err(FailReason::ZeroSentAttempted {
            subcase_id: obs.subcase_id.clone(),
        });
    }

    match req.kind {
        SubcaseKind::PositiveDelivery {
            protection,
            expected_encoding_id,
            expected_wire_extent,
            expected_recipients,
            api_pass_expectation,
            required_hops,
            require_black_channel_frame_match,
        } => score_positive_subcase(
            obs,
            PositiveSubcaseContract {
                row_id,
                row_category,
                protection,
                expected_encoding_id,
                expected_wire_extent,
                expected_recipients,
                api_pass_expectation,
                required_hops,
                require_black_channel_frame_match,
            },
        ),
        SubcaseKind::NegativeRefusal {
            expected_cause,
            egress_rule,
            replay_rule,
        } => score_negative_subcase(obs, expected_cause, egress_rule, replay_rule),
    }
}

fn validate_protection_contract(
    obs: &SubcaseObservation,
    protection: SubcaseProtection,
    expected_encoding_id: Option<u16>,
) -> Result<(), FailReason> {
    let Some(observed_enc) = obs.observed_encoding_id else {
        return Err(FailReason::ProtectionContractMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "missing observed_encoding_id for '{}' subcase",
                protection.as_str()
            ),
        });
    };
    if let Some(required_enc) = expected_encoding_id
        && observed_enc != required_enc
    {
        return Err(FailReason::ProtectionContractMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "observed encoding 0x{observed_enc:04x} does not match catalog encoding 0x{required_enc:04x} for '{}'",
                protection.as_str()
            ),
        });
    }
    let enc_class = EncodingId(observed_enc).class();
    match protection {
        SubcaseProtection::Plain => {
            if matches!(enc_class, EncodingClass::PrivateUse) {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "plain subcase observed private-use encoding 0x{observed_enc:04x}"
                    ),
                });
            }
            if obs.observed_data_id.is_some() || obs.expected_data_id.is_some() {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "plain subcase must not carry E2E DataId (expected={:?}, observed={:?})",
                        obs.expected_data_id, obs.observed_data_id
                    ),
                });
            }
        }
        SubcaseProtection::E2eProfile1 => {
            if !matches!(enc_class, EncodingClass::PrivateUse) {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "e2e_profile1 subcase requires private-use encoding (0xF000..=0xFFFE), observed 0x{observed_enc:04x}"
                    ),
                });
            }
            let Some(expected_id) = obs.expected_data_id else {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: "e2e_profile1 subcase missing expected_data_id".to_owned(),
                });
            };
            let Some(observed_id) = obs.observed_data_id else {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: "e2e_profile1 subcase missing observed_data_id".to_owned(),
                });
            };
            if observed_id != expected_id {
                return Err(FailReason::ProtectionContractMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "e2e_profile1 DataId mismatch: expected 0x{expected_id:08x}, observed 0x{observed_id:08x}"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn compute_expected_wire_len(
    subcase_id: &str,
    expected_payload_bytes: &[u8],
    contract: PositiveSubcaseContract<'_>,
) -> Result<usize, FailReason> {
    match contract.expected_wire_extent {
        Some(fixed_extent) => Ok(fixed_extent),
        None => expected_payload_bytes
            .len()
            .checked_add(contract.protection.envelope_overhead_bytes())
            .ok_or_else(|| FailReason::HeldPointerIdentityMismatch {
                subcase_id: subcase_id.to_owned(),
                hop_id: String::new(),
                detail: "expected wire frame length overflow".to_owned(),
            }),
    }
}

fn validate_black_channel_frame(
    obs: &SubcaseObservation,
    expected_payload_bytes: &[u8],
    expected_wire_len: usize,
    contract: PositiveSubcaseContract<'_>,
    bc_opt: Option<&BlackChannelFrameEvidence>,
) -> Result<Option<(SequenceStamp, Option<UUID>)>, FailReason> {
    let Some(bc) = bc_opt else {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: "missing black_channel_frames evidence".to_owned(),
        });
    };
    if bc.first_shm_egress_bytes.len() != expected_wire_len
        || bc.last_shm_ingress_bytes.len() != expected_wire_len
    {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "black_channel_frames wire length mismatch: expected {expected_wire_len}, first_shm_egress_len={}, last_shm_ingress_len={}",
                bc.first_shm_egress_bytes.len(),
                bc.last_shm_ingress_bytes.len()
            ),
        });
    }
    if bc.first_shm_egress_bytes != bc.last_shm_ingress_bytes {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "first SHM egress ({} bytes) does not match last SHM ingress ({} bytes)",
                bc.first_shm_egress_bytes.len(),
                bc.last_shm_ingress_bytes.len()
            ),
        });
    }
    if contract.expected_wire_extent.is_none() {
        let overhead = contract.protection.envelope_overhead_bytes();
        let frame_payload = bc.first_shm_egress_bytes.get(overhead..);
        if frame_payload != Some(expected_payload_bytes) {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "black_channel_frames payload slice after {overhead}-byte envelope does not match expected {} application payload bytes",
                    expected_payload_bytes.len()
                ),
            });
        }
    }
    if bc.first_outer_metadata_bytes.is_empty() || bc.last_outer_metadata_bytes.is_empty() {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "black_channel_frames outer metadata slices must be non-empty (first_outer_metadata_len={}, last_outer_metadata_len={})",
                bc.first_outer_metadata_bytes.len(),
                bc.last_outer_metadata_bytes.len()
            ),
        });
    }
    if bc.first_outer_metadata_bytes != bc.last_outer_metadata_bytes {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "first outer metadata ({} bytes) does not match last outer metadata ({} bytes)",
                bc.first_outer_metadata_bytes.len(),
                bc.last_outer_metadata_bytes.len()
            ),
        });
    }
    let mut decoded_meta = UAttributes::<0, 0>::EMPTY;
    if let Err(code) = ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(&bc.first_outer_metadata_bytes, &mut decoded_meta)
    {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "black_channel_frames outer metadata failed ProtobufAttributesCodec decode ({code:?})"
            ),
        });
    }
    let attrs_ref = decoded_meta.as_attributes_ref();
    if let Err(err) = attrs_ref.validate(true) {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!("black_channel_frames decoded UAttributes invalid ({err:?})"),
        });
    }
    match encode_attributes_wire(&decoded_meta) {
        Ok(canonical) if canonical == bc.first_outer_metadata_bytes => {}
        Ok(canonical) => {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "black_channel_frames outer metadata is non-canonical (observed={}, canonical={})",
                    bc.first_outer_metadata_bytes.len(),
                    canonical.len()
                ),
            });
        }
        Err(err) => {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: format!("black_channel_frames canonical metadata re-encode failed ({err})"),
            });
        }
    }
    if attrs_ref.encoding.map(|e| e.0) != obs.observed_encoding_id {
        return Err(FailReason::BlackChannelFrameMissingOrMismatch {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "black_channel_frames decoded metadata encoding {:?} does not match observed_encoding_id {:?}",
                attrs_ref.encoding.map(|e| e.0),
                obs.observed_encoding_id
            ),
        });
    }
    if contract.protection == SubcaseProtection::E2eProfile1
        && contract.expected_wire_extent.is_none()
    {
        let expected_id = DataId::new(obs.expected_data_id.unwrap_or(0));
        if let Some(source_uri) = attrs_ref.source {
            match derive_publish_data_id(source_uri, source_uri.resource_id()) {
                Ok(derived) if derived == expected_id => {}
                Ok(derived) => {
                    return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                        subcase_id: obs.subcase_id.clone(),
                        detail: format!(
                            "black_channel_frames metadata source derived DataId 0x{:08x} != expected 0x{:08x}",
                            derived.raw, expected_id.raw
                        ),
                    });
                }
                Err(err) => {
                    return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                        subcase_id: obs.subcase_id.clone(),
                        detail: format!("black_channel_frames DataId derivation failed ({err})"),
                    });
                }
            }
        }
        let declared = [expected_id];
        let verified = match E2eProfile1::verify_serialized(
            FrameKind::Topic,
            expected_id,
            &declared,
            &bc.first_shm_egress_bytes,
        ) {
            Ok(v) => v,
            Err(err) => {
                return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "black_channel_frames failed E2eProfile1::verify_serialized ({err:?})"
                    ),
                });
            }
        };
        if verified.data_id() != expected_id
            || verified.stamp().counter.get() == 0
            || verified.payload() != expected_payload_bytes
        {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: "black_channel_frames verified E2E DataId, counter, or plaintext payload mismatch"
                    .to_owned(),
            });
        }
        return Ok(Some((verified.stamp(), attrs_ref.id)));
    }
    Ok(None)
}

fn score_positive_subcase(
    obs: &SubcaseObservation,
    contract: PositiveSubcaseContract<'_>,
) -> Result<SubcaseScoreTotals, FailReason> {
    if obs.deliveries.is_empty() {
        return Err(FailReason::ZeroDeliveriesOnPositiveRow {
            subcase_id: obs.subcase_id.clone(),
        });
    }
    if let Some(observed_cause) = obs.observed_refusal_cause {
        return Err(FailReason::UnexpectedRefusalOnPositiveRow {
            subcase_id: obs.subcase_id.clone(),
            observed_cause,
        });
    }
    if obs.expected_payload_bytes.is_empty() {
        return Err(FailReason::ZeroBytesOnPositiveRow {
            subcase_id: obs.subcase_id.clone(),
        });
    }

    validate_protection_contract(obs, contract.protection, contract.expected_encoding_id)?;

    let require_qm_restart =
        obs.subcase_id == "black_channel_replay_survives_qm_restart" || obs.qm_restart.is_some();
    if require_qm_restart && obs.observed_sent < 2 {
        return Err(FailReason::QmRestartInvariantViolated {
            subcase_id: obs.subcase_id.clone(),
            detail: format!(
                "QM restart subcase requires at least 2 transmitted frames (pre-restart + post-restart), observed_sent={}",
                obs.observed_sent
            ),
        });
    }

    let require_held_egress = contract.row_category == RowCategory::CrossDomainBlackChannel
        && matches!(contract.row_id, "M08" | "M09");
    let use_per_frame = obs.observed_sent > 1 || !obs.frame_observations.is_empty();
    let mut totals = SubcaseScoreTotals::default();
    let mut per_recipient: BTreeMap<&str, u32> = BTreeMap::new();
    let mut verified_bytes: usize = 0;
    let mut verified_stamps: Vec<Option<(SequenceStamp, Option<UUID>)>> = Vec::new();

    if use_per_frame {
        if obs.frame_observations.len() != usize::try_from(obs.observed_sent).unwrap_or(usize::MAX)
        {
            return Err(FailReason::PerFrameObservationMismatch {
                subcase_id: obs.subcase_id.clone(),
                expected_frames: obs.observed_sent,
                observed_frames: obs.frame_observations.len(),
            });
        }
        if obs.expected_payload_bytes != obs.frame_observations[0].expected_payload_bytes {
            return Err(FailReason::PayloadMismatch {
                subcase_id: obs.subcase_id.clone(),
                recipient_id: "frame-0".to_owned(),
                expected_len: obs.expected_payload_bytes.len(),
                observed_len: obs.frame_observations[0].expected_payload_bytes.len(),
            });
        }
        if contract.require_black_channel_frame_match
            && (obs.black_channel_frames.is_none()
                || obs.black_channel_frames != obs.frame_observations[0].black_channel_frames)
        {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: "top-level black_channel_frames missing or inconsistent with frame 0"
                    .to_owned(),
            });
        }

        let mut canonical_hop_ids: Option<Vec<&str>> = None;
        let mut flat_delivery_idx = 0_usize;
        for (frame_idx, frame) in obs.frame_observations.iter().enumerate() {
            if frame.expected_payload_bytes.is_empty() {
                return Err(FailReason::ZeroBytesOnPositiveRow {
                    subcase_id: obs.subcase_id.clone(),
                });
            }
            if frame.deliveries.is_empty() {
                return Err(FailReason::ZeroDeliveriesOnPositiveRow {
                    subcase_id: obs.subcase_id.clone(),
                });
            }
            let mut frame_recipients: BTreeSet<&str> = BTreeSet::new();
            for delivery in &frame.deliveries {
                if delivery.recipient_id.trim().is_empty() {
                    return Err(FailReason::EmptyRecipientId {
                        subcase_id: obs.subcase_id.clone(),
                    });
                }
                if delivery.observed_payload_bytes.is_empty() {
                    return Err(FailReason::ZeroBytesOnPositiveRow {
                        subcase_id: obs.subcase_id.clone(),
                    });
                }
                if delivery.observed_payload_bytes != frame.expected_payload_bytes {
                    return Err(FailReason::PayloadMismatch {
                        subcase_id: obs.subcase_id.clone(),
                        recipient_id: delivery.recipient_id.clone(),
                        expected_len: frame.expected_payload_bytes.len(),
                        observed_len: delivery.observed_payload_bytes.len(),
                    });
                }
                if obs.deliveries.get(flat_delivery_idx) != Some(delivery) {
                    return Err(FailReason::DeliveryCountMismatch {
                        subcase_id: obs.subcase_id.clone(),
                        sent: obs.observed_sent,
                        expected_deliveries: obs
                            .observed_sent
                            .saturating_mul(contract.expected_recipients),
                        delivered: u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX),
                    });
                }
                flat_delivery_idx = flat_delivery_idx.saturating_add(1);
                if !frame_recipients.insert(delivery.recipient_id.as_str()) {
                    return Err(FailReason::DuplicateRecipientDelivery {
                        subcase_id: obs.subcase_id.clone(),
                        recipient_id: delivery.recipient_id.clone(),
                        expected_per_recipient: 1,
                        observed_for_recipient: 2,
                    });
                }
                let count = per_recipient
                    .entry(delivery.recipient_id.as_str())
                    .or_insert(0);
                *count = count.saturating_add(1);
                verified_bytes =
                    verified_bytes.saturating_add(delivery.observed_payload_bytes.len());
            }

            let frame_delivered = u32::try_from(frame.deliveries.len()).unwrap_or(u32::MAX);
            if frame_delivered != contract.expected_recipients
                || frame_recipients.len() != contract.expected_recipients as usize
            {
                return Err(FailReason::DeliveryCountMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    sent: 1,
                    expected_deliveries: contract.expected_recipients,
                    delivered: frame_delivered,
                });
            }

            let expected_wire_len = compute_expected_wire_len(
                &obs.subcase_id,
                &frame.expected_payload_bytes,
                contract,
            )?;
            let frame_hop_ids: Vec<&str> = frame
                .hop_instrumentation
                .iter()
                .map(|h| h.hop_id.trim())
                .collect();
            if let Some(ref expected_ids) = canonical_hop_ids {
                if &frame_hop_ids != expected_ids {
                    return Err(FailReason::ApiPassCountMismatch {
                        subcase_id: obs.subcase_id.clone(),
                        hop_id: frame_hop_ids
                            .first()
                            .copied()
                            .unwrap_or_default()
                            .to_owned(),
                        detail: format!(
                            "frame {frame_idx} hop_ids {frame_hop_ids:?} disagree with frame 0 hop_ids {expected_ids:?}"
                        ),
                    });
                }
            } else {
                canonical_hop_ids = Some(frame_hop_ids);
            }

            let frame_totals = validate_positive_hop_instrumentation(
                &obs.subcase_id,
                HopValidationSpec {
                    row_category: contract.row_category,
                    require_held_egress,
                    required_hops: contract.required_hops,
                    expectation: contract.api_pass_expectation,
                    expected_sent: 1,
                    expected_deliveries: contract.expected_recipients,
                    expected_wire_len,
                },
                &frame.hop_instrumentation,
            )?;
            totals.max_hot_alloc_calls = totals
                .max_hot_alloc_calls
                .max(frame_totals.max_hot_alloc_calls);
            totals.tx_slot_writes = totals
                .tx_slot_writes
                .saturating_add(frame_totals.tx_slot_writes);
            totals.rx_payload_borrows = totals
                .rx_payload_borrows
                .saturating_add(frame_totals.rx_payload_borrows);
            totals.rx_copy_out_calls = totals
                .rx_copy_out_calls
                .saturating_add(frame_totals.rx_copy_out_calls);
            totals.held_pointer_identities_verified = totals
                .held_pointer_identities_verified
                .saturating_add(frame_totals.held_pointer_identities_verified);

            if contract.require_black_channel_frame_match {
                let stamp = validate_black_channel_frame(
                    obs,
                    &frame.expected_payload_bytes,
                    expected_wire_len,
                    contract,
                    frame.black_channel_frames.as_ref(),
                )?;
                verified_stamps.push(stamp);
            }
        }
        if flat_delivery_idx != obs.deliveries.len() {
            return Err(FailReason::DeliveryCountMismatch {
                subcase_id: obs.subcase_id.clone(),
                sent: obs.observed_sent,
                expected_deliveries: obs
                    .observed_sent
                    .saturating_mul(contract.expected_recipients),
                delivered: u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX),
            });
        }
    } else {
        for delivery in &obs.deliveries {
            if delivery.recipient_id.trim().is_empty() {
                return Err(FailReason::EmptyRecipientId {
                    subcase_id: obs.subcase_id.clone(),
                });
            }
            if delivery.observed_payload_bytes.is_empty() {
                return Err(FailReason::ZeroBytesOnPositiveRow {
                    subcase_id: obs.subcase_id.clone(),
                });
            }
            if delivery.observed_payload_bytes != obs.expected_payload_bytes {
                return Err(FailReason::PayloadMismatch {
                    subcase_id: obs.subcase_id.clone(),
                    recipient_id: delivery.recipient_id.clone(),
                    expected_len: obs.expected_payload_bytes.len(),
                    observed_len: delivery.observed_payload_bytes.len(),
                });
            }
            let count = per_recipient
                .entry(delivery.recipient_id.as_str())
                .or_insert(0);
            *count = count.saturating_add(1);
            verified_bytes = verified_bytes.saturating_add(delivery.observed_payload_bytes.len());
        }
    }

    for (&recipient, &count) in &per_recipient {
        if count > obs.observed_sent {
            return Err(FailReason::DuplicateRecipientDelivery {
                subcase_id: obs.subcase_id.clone(),
                recipient_id: recipient.to_owned(),
                expected_per_recipient: obs.observed_sent,
                observed_for_recipient: count,
            });
        }
    }

    let expected_deliveries = obs
        .observed_sent
        .saturating_mul(contract.expected_recipients);
    let observed_deliveries = u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX);
    let distinct_recipients = per_recipient.len();

    if contract.expected_recipients > 1
        && (distinct_recipients < contract.expected_recipients as usize
            || observed_deliveries < expected_deliveries
            || per_recipient.values().any(|&c| c != obs.observed_sent))
    {
        return Err(FailReason::IncompleteFanout {
            subcase_id: obs.subcase_id.clone(),
            expected_recipients: contract.expected_recipients,
            observed_distinct_recipients: distinct_recipients,
            expected_deliveries,
            observed_deliveries,
        });
    }

    if observed_deliveries != expected_deliveries
        || distinct_recipients != contract.expected_recipients as usize
    {
        return Err(FailReason::DeliveryCountMismatch {
            subcase_id: obs.subcase_id.clone(),
            sent: obs.observed_sent,
            expected_deliveries,
            delivered: observed_deliveries,
        });
    }

    if !use_per_frame {
        let expected_wire_len =
            compute_expected_wire_len(&obs.subcase_id, &obs.expected_payload_bytes, contract)?;
        totals = validate_positive_hop_instrumentation(
            &obs.subcase_id,
            HopValidationSpec {
                row_category: contract.row_category,
                require_held_egress,
                required_hops: contract.required_hops,
                expectation: contract.api_pass_expectation,
                expected_sent: obs.observed_sent,
                expected_deliveries,
                expected_wire_len,
            },
            &obs.hop_instrumentation,
        )?;
        if contract.require_black_channel_frame_match {
            let stamp = validate_black_channel_frame(
                obs,
                &obs.expected_payload_bytes,
                expected_wire_len,
                contract,
                obs.black_channel_frames.as_ref(),
            )?;
            verified_stamps.push(stamp);
        }
    }

    if require_qm_restart {
        let Some(restart) = obs.qm_restart else {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: "missing qm_restart evidence for QM restart subcase".to_owned(),
            });
        };
        validate_qm_restart_pids(&restart).map_err(|detail| {
            FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail,
            }
        })?;
        if restart.post_restart_window_floor != restart.pre_restart_window_floor
            || restart.post_restart_window_high <= restart.pre_restart_window_high
        {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "persistent replay window reset or failed to advance across QM restart: pre=({},{}) post=({},{})",
                    restart.pre_restart_window_floor,
                    restart.pre_restart_window_high,
                    restart.post_restart_window_floor,
                    restart.post_restart_window_high
                ),
            });
        }
        let expected_recipient = format!("sub-pid-{}", restart.persistent_receiver_pid);
        if obs
            .deliveries
            .iter()
            .any(|d| d.recipient_id != expected_recipient)
        {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "delivery recipient_id did not match persistent safety receiver '{expected_recipient}'"
                ),
            });
        }
        if verified_stamps.len() != obs.frame_observations.len() || verified_stamps.len() < 2 {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "expected verified E2E stamps for all {} frames, observed {}",
                    obs.frame_observations.len(),
                    verified_stamps.len()
                ),
            });
        }
        let mut seen_uuids: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut parsed_stamps: Vec<SequenceStamp> = Vec::with_capacity(verified_stamps.len());
        for (idx, entry) in verified_stamps.iter().enumerate() {
            let Some((stamp, Some(uuid))) = *entry else {
                return Err(FailReason::QmRestartInvariantViolated {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "missing verified E2E stamp or outer UUID on frame {idx} across QM restart"
                    ),
                });
            };
            if !seen_uuids.insert((uuid.msb(), uuid.lsb())) {
                return Err(FailReason::QmRestartInvariantViolated {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "duplicate outer UUID observed on frame {idx} across QM restart"
                    ),
                });
            }
            parsed_stamps.push(stamp);
        }
        let first_stamp = parsed_stamps[0];
        let mut expected_win = ReplayWindow::start(first_stamp.counter);
        let expected_pre = (
            expected_win.floor().get(),
            expected_win.high().get(),
            expected_win.seen_mask(),
        );
        let observed_pre = (
            restart.pre_restart_window_floor,
            restart.pre_restart_window_high,
            restart.pre_restart_window_bitmap,
        );
        if observed_pre != expected_pre {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "pre-restart replay window state {observed_pre:?} disagrees with frame 0 counter {} expected state {expected_pre:?}",
                    first_stamp.counter.get()
                ),
            });
        }
        for (idx, &stamp) in parsed_stamps.iter().enumerate().skip(1) {
            if stamp.incarnation != first_stamp.incarnation {
                return Err(FailReason::QmRestartInvariantViolated {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "frame {idx} E2E incarnation 0x{:020x} disagrees with frame 0 incarnation 0x{:020x}",
                        stamp.incarnation.get(),
                        first_stamp.incarnation.get()
                    ),
                });
            }
            if let Err(refusal) = expected_win.judge(ReplayRoute::Topic, stamp.counter) {
                return Err(FailReason::QmRestartInvariantViolated {
                    subcase_id: obs.subcase_id.clone(),
                    detail: format!(
                        "frame {idx} E2E counter {} refused by persistent ReplayWindow ({refusal:?})",
                        stamp.counter.get()
                    ),
                });
            }
        }
        let expected_post = (
            expected_win.floor().get(),
            expected_win.high().get(),
            expected_win.seen_mask(),
        );
        let observed_post = (
            restart.post_restart_window_floor,
            restart.post_restart_window_high,
            restart.post_restart_window_bitmap,
        );
        if observed_post != expected_post {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "post-restart replay window state {observed_post:?} disagrees with verified frame progression expected state {expected_post:?}"
                ),
            });
        }
        if obs.subcase_id == "black_channel_replay_survives_qm_restart" && obs.observed_sent != 2 {
            return Err(FailReason::QmRestartInvariantViolated {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "QM restart subcase '{}' requires exactly 2 transmitted frames (pre-restart + post-restart), observed_sent={}",
                    obs.subcase_id, obs.observed_sent
                ),
            });
        }
    }

    totals.deliveries = observed_deliveries;
    totals.bytes = verified_bytes;
    Ok(totals)
}

fn score_negative_subcase(
    obs: &SubcaseObservation,
    expected_cause: crate::model::RefusalCause,
    egress_rule: RefusalEgressRule,
    replay_rule: ReplayWindowRule,
) -> Result<SubcaseScoreTotals, FailReason> {
    if !obs.deliveries.is_empty() {
        let delivered_count = u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX);
        return Err(FailReason::UnexpectedDelivery {
            subcase_id: obs.subcase_id.clone(),
            delivered_count,
        });
    }

    let _ = validate_hop_ids(&obs.subcase_id, &obs.hop_instrumentation)?;
    for hop in &obs.hop_instrumentation {
        if egress_rule == RefusalEgressRule::ZeroEgressBytes
            && (hop.rx_copy_payload_into_calls > 0 || hop.tx_commit_calls > 0)
        {
            return Err(FailReason::ApiPassBudgetExceeded {
                subcase_id: obs.subcase_id.clone(),
                hop_id: hop.hop_id.clone(),
                detail: format!(
                    "zero-egress refusal observed tx_commit_calls={} rx_copy_payload_into_calls={}",
                    hop.tx_commit_calls, hop.rx_copy_payload_into_calls
                ),
            });
        }
    }

    if egress_rule == RefusalEgressRule::ZeroEgressBytes && obs.observed_egress_bytes > 0 {
        return Err(FailReason::EgressBytesNotZero {
            subcase_id: obs.subcase_id.clone(),
            observed_bytes: obs.observed_egress_bytes,
        });
    }

    match obs.observed_refusal_cause {
        None => {
            return Err(FailReason::MissingRefusalCause {
                subcase_id: obs.subcase_id.clone(),
                expected_cause,
            });
        }
        Some(observed_cause) if observed_cause != expected_cause => {
            return Err(FailReason::RefusalCauseMismatch {
                subcase_id: obs.subcase_id.clone(),
                expected_cause,
                observed_cause,
            });
        }
        Some(_) => {}
    }

    if replay_rule == ReplayWindowRule::MustRemainIntact {
        let intact = obs.replay_window.is_some_and(|snap| {
            snap.before_high_water == snap.after_high_water
                && snap.before_bitmap == snap.after_bitmap
                && (snap.before_bitmap & 1) == 1
        });
        if !intact {
            return Err(FailReason::ReplayStateMutatedOrUnobserved {
                subcase_id: obs.subcase_id.clone(),
            });
        }
    }

    Ok(SubcaseScoreTotals::default())
}

fn validate_hop_ids<'a>(
    subcase_id: &str,
    hops: &'a [HopInstrumentation],
) -> Result<BTreeSet<&'a str>, FailReason> {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    for hop in hops {
        let normalized = hop.hop_id.trim();
        if normalized.is_empty() {
            return Err(FailReason::EmptyHopId {
                subcase_id: subcase_id.to_owned(),
            });
        }
        if !seen.insert(normalized) {
            return Err(FailReason::DuplicateHopId {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
            });
        }
    }
    Ok(seen)
}

#[derive(Clone, Copy)]
struct HopValidationSpec {
    row_category: RowCategory,
    require_held_egress: bool,
    required_hops: usize,
    expectation: ApiPassExpectation,
    expected_sent: u32,
    expected_deliveries: u32,
    expected_wire_len: usize,
}

fn validate_positive_hop_instrumentation(
    subcase_id: &str,
    spec: HopValidationSpec,
    hops: &[HopInstrumentation],
) -> Result<SubcaseScoreTotals, FailReason> {
    if hops.len() != spec.required_hops {
        return Err(FailReason::HopInstrumentationCountMismatch {
            subcase_id: subcase_id.to_owned(),
            expected_hops: spec.required_hops,
            observed_hops: hops.len(),
        });
    }
    let _ = validate_hop_ids(subcase_id, hops)?;
    let mut totals = SubcaseScoreTotals::default();
    let mut all_origins: BTreeSet<u32> = BTreeSet::new();

    for (hop_idx, hop) in hops.iter().enumerate() {
        if hop.sender_origin == 0
            || hop.receiver_origin == 0
            || hop.sender_origin == hop.receiver_origin
        {
            return Err(FailReason::DuplicateOrInvalidOrigin {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                sender_origin: hop.sender_origin,
                receiver_origin: hop.receiver_origin,
            });
        }
        if (matches!(
            spec.expectation,
            ApiPassExpectation::SourceAccessToHeld { .. }
        ) || spec.row_category == RowCategory::CrossDomainBlackChannel)
            && (!all_origins.insert(hop.sender_origin) || !all_origins.insert(hop.receiver_origin))
        {
            return Err(FailReason::DuplicateOrInvalidOrigin {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                sender_origin: hop.sender_origin,
                receiver_origin: hop.receiver_origin,
            });
        }

        let tx_disposed = hop.tx_commit_calls.checked_add(hop.tx_abort_calls);
        let tx_ok = hop.tx_prepare_calls >= 1
            && hop.tx_reserve_calls >= 1
            && hop.tx_slot_mut_calls >= 1
            && hop.tx_commit_calls == spec.expected_sent
            && tx_disposed == Some(hop.tx_reserve_calls);
        let rx_read_ok = hop.rx_payload_borrow_calls >= 1 || hop.rx_copy_payload_into_calls >= 1;
        let rx_poll_ok = if spec.expected_deliveries == 1 {
            hop.rx_poll_hits == 1
        } else {
            hop.rx_poll_hits >= 1
        };
        let rx_ok = hop.rx_prepare_calls >= 1
            && rx_poll_ok
            && rx_read_ok
            && hop.rx_release_calls >= 1
            && hop.rx_release_calls == hop.rx_poll_hits;
        if !tx_ok || !rx_ok {
            return Err(FailReason::UnverifiedTraitPath {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                detail: format!(
                    "tx(prepare={},reserve={},slot_mut={},commit={},abort={}) rx(prepare={},poll_hits={},payload={},copy_out={},release={})",
                    hop.tx_prepare_calls,
                    hop.tx_reserve_calls,
                    hop.tx_slot_mut_calls,
                    hop.tx_commit_calls,
                    hop.tx_abort_calls,
                    hop.rx_prepare_calls,
                    hop.rx_poll_hits,
                    hop.rx_payload_borrow_calls,
                    hop.rx_copy_payload_into_calls,
                    hop.rx_release_calls,
                ),
            });
        }

        if hop.tx_hot_alloc_calls > 0 || hop.rx_hot_alloc_calls > 0 {
            return Err(FailReason::HotWindowAllocationDetected {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                tx_hot_alloc_calls: hop.tx_hot_alloc_calls,
                rx_hot_alloc_calls: hop.rx_hot_alloc_calls,
            });
        }

        let ptr_verified = check_api_pass_expectation(subcase_id, hop_idx, hop, spec)?;
        totals.max_hot_alloc_calls = totals
            .max_hot_alloc_calls
            .max(hop.tx_hot_alloc_calls)
            .max(hop.rx_hot_alloc_calls);
        totals.tx_slot_writes = totals.tx_slot_writes.saturating_add(hop.tx_slot_mut_calls);
        totals.rx_payload_borrows = totals
            .rx_payload_borrows
            .saturating_add(hop.rx_payload_borrow_calls);
        totals.rx_copy_out_calls = totals
            .rx_copy_out_calls
            .saturating_add(hop.rx_copy_payload_into_calls);
        if ptr_verified {
            totals.held_pointer_identities_verified =
                totals.held_pointer_identities_verified.saturating_add(1);
        }
    }
    Ok(totals)
}

fn require_held_pointer_identity(
    subcase_id: &str,
    hop: &HopInstrumentation,
    expected_wire_len: usize,
) -> Result<(), FailReason> {
    let Some(obs) = hop.held_pointer_identity else {
        return Err(FailReason::HeldPointerIdentityMismatch {
            subcase_id: subcase_id.to_owned(),
            hop_id: hop.hop_id.clone(),
            detail: "missing held_pointer_identity observation".to_owned(),
        });
    };
    if !obs.matches_held_loan_extent(expected_wire_len) {
        return Err(FailReason::HeldPointerIdentityMismatch {
            subcase_id: subcase_id.to_owned(),
            hop_id: hop.hop_id.clone(),
            detail: format!(
                "borrowed_ptr_addr=0x{:x}, evidence_payload_base=0x{:x}, evidence_payload_align={}, evidence_extent={}, observed_len={}, evidence_initialized_len={}, expected_wire_len={expected_wire_len}",
                obs.borrowed_ptr_addr,
                obs.evidence_payload_base,
                obs.evidence_payload_align,
                obs.evidence_extent,
                obs.observed_len,
                obs.evidence_initialized_len
            ),
        });
    }
    Ok(())
}

fn require_rx_access_class(
    subcase_id: &str,
    hop: &HopInstrumentation,
    expected: LoanAccessClass,
) -> Result<(), FailReason> {
    let ok = match expected {
        LoanAccessClass::SourceAccess => {
            hop.rx_source_access_evidence_calls >= 1 && hop.rx_held_evidence_calls == 0
        }
        LoanAccessClass::Held => {
            hop.rx_held_evidence_calls >= 1 && hop.rx_source_access_evidence_calls == 0
        }
    };
    if !ok {
        let label = match expected {
            LoanAccessClass::SourceAccess => "SourceAccess",
            LoanAccessClass::Held => "Held",
        };
        return Err(FailReason::LoanAccessClassMismatch {
            subcase_id: subcase_id.to_owned(),
            hop_id: hop.hop_id.clone(),
            detail: format!(
                "expected >= 1 {label} lease_evidence call and 0 opposite-class calls, observed held={} source_access={}",
                hop.rx_held_evidence_calls, hop.rx_source_access_evidence_calls
            ),
        });
    }
    Ok(())
}

fn check_api_pass_expectation(
    subcase_id: &str,
    hop_idx: usize,
    hop: &HopInstrumentation,
    spec: HopValidationSpec,
) -> Result<bool, FailReason> {
    match spec.expectation {
        ApiPassExpectation::ZeroCopyHeld => {
            if hop.rx_copy_payload_into_calls > 0 {
                return Err(FailReason::ApiPassBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "ZeroCopyHeld requires 0 rx_copy_payload_into_calls, observed {}",
                        hop.rx_copy_payload_into_calls
                    ),
                });
            }
            if hop.rx_payload_borrow_calls != spec.expected_deliveries {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "ZeroCopyHeld requires rx_payload_borrow_calls == {}, observed {}",
                        spec.expected_deliveries, hop.rx_payload_borrow_calls
                    ),
                });
            }
            require_rx_access_class(subcase_id, hop, LoanAccessClass::Held)?;
            require_held_pointer_identity(subcase_id, hop, spec.expected_wire_len)?;
            Ok(true)
        }
        ApiPassExpectation::SingleWriteBoundedSlot => {
            if hop.tx_slot_mut_calls != spec.expected_sent {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "SingleWriteBoundedSlot requires tx_slot_mut_calls == {}, observed {}",
                        spec.expected_sent, hop.tx_slot_mut_calls
                    ),
                });
            }
            if hop.rx_copy_payload_into_calls > 0 {
                return Err(FailReason::ApiPassBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "SingleWriteBoundedSlot Held read requires 0 rx_copy_payload_into_calls, observed {}",
                        hop.rx_copy_payload_into_calls
                    ),
                });
            }
            if hop.rx_payload_borrow_calls != spec.expected_deliveries {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "SingleWriteBoundedSlot requires rx_payload_borrow_calls == {}, observed {}",
                        spec.expected_deliveries, hop.rx_payload_borrow_calls
                    ),
                });
            }
            require_rx_access_class(subcase_id, hop, LoanAccessClass::Held)?;
            require_held_pointer_identity(subcase_id, hop, spec.expected_wire_len)?;
            Ok(true)
        }
        ApiPassExpectation::SourceAccessToHeld {
            expected_copy_out_calls,
        } => {
            if hop_idx == 0 {
                if hop.rx_copy_payload_into_calls != expected_copy_out_calls {
                    return Err(FailReason::ApiPassCountMismatch {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "SourceAccess ingress hop requires exactly {expected_copy_out_calls} rx_copy_payload_into_calls, observed {}",
                            hop.rx_copy_payload_into_calls
                        ),
                    });
                }
                if hop.rx_payload_borrow_calls != 0 {
                    return Err(FailReason::ApiPassBudgetExceeded {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "SourceAccess ingress hop forbids Rx::payload borrows, observed {}",
                            hop.rx_payload_borrow_calls
                        ),
                    });
                }
                require_rx_access_class(subcase_id, hop, LoanAccessClass::SourceAccess)?;
                Ok(false)
            } else {
                if hop.rx_copy_payload_into_calls > 0 {
                    return Err(FailReason::ApiPassBudgetExceeded {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Held egress hop requires 0 rx_copy_payload_into_calls, observed {}",
                            hop.rx_copy_payload_into_calls
                        ),
                    });
                }
                if hop.rx_payload_borrow_calls != spec.expected_deliveries {
                    return Err(FailReason::ApiPassCountMismatch {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Held egress hop requires rx_payload_borrow_calls == {}, observed {}",
                            spec.expected_deliveries, hop.rx_payload_borrow_calls
                        ),
                    });
                }
                require_rx_access_class(subcase_id, hop, LoanAccessClass::Held)?;
                require_held_pointer_identity(subcase_id, hop, spec.expected_wire_len)?;
                Ok(true)
            }
        }
        ApiPassExpectation::MaxCopyOut { max_copy_out_calls } => {
            if hop.rx_copy_payload_into_calls > max_copy_out_calls {
                return Err(FailReason::ApiPassBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "observed {} rx_copy_payload_into_calls, max allowed {max_copy_out_calls} per frame per hop",
                        hop.rx_copy_payload_into_calls
                    ),
                });
            }
            if spec.row_category == RowCategory::CrossDomainBlackChannel && hop_idx == 0 {
                require_rx_access_class(subcase_id, hop, LoanAccessClass::SourceAccess)?;
                if hop.rx_payload_borrow_calls != 0 {
                    return Err(FailReason::ApiPassBudgetExceeded {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Black-Channel SourceAccess ingress hop forbids Rx::payload borrows, observed {}",
                            hop.rx_payload_borrow_calls
                        ),
                    });
                }
                return Ok(false);
            }
            if spec.require_held_egress && hop_idx == 1 {
                if hop.rx_copy_payload_into_calls > 0 {
                    return Err(FailReason::ApiPassBudgetExceeded {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Black-Channel Held safety egress hop requires 0 rx_copy_payload_into_calls, observed {}",
                            hop.rx_copy_payload_into_calls
                        ),
                    });
                }
                if hop.rx_payload_borrow_calls != spec.expected_deliveries {
                    return Err(FailReason::ApiPassCountMismatch {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Black-Channel Held safety egress hop requires rx_payload_borrow_calls == {}, observed {}",
                            spec.expected_deliveries, hop.rx_payload_borrow_calls
                        ),
                    });
                }
                require_rx_access_class(subcase_id, hop, LoanAccessClass::Held)?;
                require_held_pointer_identity(subcase_id, hop, spec.expected_wire_len)?;
                return Ok(true);
            }
            if hop.rx_payload_borrow_calls > 0 {
                if hop.rx_copy_payload_into_calls > 0 {
                    return Err(FailReason::ApiPassBudgetExceeded {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Held hop borrowed payload {} time(s) and also invoked rx_copy_payload_into {} time(s) (expected 0 copy-outs on Held hop)",
                            hop.rx_payload_borrow_calls, hop.rx_copy_payload_into_calls
                        ),
                    });
                }
                if hop.rx_payload_borrow_calls != spec.expected_deliveries {
                    return Err(FailReason::ApiPassCountMismatch {
                        subcase_id: subcase_id.to_owned(),
                        hop_id: hop.hop_id.clone(),
                        detail: format!(
                            "Held hop requires rx_payload_borrow_calls == {}, observed {}",
                            spec.expected_deliveries, hop.rx_payload_borrow_calls
                        ),
                    });
                }
                require_rx_access_class(subcase_id, hop, LoanAccessClass::Held)?;
                require_held_pointer_identity(subcase_id, hop, spec.expected_wire_len)?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        ApiPassExpectation::ZeroEgressBytes | ApiPassExpectation::ZeroDelivery => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::MATRIX_ROW_COUNT;
    use crate::instrumentation::PointerIdentityObservation;
    use crate::model::{
        AbortScrubEvidence, BitFlipEvidence, BlackChannelFrameEvidence, CancelRecoveryEvidence,
        CapabilityConformanceStatus, DeliveryObservation, FaultCheckEvidence, FrameObservation,
        HopInstrumentation, KeyMutationEvidence, MidCopySourceMutationEvidence, QmRestartEvidence,
        RefusalCause, ReplayRestartEvidence, ReplayWindowSnapshot, RowCategory,
        STANDING_DISCLOSURES, TraitOp, TraitPathRefusalEvidence, TraitRefusalOutcome,
        VerificationStatus, VerificationTool, WrongDataIdEvidence,
    };
    use crate::wires::e2e::{
        PROTOBUF_E2E_PROFILE1_ENCODING, derive_publish_data_id, topic_payload_flip_offset,
    };
    use crate::wires::native::{
        NATIVE_PADDING_OFFSET_A, build_native_value_bytes, expected_covered_span_bytes,
        seal_native_protected_frame,
    };
    use crate::wires::protobuf::{
        PROTOBUF_ENCODING, build_publish_attributes, build_topic_uri, encode_attributes_wire,
        uuid_v7_at_ms,
    };
    use up_wire_e2e::{Incarnation, OriginKind, SequenceCounter, SequenceStamp, StartMillis};

    fn test_default_data_id(resource_id: u16) -> DataId {
        let topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, resource_id).expect("topic");
        derive_publish_data_id(&topic, resource_id).expect("derive data id")
    }

    fn test_sealed_e2e_topic_frame_with_incarnation(
        data_id: DataId,
        counter: u64,
        incarnation: Incarnation,
        payload: &[u8],
    ) -> Vec<u8> {
        let seq = SequenceCounter::new(counter).expect("counter");
        let stamp = SequenceStamp::new(seq, incarnation);
        let header = E2eProfile1::protect_origin(OriginKind::Topic, data_id, stamp, payload)
            .expect("protect_origin");
        let mut frame = Vec::with_capacity(header.byte_len() + payload.len());
        frame.extend_from_slice(header.as_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn test_sealed_e2e_topic_frame(data_id: DataId, counter: u64, payload: &[u8]) -> Vec<u8> {
        let start = StartMillis::new(10_042).expect("start");
        let incarnation = Incarnation::from_start(start, 0x1234_5678);
        test_sealed_e2e_topic_frame_with_incarnation(data_id, counter, incarnation, payload)
    }

    fn test_publish_metadata_bytes_at(
        resource_id: u16,
        encoding: u16,
        created_ms: u64,
        nonce: u64,
        ttl_ms: u32,
    ) -> Vec<u8> {
        let topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, resource_id).expect("topic");
        let uuid = uuid_v7_at_ms(created_ms, nonce);
        let attrs =
            build_publish_attributes(uuid, &topic, EncodingId(encoding), ttl_ms).expect("attrs");
        encode_attributes_wire(&attrs).expect("encode attrs")
    }

    fn test_publish_metadata_bytes(resource_id: u16, encoding: u16) -> Vec<u8> {
        test_publish_metadata_bytes_at(resource_id, encoding, 1_798_851_970_000, 0x42, 5_000)
    }

    fn passing_black_channel_fault_hops(
        expectation: ApiPassExpectation,
        wire_len: usize,
    ) -> Vec<HopInstrumentation> {
        (0..2)
            .map(|idx| {
                passing_hop_for_category(
                    RowCategory::CrossDomainBlackChannel,
                    idx,
                    format!("hop-{}", idx + 1),
                    expectation,
                    1,
                    wire_len,
                )
            })
            .collect()
    }

    fn row_by_id(id: &str) -> MatrixRowSpec {
        matrix_catalog()
            .into_iter()
            .find(|r| r.id == id)
            .expect("row id must exist in catalog")
    }

    fn passing_hop(
        hop_idx: usize,
        hop_id: String,
        expectation: ApiPassExpectation,
        expected_deliveries: u32,
        wire_len: usize,
    ) -> HopInstrumentation {
        passing_hop_for_category(
            RowCategory::DirectSafetyShm,
            hop_idx,
            hop_id,
            expectation,
            expected_deliveries,
            wire_len,
        )
    }

    fn passing_hop_for_category(
        row_category: RowCategory,
        hop_idx: usize,
        hop_id: String,
        expectation: ApiPassExpectation,
        expected_deliveries: u32,
        wire_len: usize,
    ) -> HopInstrumentation {
        let len_u32 = u32::try_from(wire_len).unwrap_or(u32::MAX);
        let sender_origin = u32::try_from(hop_idx.saturating_mul(2).saturating_add(1)).unwrap_or(1);
        let receiver_origin =
            u32::try_from(hop_idx.saturating_mul(2).saturating_add(2)).unwrap_or(2);
        let is_source_access = match expectation {
            ApiPassExpectation::SourceAccessToHeld {
                expected_copy_out_calls,
            } if hop_idx == 0 => Some(expected_copy_out_calls),
            ApiPassExpectation::MaxCopyOut { max_copy_out_calls }
                if row_category == RowCategory::CrossDomainBlackChannel && hop_idx == 0 =>
            {
                Some(max_copy_out_calls)
            }
            _ => None,
        };
        if let Some(copy_calls) = is_source_access {
            HopInstrumentation {
                hop_id,
                sender_origin,
                receiver_origin,
                tx_prepare_calls: 1,
                tx_reserve_calls: 1,
                tx_slot_mut_calls: 1,
                tx_commit_calls: 1,
                tx_abort_calls: 0,
                rx_prepare_calls: 1,
                rx_poll_hits: 1,
                rx_payload_borrow_calls: 0,
                rx_copy_payload_into_calls: copy_calls,
                rx_held_evidence_calls: 0,
                rx_source_access_evidence_calls: 1,
                rx_release_calls: 1,
                tx_hot_alloc_calls: 0,
                rx_hot_alloc_calls: 0,
                tx_cold_alloc_calls: 41,
                rx_cold_alloc_calls: 12,
                held_pointer_identity: None,
            }
        } else {
            HopInstrumentation {
                hop_id,
                sender_origin,
                receiver_origin,
                tx_prepare_calls: 1,
                tx_reserve_calls: 1,
                tx_slot_mut_calls: 1,
                tx_commit_calls: 1,
                tx_abort_calls: 0,
                rx_prepare_calls: 1,
                rx_poll_hits: 1,
                rx_payload_borrow_calls: expected_deliveries,
                rx_copy_payload_into_calls: 0,
                rx_held_evidence_calls: 1,
                rx_source_access_evidence_calls: 0,
                rx_release_calls: 1,
                tx_hot_alloc_calls: 0,
                rx_hot_alloc_calls: 0,
                tx_cold_alloc_calls: 41,
                rx_cold_alloc_calls: 12,
                held_pointer_identity: Some(PointerIdentityObservation {
                    borrowed_ptr_addr: 0x7f00_0000_1000,
                    evidence_payload_base: 0x7f00_0000_1000,
                    evidence_payload_align: 8,
                    evidence_extent: len_u32,
                    observed_len: wire_len,
                    evidence_initialized_len: len_u32,
                }),
            }
        }
    }

    fn passing_qm_restart_for_subcase() -> QmRestartEvidence {
        QmRestartEvidence {
            persistent_receiver_pid: 4001,
            persistent_sender_pid: 4002,
            pre_restart_ingress_pid: 4003,
            pre_restart_egress_pid: 4004,
            post_restart_ingress_pid: 4005,
            post_restart_egress_pid: 4006,
            pre_restart_workers_exited_cleanly: true,
            pre_restart_window_floor: 1,
            pre_restart_window_high: 1,
            pre_restart_window_bitmap: u64::MAX,
            post_restart_window_floor: 1,
            post_restart_window_high: 2,
            post_restart_window_bitmap: u64::MAX,
        }
    }

    fn passing_qm_restart_for_fault() -> QmRestartEvidence {
        QmRestartEvidence {
            persistent_receiver_pid: 5001,
            persistent_sender_pid: 5002,
            pre_restart_ingress_pid: 5003,
            pre_restart_egress_pid: 5004,
            post_restart_ingress_pid: 5005,
            post_restart_egress_pid: 5006,
            pre_restart_workers_exited_cleanly: true,
            pre_restart_window_floor: 1,
            pre_restart_window_high: 1,
            pre_restart_window_bitmap: u64::MAX,
            post_restart_window_floor: 1,
            post_restart_window_high: 1,
            post_restart_window_bitmap: u64::MAX,
        }
    }

    fn passing_subcase_for(row_category: RowCategory, spec: SubcaseSpec) -> SubcaseObservation {
        let payload = format!("verified-payload-for-{}", spec.id).into_bytes();
        match spec.kind {
            SubcaseKind::PositiveDelivery {
                protection,
                expected_encoding_id,
                expected_wire_extent,
                expected_recipients,
                api_pass_expectation,
                required_hops,
                require_black_channel_frame_match,
            } => {
                let wire_len = expected_wire_extent
                    .unwrap_or_else(|| payload.len() + protection.envelope_overhead_bytes());
                let encoding = match (expected_encoding_id, protection) {
                    (Some(enc), _) => enc,
                    (None, SubcaseProtection::Plain) => PROTOBUF_ENCODING.0,
                    (None, SubcaseProtection::E2eProfile1) => PROTOBUF_E2E_PROFILE1_ENCODING.0,
                };
                let observed_encoding_id = Some(encoding);
                let default_data_id = test_default_data_id(0x8001);
                let data_id = match protection {
                    SubcaseProtection::Plain => None,
                    SubcaseProtection::E2eProfile1 => Some(default_data_id.raw),
                };

                if spec.id == "black_channel_replay_survives_qm_restart" {
                    let restart = passing_qm_restart_for_subcase();
                    let recipient_id = format!("sub-pid-{}", restart.persistent_receiver_pid);
                    let payload_pre = format!("verified-pre-restart-{}", spec.id).into_bytes();
                    let payload_post = format!("verified-post-restart-{}", spec.id).into_bytes();
                    let wire_len_pre = payload_pre.len() + protection.envelope_overhead_bytes();
                    let wire_len_post = payload_post.len() + protection.envelope_overhead_bytes();
                    let frame_pre = test_sealed_e2e_topic_frame(default_data_id, 1, &payload_pre);
                    let frame_post = test_sealed_e2e_topic_frame(default_data_id, 2, &payload_post);
                    let meta_pre = test_publish_metadata_bytes(0x8001, encoding);
                    let topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("topic");
                    let uuid_post = uuid_v7_at_ms(1_798_851_970_500, 0x43);
                    let attrs_post =
                        build_publish_attributes(uuid_post, &topic, EncodingId(encoding), 5_000)
                            .expect("post attrs");
                    let meta_post = encode_attributes_wire(&attrs_post).expect("post meta");
                    let bc_pre = BlackChannelFrameEvidence {
                        first_shm_egress_bytes: frame_pre.clone(),
                        last_shm_ingress_bytes: frame_pre,
                        first_outer_metadata_bytes: meta_pre.clone(),
                        last_outer_metadata_bytes: meta_pre,
                    };
                    let bc_post = BlackChannelFrameEvidence {
                        first_shm_egress_bytes: frame_post.clone(),
                        last_shm_ingress_bytes: frame_post,
                        first_outer_metadata_bytes: meta_post.clone(),
                        last_outer_metadata_bytes: meta_post,
                    };
                    let deliv_pre = DeliveryObservation {
                        recipient_id: recipient_id.clone(),
                        observed_payload_bytes: payload_pre.clone(),
                    };
                    let deliv_post = DeliveryObservation {
                        recipient_id,
                        observed_payload_bytes: payload_post.clone(),
                    };
                    let hops_pre: Vec<HopInstrumentation> = (0..required_hops)
                        .map(|idx| {
                            passing_hop_for_category(
                                row_category,
                                idx,
                                format!("hop-{}", idx + 1),
                                api_pass_expectation,
                                expected_recipients,
                                wire_len_pre,
                            )
                        })
                        .collect();
                    let hops_post: Vec<HopInstrumentation> = (0..required_hops)
                        .map(|idx| {
                            passing_hop_for_category(
                                row_category,
                                idx,
                                format!("hop-{}", idx + 1),
                                api_pass_expectation,
                                expected_recipients,
                                wire_len_post,
                            )
                        })
                        .collect();
                    return SubcaseObservation {
                        subcase_id: spec.id.to_owned(),
                        observed_sent: 2,
                        expected_payload_bytes: payload_pre.clone(),
                        deliveries: vec![deliv_pre.clone(), deliv_post.clone()],
                        hop_instrumentation: hops_pre.clone(),
                        frame_observations: vec![
                            FrameObservation {
                                expected_payload_bytes: payload_pre,
                                deliveries: vec![deliv_pre],
                                hop_instrumentation: hops_pre,
                                black_channel_frames: Some(bc_pre.clone()),
                            },
                            FrameObservation {
                                expected_payload_bytes: payload_post,
                                deliveries: vec![deliv_post],
                                hop_instrumentation: hops_post,
                                black_channel_frames: Some(bc_post),
                            },
                        ],
                        qm_restart: Some(restart),
                        observed_egress_bytes: wire_len_pre + wire_len_post,
                        observed_encoding_id,
                        expected_data_id: data_id,
                        observed_data_id: data_id,
                        observed_refusal_cause: None,
                        replay_window: None,
                        black_channel_frames: Some(bc_pre),
                    };
                }

                let hop_instrumentation = (0..required_hops)
                    .map(|idx| {
                        passing_hop_for_category(
                            row_category,
                            idx,
                            format!("hop-{}", idx + 1),
                            api_pass_expectation,
                            expected_recipients,
                            wire_len,
                        )
                    })
                    .collect();
                let deliveries = (1..=expected_recipients)
                    .map(|idx| DeliveryObservation {
                        recipient_id: format!("sub-{idx}"),
                        observed_payload_bytes: payload.clone(),
                    })
                    .collect();
                let black_channel_frames = if require_black_channel_frame_match {
                    let mut frame = if protection == SubcaseProtection::E2eProfile1 {
                        test_sealed_e2e_topic_frame(default_data_id, 1, &payload)
                    } else {
                        payload.clone()
                    };
                    if frame.len() < wire_len {
                        frame.resize(wire_len, 0_u8);
                    }
                    let meta = test_publish_metadata_bytes(0x8001, encoding);
                    Some(BlackChannelFrameEvidence {
                        first_shm_egress_bytes: frame.clone(),
                        last_shm_ingress_bytes: frame,
                        first_outer_metadata_bytes: meta.clone(),
                        last_outer_metadata_bytes: meta,
                    })
                } else {
                    None
                };
                SubcaseObservation {
                    subcase_id: spec.id.to_owned(),
                    observed_sent: 1,
                    expected_payload_bytes: payload.clone(),
                    deliveries,
                    hop_instrumentation,
                    frame_observations: Vec::new(),
                    qm_restart: None,
                    observed_egress_bytes: payload.len() * expected_recipients as usize,
                    observed_encoding_id,
                    expected_data_id: data_id,
                    observed_data_id: data_id,
                    observed_refusal_cause: None,
                    replay_window: None,
                    black_channel_frames,
                }
            }
            SubcaseKind::NegativeRefusal {
                expected_cause,
                replay_rule,
                ..
            } => SubcaseObservation {
                subcase_id: spec.id.to_owned(),
                observed_sent: 1,
                expected_payload_bytes: Vec::new(),
                deliveries: Vec::new(),
                hop_instrumentation: Vec::new(),
                frame_observations: Vec::new(),
                qm_restart: None,
                observed_egress_bytes: 0,
                observed_encoding_id: None,
                expected_data_id: None,
                observed_data_id: None,
                observed_refusal_cause: Some(expected_cause),
                replay_window: match replay_rule {
                    ReplayWindowRule::NotRequired => None,
                    ReplayWindowRule::MustRemainIntact => Some(ReplayWindowSnapshot {
                        before_high_water: 42,
                        after_high_water: 42,
                        before_bitmap: 0b1011,
                        after_bitmap: 0b1011,
                    }),
                },
                black_channel_frames: None,
            },
        }
    }

    fn passing_evidence_for(spec: &MatrixRowSpec) -> ProbeEvidence {
        ProbeEvidence {
            subcases: spec
                .required_subcases
                .iter()
                .map(|&s| passing_subcase_for(spec.category, s))
                .collect(),
            planted_fault_checks: spec
                .required_faults
                .iter()
                .map(|&req| FaultCheckEvidence {
                    fault: req.fault,
                    injected_events: 1,
                    observed_deliveries: 0,
                    observed_egress_bytes: 0,
                    observed_refusal_cause: Some(req.expected_refusal_cause),
                    abort_scrub: if req.fault == FaultInjectionKind::CodecAbortAfterReserve {
                        Some(AbortScrubEvidence {
                            slot_bytes_readback: vec![0_u8; 64],
                            sender_counter_before: 7,
                            sender_counter_after: 8,
                        })
                    } else {
                        None
                    },
                    trait_path_refusal: if req.fault == FaultInjectionKind::TraitPathRefusal {
                        let requested_ingress_access_class = match spec.api_pass_expectation {
                            ApiPassExpectation::SourceAccessToHeld { .. }
                            | ApiPassExpectation::MaxCopyOut { .. } => {
                                Some(LoanAccessClass::SourceAccess)
                            }
                            _ => Some(LoanAccessClass::Held),
                        };
                        Some(TraitPathRefusalEvidence {
                            inherent_ready_probes: 1,
                            failed_op: TraitOp::Poll,
                            outcome: TraitRefusalOutcome::PollReturnedError,
                            poll_calls: 1,
                            poll_hits: 0,
                            expected_refusal_status_code: 14,
                            refused_status_code: 14,
                            requested_ingress_access_class,
                        })
                    } else {
                        None
                    },
                    replay_window: if req.fault == FaultInjectionKind::Replay
                        || (req.fault == FaultInjectionKind::WrongDataId
                            && spec.category == RowCategory::CrossDomainBlackChannel)
                    {
                        Some(ReplayWindowSnapshot {
                            before_high_water: 1,
                            after_high_water: 1,
                            before_bitmap: u64::MAX,
                            after_bitmap: u64::MAX,
                        })
                    } else {
                        None
                    },
                    replay_restart: if req.fault == FaultInjectionKind::Replay
                        && spec.category == RowCategory::CrossDomainBlackChannel
                    {
                        let data_id = test_default_data_id(0x8001);
                        let seed_inner =
                            format!("up-tck-m08-{}-0000000000000001", req.fault.as_str())
                                .into_bytes();
                        let seed_wire = test_sealed_e2e_topic_frame(data_id, 1, &seed_inner);
                        let seed_meta =
                            test_publish_metadata_bytes(0x8001, PROTOBUF_E2E_PROFILE1_ENCODING.0);
                        let fu_inner = b"up-tck-m09-replay-followup-0000000000000002".to_vec();
                        let fu_wire = test_sealed_e2e_topic_frame(data_id, 2, &fu_inner);
                        let fu_meta = test_publish_metadata_bytes_at(
                            0x8001,
                            PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            1_798_851_970_400,
                            0x44,
                            5_000,
                        );
                        let seed_frame = FaultFrameExchangeEvidence {
                            expected_sender_counter: 1,
                            expected_payload_bytes: seed_inner.clone(),
                            black_channel_frames: BlackChannelFrameEvidence {
                                first_shm_egress_bytes: seed_wire.clone(),
                                last_shm_ingress_bytes: seed_wire.clone(),
                                first_outer_metadata_bytes: seed_meta.clone(),
                                last_outer_metadata_bytes: seed_meta.clone(),
                            },
                            frame_created_ms: 1_798_851_970_000,
                            frame_ttl_ms: 5_000,
                            receiver_judged_at_ms: 1_798_851_970_100,
                            hop_instrumentation: passing_black_channel_fault_hops(
                                spec.api_pass_expectation,
                                seed_wire.len(),
                            ),
                        };
                        let replay_frame = FaultFrameExchangeEvidence {
                            expected_sender_counter: 1,
                            expected_payload_bytes: seed_inner,
                            black_channel_frames: BlackChannelFrameEvidence {
                                first_shm_egress_bytes: seed_wire.clone(),
                                last_shm_ingress_bytes: seed_wire.clone(),
                                first_outer_metadata_bytes: seed_meta.clone(),
                                last_outer_metadata_bytes: seed_meta,
                            },
                            frame_created_ms: 1_798_851_970_000,
                            frame_ttl_ms: 5_000,
                            receiver_judged_at_ms: 1_798_851_970_250,
                            hop_instrumentation: passing_black_channel_fault_hops(
                                spec.api_pass_expectation,
                                seed_wire.len(),
                            ),
                        };
                        let followup_frame = FaultFrameExchangeEvidence {
                            expected_sender_counter: 2,
                            expected_payload_bytes: fu_inner,
                            black_channel_frames: BlackChannelFrameEvidence {
                                first_shm_egress_bytes: fu_wire.clone(),
                                last_shm_ingress_bytes: fu_wire.clone(),
                                first_outer_metadata_bytes: fu_meta.clone(),
                                last_outer_metadata_bytes: fu_meta,
                            },
                            frame_created_ms: 1_798_851_970_400,
                            frame_ttl_ms: 5_000,
                            receiver_judged_at_ms: 1_798_851_970_500,
                            hop_instrumentation: passing_black_channel_fault_hops(
                                spec.api_pass_expectation,
                                fu_wire.len(),
                            ),
                        };
                        Some(ReplayRestartEvidence {
                            qm_restart: passing_qm_restart_for_fault(),
                            seed_frame,
                            pre_judgment_window: ReplayWindowState {
                                floor: 1,
                                high_water: 1,
                                seen_mask: u64::MAX,
                            },
                            observed_replay_refusal: ObservedReplayRefusal::Duplicate,
                            replay_frame,
                            followup_valid_admitted: true,
                            followup_frame,
                            followup_after_window: ReplayWindowState {
                                floor: 1,
                                high_water: 2,
                                seen_mask: u64::MAX,
                            },
                        })
                    } else {
                        None
                    },
                    wrong_data_id: if req.fault == FaultInjectionKind::WrongDataId
                        && spec.category == RowCategory::CrossDomainBlackChannel
                    {
                        let expected_id = test_default_data_id(0x8001);
                        let wrong_id = test_default_data_id(0x8002);
                        let seed_inner = b"up-tck-m09-wrong-did-seed-000000000001".to_vec();
                        let seed_wire = test_sealed_e2e_topic_frame(expected_id, 1, &seed_inner);
                        let seed_meta = test_publish_metadata_bytes_at(
                            0x8001,
                            PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            1_798_851_970_000,
                            0x51,
                            5_000,
                        );
                        let wrong_inner = b"up-tck-m09-wrong-did-0000000000000002".to_vec();
                        let wrong_wire = test_sealed_e2e_topic_frame(wrong_id, 2, &wrong_inner);
                        let wrong_meta = test_publish_metadata_bytes_at(
                            0x8001,
                            PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            1_798_851_970_150,
                            0x52,
                            5_000,
                        );
                        let fu_inner = b"up-tck-m09-wrong-did-fu-00000000000002".to_vec();
                        let fu_wire = test_sealed_e2e_topic_frame(expected_id, 2, &fu_inner);
                        let fu_meta = test_publish_metadata_bytes_at(
                            0x8001,
                            PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            1_798_851_970_300,
                            0x53,
                            5_000,
                        );
                        Some(WrongDataIdEvidence {
                            qm_restart: Some(passing_qm_restart_for_fault()),
                            expected_data_id: expected_id.raw,
                            wrong_data_id: wrong_id.raw,
                            seed_frame: FaultFrameExchangeEvidence {
                                expected_sender_counter: 1,
                                expected_payload_bytes: seed_inner,
                                black_channel_frames: BlackChannelFrameEvidence {
                                    first_shm_egress_bytes: seed_wire.clone(),
                                    last_shm_ingress_bytes: seed_wire.clone(),
                                    first_outer_metadata_bytes: seed_meta.clone(),
                                    last_outer_metadata_bytes: seed_meta,
                                },
                                frame_created_ms: 1_798_851_970_000,
                                frame_ttl_ms: 5_000,
                                receiver_judged_at_ms: 1_798_851_970_100,
                                hop_instrumentation: passing_black_channel_fault_hops(
                                    spec.api_pass_expectation,
                                    seed_wire.len(),
                                ),
                            },
                            pre_judgment_window: ReplayWindowState {
                                floor: 1,
                                high_water: 1,
                                seen_mask: u64::MAX,
                            },
                            wrong_id_frame: FaultFrameExchangeEvidence {
                                expected_sender_counter: 2,
                                expected_payload_bytes: wrong_inner,
                                black_channel_frames: BlackChannelFrameEvidence {
                                    first_shm_egress_bytes: wrong_wire.clone(),
                                    last_shm_ingress_bytes: wrong_wire.clone(),
                                    first_outer_metadata_bytes: wrong_meta.clone(),
                                    last_outer_metadata_bytes: wrong_meta,
                                },
                                frame_created_ms: 1_798_851_970_150,
                                frame_ttl_ms: 5_000,
                                receiver_judged_at_ms: 1_798_851_970_250,
                                hop_instrumentation: passing_black_channel_fault_hops(
                                    spec.api_pass_expectation,
                                    wrong_wire.len(),
                                ),
                            },
                            followup_valid_admitted: true,
                            followup_frame: FaultFrameExchangeEvidence {
                                expected_sender_counter: 2,
                                expected_payload_bytes: fu_inner,
                                black_channel_frames: BlackChannelFrameEvidence {
                                    first_shm_egress_bytes: fu_wire.clone(),
                                    last_shm_ingress_bytes: fu_wire.clone(),
                                    first_outer_metadata_bytes: fu_meta.clone(),
                                    last_outer_metadata_bytes: fu_meta,
                                },
                                frame_created_ms: 1_798_851_970_300,
                                frame_ttl_ms: 5_000,
                                receiver_judged_at_ms: 1_798_851_970_400,
                                hop_instrumentation: passing_black_channel_fault_hops(
                                    spec.api_pass_expectation,
                                    fu_wire.len(),
                                ),
                            },
                            followup_after_window: ReplayWindowState {
                                floor: 1,
                                high_water: 2,
                                seen_mask: u64::MAX,
                            },
                        })
                    } else {
                        None
                    },
                    cancel_recovery: match req.fault {
                        FaultInjectionKind::CancelBeforeExposure => Some(CancelRecoveryEvidence {
                            uncertain_exposure: false,
                            cancelled_frame_attempts: 1,
                            cancelled_frame_handoffs: 0,
                            first_frame_receiver_observations: 0,
                            aggregate_failed_loss_count: 1,
                            kernel_slots_clean: true,
                            followup_deliveries: 1,
                            first_frame_evidence: None,
                        }),
                        FaultInjectionKind::CancelAfterExposure => {
                            let data_id = test_default_data_id(0x8001);
                            let inner =
                                format!("up-tck-m08-{}-0000000000000001", req.fault.as_str())
                                    .into_bytes();
                            let frame_bytes = test_sealed_e2e_topic_frame(data_id, 1, &inner);
                            let outer_metadata_bytes = test_publish_metadata_bytes(
                                0x8001,
                                PROTOBUF_E2E_PROFILE1_ENCODING.0,
                            );
                            Some(CancelRecoveryEvidence {
                                uncertain_exposure: true,
                                cancelled_frame_attempts: 1,
                                cancelled_frame_handoffs: 1,
                                first_frame_receiver_observations: 1,
                                aggregate_failed_loss_count: 1,
                                kernel_slots_clean: true,
                                followup_deliveries: 1,
                                first_frame_evidence: Some(BlackChannelFrameEvidence {
                                    first_shm_egress_bytes: frame_bytes.clone(),
                                    last_shm_ingress_bytes: frame_bytes,
                                    first_outer_metadata_bytes: outer_metadata_bytes.clone(),
                                    last_outer_metadata_bytes: outer_metadata_bytes,
                                }),
                            })
                        }
                        _ => None,
                    },
                    key_mutation: if req.fault == FaultInjectionKind::KeyMutation {
                        let pub_topic =
                            build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("pub topic");
                        let exp_topic =
                            build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8000).expect("exp topic");
                        let meta =
                            test_publish_metadata_bytes(0x8000, PROTOBUF_E2E_PROFILE1_ENCODING.0);
                        Some(KeyMutationEvidence {
                            published_key_expr: build_publish_key_expr(
                                "veh.tck",
                                up_core::UMessageType::Publish,
                                &pub_topic,
                                None,
                            )
                            .expect("pub key"),
                            expected_key_expr: build_publish_key_expr(
                                "veh.tck",
                                up_core::UMessageType::Publish,
                                &exp_topic,
                                None,
                            )
                            .expect("exp key"),
                            published_priority: up_core::UPriority::CS1.to_i32(),
                            published_metadata_bytes: meta,
                            malformed_dropped: 1,
                            observed_wire_priority: Some(up_core::UPriority::CS1.to_i32()),
                            key_only_witness_delivered: 1,
                            key_only_witness_malformed_dropped: 0,
                        })
                    } else {
                        None
                    },
                    bit_flip: if req.fault == FaultInjectionKind::BitFlip
                        && spec.category == RowCategory::CrossDomainBlackChannel
                    {
                        let flip_offset = topic_payload_flip_offset();
                        let data_id = test_default_data_id(0x8001);
                        let inner = b"up-tck-m08-bitflip-0000000000000001xx".to_vec();
                        let source_frame = test_sealed_e2e_topic_frame(data_id, 1, &inner);
                        let mut corrupted_frame = source_frame.clone();
                        corrupted_frame[flip_offset] ^= 0x01;
                        let meta =
                            test_publish_metadata_bytes(0x8001, PROTOBUF_E2E_PROFILE1_ENCODING.0);
                        Some(BitFlipEvidence {
                            expected_data_id: data_id.raw,
                            expected_sender_counter: 1,
                            expected_payload_bytes: inner,
                            source_frame_bytes: source_frame,
                            corrupted_frame_bytes: corrupted_frame,
                            expected_flip_offset: flip_offset,
                            source_outer_metadata_bytes: meta.clone(),
                            observed_outer_metadata_bytes: meta,
                        })
                    } else {
                        None
                    },
                    pre_fault_e2e: if spec.category == RowCategory::CrossDomainBlackChannel
                        && matches!(
                            req.fault,
                            FaultInjectionKind::Replay
                                | FaultInjectionKind::KeyMutation
                                | FaultInjectionKind::UnknownMetadata
                                | FaultInjectionKind::WithheldRelease
                                | FaultInjectionKind::CancelBeforeExposure
                                | FaultInjectionKind::CancelAfterExposure
                                | FaultInjectionKind::ForcedClassicFallbackOnLoan
                                | FaultInjectionKind::TraitPathRefusal
                        ) {
                        let data_id = test_default_data_id(0x8001);
                        let inner = format!("up-tck-m08-{}-0000000000000001", req.fault.as_str())
                            .into_bytes();
                        let frame_bytes = test_sealed_e2e_topic_frame(data_id, 1, &inner);
                        let mut outer_metadata_bytes =
                            test_publish_metadata_bytes(0x8001, PROTOBUF_E2E_PROFILE1_ENCODING.0);
                        if req.fault == FaultInjectionKind::UnknownMetadata {
                            outer_metadata_bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
                        }
                        Some(PreFaultE2eFrameEvidence {
                            expected_data_id: data_id.raw,
                            expected_sender_counter: 1,
                            expected_payload_bytes: inner,
                            frame_bytes,
                            outer_metadata_bytes,
                        })
                    } else {
                        None
                    },
                    mid_copy_source_mutation: if req.fault
                        == FaultInjectionKind::MidCopySourceMutation
                    {
                        let data_id = test_default_data_id(0x8001);
                        let declared = [data_id];
                        let wire = build_native_protected_wire(&declared).expect("native wire");
                        let nonce = 0x0011_2233_4455_6677_u64;
                        let start = StartMillis::new(10_042).expect("start");
                        let stamp = SequenceStamp::new(
                            SequenceCounter::new(1).expect("seq"),
                            Incarnation::from_start(start, 0x1234_5678),
                        );
                        let pre =
                            seal_native_protected_frame(&wire, data_id, stamp, nonce, false, false)
                                .expect("seal native")
                                .to_vec();
                        let mut post = pre.clone();
                        post[NATIVE_COVERED_FLIP_WIRE_OFFSET] ^= 0x01;
                        let covered =
                            expected_covered_span_bytes(&build_native_value_bytes(nonce)).to_vec();
                        let meta =
                            test_publish_metadata_bytes(0x8001, NATIVE_E2E_PROFILE1_ENCODING.0);
                        Some(MidCopySourceMutationEvidence {
                            expected_data_id: data_id.raw,
                            expected_sender_counter: 1,
                            expected_covered_payload_bytes: covered,
                            pre_mutation_frame_bytes: pre,
                            post_mutation_frame_bytes: post.clone(),
                            observed_receiver_frame_bytes: post,
                            expected_flip_offset: NATIVE_COVERED_FLIP_WIRE_OFFSET,
                            source_outer_metadata_bytes: meta.clone(),
                            observed_outer_metadata_bytes: meta,
                        })
                    } else {
                        None
                    },
                    detail: "injected fault rejected with expected cause".to_owned(),
                })
                .collect(),
            executed_tools: vec![VerificationTool::TwoProc],
        }
    }

    #[test]
    fn break_test_hot_alloc_unverified_trait_path_ptr_identity_and_origins_all_fail_red() {
        let m03 = row_by_id("M03");

        // 1. Hot-window allocation -> HotWindowAllocationDetected.
        let mut hot_alloc = passing_evidence_for(&m03);
        hot_alloc.subcases[0].hop_instrumentation[0].tx_hot_alloc_calls = 1;
        let res_alloc = evaluate_row(m03.clone(), ProbeOutcome::Executed(hot_alloc));
        assert!(matches!(
            res_alloc.status,
            RowStatus::Fail {
                reason: FailReason::HotWindowAllocationDetected {
                    tx_hot_alloc_calls: 1,
                    rx_hot_alloc_calls: 0,
                    ..
                },
                ..
            }
        ));

        // 2. Unverified Tx/Rx trait path (0 commit calls or 0 release calls) -> UnverifiedTraitPath.
        let mut no_commit = passing_evidence_for(&m03);
        no_commit.subcases[0].hop_instrumentation[0].tx_commit_calls = 0;
        let res_commit = evaluate_row(m03.clone(), ProbeOutcome::Executed(no_commit));
        assert!(matches!(
            res_commit.status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        let mut no_release = passing_evidence_for(&m03);
        no_release.subcases[0].hop_instrumentation[0].rx_release_calls = 0;
        let res_rel = evaluate_row(m03.clone(), ProbeOutcome::Executed(no_release));
        assert!(matches!(
            res_rel.status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        // 3. Mismatched or missing Held pointer identity -> HeldPointerIdentityMismatch.
        let mut bad_ptr = passing_evidence_for(&m03);
        bad_ptr.subcases[0].hop_instrumentation[0]
            .held_pointer_identity
            .as_mut()
            .unwrap()
            .borrowed_ptr_addr += 64;
        let res_ptr = evaluate_row(m03.clone(), ProbeOutcome::Executed(bad_ptr));
        assert!(matches!(
            res_ptr.status,
            RowStatus::Fail {
                reason: FailReason::HeldPointerIdentityMismatch { .. },
                ..
            }
        ));

        // 4. Duplicate TransportOrigin -> DuplicateOrInvalidOrigin.
        let mut dup_origin = passing_evidence_for(&m03);
        dup_origin.subcases[0].hop_instrumentation[0].receiver_origin = 1;
        let res_origin = evaluate_row(m03.clone(), ProbeOutcome::Executed(dup_origin));
        assert!(matches!(
            res_origin.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateOrInvalidOrigin {
                    sender_origin: 1,
                    receiver_origin: 1,
                    ..
                },
                ..
            }
        ));

        // 5. Clean instrumented M03 evidence passes.
        let ok = passing_evidence_for(&m03);
        let res_ok = evaluate_row(m03, ProbeOutcome::Executed(ok));
        assert!(matches!(
            res_ok.status,
            RowStatus::Pass {
                verified_subcases: 2,
                max_hot_alloc_calls: 0,
                total_tx_slot_writes: 2,
                total_rx_payload_borrows: 2,
                total_rx_copy_out_calls: 0,
                held_pointer_identities_verified: 2,
                verified_fault_hooks: 3,
                ..
            }
        ));
    }

    #[test]
    fn break_test_protection_contract_rejects_plain_twice_swapped_and_bad_data_id() {
        let m03 = row_by_id("M03");

        // 1. Plain wire evidence submitted under `iceoryx2_protobuf_e2e` must fail.
        let mut plain_on_e2e = passing_evidence_for(&m03);
        plain_on_e2e.subcases[1].observed_encoding_id = Some(PROTOBUF_ENCODING.0);
        plain_on_e2e.subcases[1].expected_data_id = None;
        plain_on_e2e.subcases[1].observed_data_id = None;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(plain_on_e2e)).status,
            RowStatus::Fail {
                reason: FailReason::ProtectionContractMismatch { .. },
                ..
            }
        ));

        // 2. E2E wire evidence submitted under `iceoryx2_protobuf_plain` must fail.
        let mut e2e_on_plain = passing_evidence_for(&m03);
        e2e_on_plain.subcases[0].observed_encoding_id = Some(PROTOBUF_E2E_PROFILE1_ENCODING.0);
        e2e_on_plain.subcases[0].expected_data_id = Some(0x1234_5678);
        e2e_on_plain.subcases[0].observed_data_id = Some(0x1234_5678);
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(e2e_on_plain)).status,
            RowStatus::Fail {
                reason: FailReason::ProtectionContractMismatch { .. },
                ..
            }
        ));

        // 3. E2E subcase with mismatched observed vs expected DataId must fail.
        let mut wrong_data_id = passing_evidence_for(&m03);
        wrong_data_id.subcases[1].observed_data_id = Some(0xDEAD_BEEF);
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(wrong_data_id)).status,
            RowStatus::Fail {
                reason: FailReason::ProtectionContractMismatch { .. },
                ..
            }
        ));

        // 4. Plain subcase with unexpected DataId must fail.
        let mut plain_with_data_id = passing_evidence_for(&m03);
        plain_with_data_id.subcases[0].observed_data_id = Some(0x1234_5678);
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(plain_with_data_id)).status,
            RowStatus::Fail {
                reason: FailReason::ProtectionContractMismatch { .. },
                ..
            }
        ));

        // 5. Missing observed_encoding_id must fail.
        let mut missing_enc = passing_evidence_for(&m03);
        missing_enc.subcases[0].observed_encoding_id = None;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(missing_enc)).status,
            RowStatus::Fail {
                reason: FailReason::ProtectionContractMismatch { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_trait_path_refusal_rejects_pre_poll_empty_poll_post_poll_and_wrong_status() {
        let m03 = row_by_id("M03");
        let mutate_refusal = |f: fn(&mut TraitPathRefusalEvidence)| {
            let mut ev = passing_evidence_for(&m03);
            let tr = ev
                .planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
                .unwrap()
                .trait_path_refusal
                .as_mut()
                .unwrap();
            f(tr);
            evaluate_row(m03.clone(), ProbeOutcome::Executed(ev)).status
        };

        // 1. Zero inherent readiness probes -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| tr.inherent_ready_probes = 0),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 2. Pre-poll failure (`drain_profile` returning FAILED_PRECONDITION) -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| {
                tr.failed_op = TraitOp::DrainProfile;
                tr.outcome = TraitRefusalOutcome::PrePollError;
                tr.poll_calls = 0;
                tr.refused_status_code = 9;
            }),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 3. Empty `Rx::poll` (`Ok(None)`, even with status 14) -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| {
                tr.failed_op = TraitOp::Poll;
                tr.outcome = TraitRefusalOutcome::PollReturnedEmpty;
                tr.poll_calls = 1;
                tr.poll_hits = 0;
                tr.refused_status_code = 14;
            }),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 4. Post-poll failure (`payload` returning error after poll succeeded) -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| {
                tr.failed_op = TraitOp::Payload;
                tr.outcome = TraitRefusalOutcome::PostPollError;
                tr.poll_calls = 1;
                tr.poll_hits = 1;
                tr.refused_status_code = 14;
            }),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 5. Wrong status code on `Rx::poll` -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| tr.refused_status_code = 9),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 6. Zero `poll_calls` -> FalseGreenDetected.
        assert!(matches!(
            mutate_refusal(|tr| tr.poll_calls = 0),
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 7. Leaked delivery on TraitPathRefusal -> FalseGreenDetected.
        let mut bypass_leaked = passing_evidence_for(&m03);
        let tr_check = bypass_leaked
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
            .unwrap();
        tr_check.observed_deliveries = 1;
        tr_check.observed_refusal_cause = None;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(bypass_leaked)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_held_loan_strict_borrow_count_zero_len_and_wire_extent_checks() {
        let m03 = row_by_id("M03");

        // 1. Exact borrow count: 4 borrows across 2 deliveries (2 per hop) MUST FAIL.
        let mut four_borrows = passing_evidence_for(&m03);
        four_borrows.subcases[0].hop_instrumentation[0].rx_payload_borrow_calls = 2;
        four_borrows.subcases[1].hop_instrumentation[0].rx_payload_borrow_calls = 2;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(four_borrows)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassCountMismatch { .. },
                ..
            }
        ));

        // 2. Zero-length pointer evidence (matching nonzero addresses, len == 0) on a 96-byte delivery MUST FAIL.
        let mut zero_len = passing_evidence_for(&m03);
        let payload_96 = vec![0x5Au8; 96];
        zero_len.subcases[0].expected_payload_bytes = payload_96.clone();
        zero_len.subcases[0].deliveries[0].observed_payload_bytes = payload_96;
        zero_len.subcases[0].hop_instrumentation[0].held_pointer_identity =
            Some(PointerIdentityObservation {
                borrowed_ptr_addr: 0x7f00_0000_1000,
                evidence_payload_base: 0x7f00_0000_1000,
                evidence_payload_align: 8,
                evidence_extent: 96,
                observed_len: 0,
                evidence_initialized_len: 0,
            });
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(zero_len)).status,
            RowStatus::Fail {
                reason: FailReason::HeldPointerIdentityMismatch { .. },
                ..
            }
        ));

        // 3. Wrong nonzero wire extent on plain hop (missing 1 byte) MUST FAIL.
        let mut truncated_plain = passing_evidence_for(&m03);
        let obs_plain = truncated_plain.subcases[0].hop_instrumentation[0]
            .held_pointer_identity
            .as_mut()
            .unwrap();
        obs_plain.observed_len -= 1;
        obs_plain.evidence_initialized_len -= 1;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(truncated_plain)).status,
            RowStatus::Fail {
                reason: FailReason::HeldPointerIdentityMismatch { .. },
                ..
            }
        ));

        // 4. E2E hop reporting inner payload length without E2E header overhead MUST FAIL.
        let mut unframed_e2e = passing_evidence_for(&m03);
        let inner_len = unframed_e2e.subcases[1].expected_payload_bytes.len();
        unframed_e2e.subcases[1].hop_instrumentation[0].held_pointer_identity =
            Some(PointerIdentityObservation {
                borrowed_ptr_addr: 0x7f00_0000_2000,
                evidence_payload_base: 0x7f00_0000_2000,
                evidence_payload_align: 8,
                evidence_extent: u32::try_from(inner_len).unwrap(),
                observed_len: inner_len,
                evidence_initialized_len: u32::try_from(inner_len).unwrap(),
            });
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(unframed_e2e)).status,
            RowStatus::Fail {
                reason: FailReason::HeldPointerIdentityMismatch { .. },
                ..
            }
        ));

        // 5. Invalid Held LeaseEvidence (`extent < initialized_len`, e.g., `extent: 0`) MUST FAIL.
        let mut zero_extent = passing_evidence_for(&m03);
        zero_extent.subcases[0].hop_instrumentation[0]
            .held_pointer_identity
            .as_mut()
            .unwrap()
            .evidence_extent = 0;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(zero_extent)).status,
            RowStatus::Fail {
                reason: FailReason::HeldPointerIdentityMismatch { .. },
                ..
            }
        ));

        // 6. Contradictory poll vs release counts (`rx_poll_hits != rx_release_calls`) MUST FAIL.
        let mut leaked_lease = passing_evidence_for(&m03);
        leaked_lease.subcases[0].hop_instrumentation[0].rx_poll_hits = 2;
        leaked_lease.subcases[0].hop_instrumentation[0].rx_release_calls = 1;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(leaked_lease)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_source_access_to_held_rejects_held_ingress_missing_or_wrong_receiver_class() {
        let m06 = row_by_id("M06");
        assert!(matches!(
            evaluate_row(
                m06.clone(),
                ProbeOutcome::Executed(passing_evidence_for(&m06))
            )
            .status,
            RowStatus::Pass { .. }
        ));

        // 1. Hop 0 reporting Held instead of SourceAccess MUST FAIL.
        let mut held_ingress = passing_evidence_for(&m06);
        held_ingress.subcases[0].hop_instrumentation[0].rx_held_evidence_calls = 1;
        held_ingress.subcases[0].hop_instrumentation[0].rx_source_access_evidence_calls = 0;
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(held_ingress)).status,
            RowStatus::Fail {
                reason: FailReason::LoanAccessClassMismatch { .. },
                ..
            }
        ));

        // 2. Hop 0 with zero lease_evidence reads MUST FAIL.
        let mut no_ingress_ev = passing_evidence_for(&m06);
        no_ingress_ev.subcases[0].hop_instrumentation[0].rx_held_evidence_calls = 0;
        no_ingress_ev.subcases[0].hop_instrumentation[0].rx_source_access_evidence_calls = 0;
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(no_ingress_ev)).status,
            RowStatus::Fail {
                reason: FailReason::LoanAccessClassMismatch { .. },
                ..
            }
        ));

        // 3. Hop 0 reporting mixed SourceAccess + Held evidence MUST FAIL.
        let mut mixed_ingress = passing_evidence_for(&m06);
        mixed_ingress.subcases[0].hop_instrumentation[0].rx_held_evidence_calls = 1;
        mixed_ingress.subcases[0].hop_instrumentation[0].rx_source_access_evidence_calls = 1;
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(mixed_ingress)).status,
            RowStatus::Fail {
                reason: FailReason::LoanAccessClassMismatch { .. },
                ..
            }
        ));

        // 4. Receiver hop (hop 1) reporting SourceAccess instead of Held MUST FAIL.
        let mut sa_receiver = passing_evidence_for(&m06);
        sa_receiver.subcases[0].hop_instrumentation[1].rx_held_evidence_calls = 0;
        sa_receiver.subcases[0].hop_instrumentation[1].rx_source_access_evidence_calls = 1;
        assert!(matches!(
            evaluate_row(m06, ProbeOutcome::Executed(sa_receiver)).status,
            RowStatus::Fail {
                reason: FailReason::LoanAccessClassMismatch { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_payload_mismatch_same_length_single_byte_and_missing_deliveries() {
        // 1. M03 1-byte-changed SAME-LENGTH ordinary payload mismatch MUST FAIL.
        let m03 = row_by_id("M03");
        let mut flipped_m03 = passing_evidence_for(&m03);
        let expected_len = flipped_m03.subcases[0].expected_payload_bytes.len();
        flipped_m03.subcases[0].deliveries[0].observed_payload_bytes[0] ^= 0x01;
        assert_eq!(
            flipped_m03.subcases[0].deliveries[0]
                .observed_payload_bytes
                .len(),
            expected_len
        );
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(flipped_m03)).status,
            RowStatus::Fail {
                reason: FailReason::PayloadMismatch {
                    expected_len: exp,
                    observed_len: obs,
                    ..
                },
                ..
            } if exp == expected_len && obs == expected_len
        ));

        // 2. M08 1-byte-changed SAME-LENGTH payload mismatch MUST FAIL.
        let m08 = row_by_id("M08");
        let mut flipped_m08 = passing_evidence_for(&m08);
        flipped_m08.subcases[0].deliveries[0].observed_payload_bytes[0] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(flipped_m08)).status,
            RowStatus::Fail {
                reason: FailReason::PayloadMismatch { .. },
                ..
            }
        ));

        // 3. M02 zero deliveries MUST FAIL.
        let m02 = row_by_id("M02");
        let mut zero_deliv = passing_evidence_for(&m02);
        zero_deliv.subcases[0].deliveries.clear();
        assert!(matches!(
            evaluate_row(m02, ProbeOutcome::Executed(zero_deliv)).status,
            RowStatus::Fail {
                reason: FailReason::ZeroDeliveriesOnPositiveRow { .. },
                ..
            }
        ));

        // 4. Empty recipient ID and zero sent frames MUST FAIL.
        let mut empty_recipient = passing_evidence_for(&m03);
        empty_recipient.subcases[0].deliveries[0].recipient_id = "   ".to_owned();
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(empty_recipient)).status,
            RowStatus::Fail {
                reason: FailReason::EmptyRecipientId { .. },
                ..
            }
        ));

        let mut zero_sent = passing_evidence_for(&m03);
        zero_sent.subcases[0].observed_sent = 0;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(zero_sent)).status,
            RowStatus::Fail {
                reason: FailReason::ZeroSentAttempted { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_black_channel_frame_and_outer_metadata_divergence_on_m08_m09_m10() {
        for bc_id in ["M08", "M09", "M10"] {
            let spec = row_by_id(bc_id);

            // 1. Missing black_channel_frames fails.
            let mut missing = passing_evidence_for(&spec);
            missing.subcases[0].black_channel_frames = None;
            assert!(
                matches!(
                    evaluate_row(spec.clone(), ProbeOutcome::Executed(missing)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when black_channel_frames is None"
            );

            // 2. Empty frame slices fail.
            let mut empty = passing_evidence_for(&spec);
            empty.subcases[0].black_channel_frames = Some(BlackChannelFrameEvidence {
                first_shm_egress_bytes: Vec::new(),
                last_shm_ingress_bytes: Vec::new(),
                first_outer_metadata_bytes: b"meta".to_vec(),
                last_outer_metadata_bytes: b"meta".to_vec(),
            });
            assert!(
                matches!(
                    evaluate_row(spec.clone(), ProbeOutcome::Executed(empty)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when frame slices are empty"
            );

            // 3. Empty outer metadata slices fail.
            let mut empty_meta = passing_evidence_for(&spec);
            let bc_empty = empty_meta.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc_empty.first_outer_metadata_bytes.clear();
            bc_empty.last_outer_metadata_bytes.clear();
            assert!(
                matches!(
                    evaluate_row(spec.clone(), ProbeOutcome::Executed(empty_meta)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when outer metadata slices are empty"
            );

            // 4. 1-byte-changed SAME-LENGTH Black Channel frame divergence MUST FAIL.
            let mut mutated_frame = passing_evidence_for(&spec);
            let bc_frame = mutated_frame.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc_frame.last_shm_ingress_bytes[0] ^= 0x01;
            assert_eq!(
                bc_frame.first_shm_egress_bytes.len(),
                bc_frame.last_shm_ingress_bytes.len()
            );
            assert!(
                matches!(
                    evaluate_row(spec.clone(), ProbeOutcome::Executed(mutated_frame)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail on 1-byte same-length frame divergence"
            );

            // 5. 1-byte-changed SAME-LENGTH outer metadata divergence MUST FAIL.
            let mut mutated_meta = passing_evidence_for(&spec);
            let bc_meta = mutated_meta.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc_meta.last_outer_metadata_bytes[0] ^= 0x01;
            assert_eq!(
                bc_meta.first_outer_metadata_bytes.len(),
                bc_meta.last_outer_metadata_bytes.len()
            );
            assert!(
                matches!(
                    evaluate_row(spec.clone(), ProbeOutcome::Executed(mutated_meta)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail on 1-byte same-length outer metadata divergence"
            );

            // 6. Identical but E2E-corrupt (wrong declared extent) Black-Channel frames MUST FAIL.
            let mut corrupt_bc = passing_evidence_for(&spec);
            let bc_corrupt = corrupt_bc.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            let bad_extent = u32::try_from(bc_corrupt.first_shm_egress_bytes.len() - 1).unwrap();
            bc_corrupt.first_shm_egress_bytes[4..8].copy_from_slice(&bad_extent.to_be_bytes());
            bc_corrupt.last_shm_ingress_bytes[4..8].copy_from_slice(&bad_extent.to_be_bytes());
            assert!(
                matches!(
                    evaluate_row(spec, ProbeOutcome::Executed(corrupt_bc)).status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when Black-Channel frame fails E2E verification"
            );
        }
    }

    #[test]
    fn break_test_unrejected_wrong_cause_duplicate_and_unexpected_records() {
        let m08 = row_by_id("M08");

        // 1. Fault delivered a message instead of dropping -> FalseGreenDetected.
        let mut leaked_fault = passing_evidence_for(&m08);
        leaked_fault.planted_fault_checks[0].observed_deliveries = 1;
        leaked_fault.planted_fault_checks[0].observed_refusal_cause = None;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(leaked_fault)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));

        // 2. Fault rejected with wrong refusal cause -> FalseGreenDetected.
        let mut wrong_cause = passing_evidence_for(&m08);
        wrong_cause.planted_fault_checks[0].observed_refusal_cause = Some(RefusalCause::ExpiredTtl);
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wrong_cause)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));

        // 3. Duplicate fault hook record -> DuplicateFaultHookRecord.
        let mut dup_fault = passing_evidence_for(&m08);
        dup_fault
            .planted_fault_checks
            .push(dup_fault.planted_fault_checks[0].clone());
        assert_eq!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(dup_fault)).status,
            RowStatus::Fail {
                reason: FailReason::DuplicateFaultHookRecord {
                    fault: FaultInjectionKind::BitFlip,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 4. Unexpected fault hook record -> UnexpectedFaultHookRecord.
        let mut unexpected_fault = passing_evidence_for(&m08);
        let mut extra = unexpected_fault.planted_fault_checks[0].clone();
        extra.fault = FaultInjectionKind::Replay;
        unexpected_fault.planted_fault_checks.push(extra);
        assert_eq!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(unexpected_fault)).status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedFaultHookRecord {
                    fault: FaultInjectionKind::Replay,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 5. Duplicate and unexpected subcase records MUST FAIL.
        let mut dup_sub = passing_evidence_for(&m08);
        dup_sub.subcases.push(dup_sub.subcases[0].clone());
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(dup_sub)).status,
            RowStatus::Fail {
                reason: FailReason::DuplicateSubcaseRecord { .. },
                ..
            }
        ));

        let mut unexpected_sub = passing_evidence_for(&m08);
        let mut bad_sub = unexpected_sub.subcases[0].clone();
        bad_sub.subcase_id = "bogus_subcase".to_owned();
        unexpected_sub.subcases.push(bad_sub);
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(unexpected_sub)).status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedSubcaseRecord { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_malformed_hop_instrumentation_on_m08_and_m12() {
        let m08 = row_by_id("M08");

        // 1. M08 requires 2 SHM hops; submitting only 1 fails with HopInstrumentationCountMismatch.
        let mut one_hop = passing_evidence_for(&m08);
        one_hop.subcases[0].hop_instrumentation.pop();
        assert_eq!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(one_hop)).status,
            RowStatus::Fail {
                reason: FailReason::HopInstrumentationCountMismatch {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                    expected_hops: 2,
                    observed_hops: 1,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 2. Empty hop_id fails with EmptyHopId.
        let mut empty_hop = passing_evidence_for(&m08);
        empty_hop.subcases[0].hop_instrumentation[1].hop_id = "   ".to_owned();
        assert_eq!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(empty_hop)).status,
            RowStatus::Fail {
                reason: FailReason::EmptyHopId {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 3. Duplicate hop_id fails with DuplicateHopId.
        let mut dup_hop = passing_evidence_for(&m08);
        dup_hop.subcases[0].hop_instrumentation[1].hop_id = "hop-1".to_owned();
        assert_eq!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(dup_hop)).status,
            RowStatus::Fail {
                reason: FailReason::DuplicateHopId {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                    hop_id: "hop-1".to_owned(),
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 4. Hop 2 exceeding MaxCopyOut budget fails with ApiPassBudgetExceeded naming hop-2.
        let mut hop2_over = passing_evidence_for(&m08);
        hop2_over.subcases[0].hop_instrumentation[0].rx_copy_payload_into_calls = 1;
        hop2_over.subcases[0].hop_instrumentation[1].rx_copy_payload_into_calls = 2;
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(hop2_over)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { ref hop_id, .. },
                ..
            } if hop_id == "hop-2"
        ));

        // 5. M12 ZeroEgressBytes negative refusal rejects any hop with tx_commit_calls > 0 or copy-out > 0.
        let m12 = row_by_id("M12");
        let mut m12_nonzero = passing_evidence_for(&m12);
        let mut bad_hop = passing_hop(
            1,
            "egress-leg".to_owned(),
            ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            1,
            16,
        );
        bad_hop.rx_copy_payload_into_calls = 1;
        m12_nonzero.subcases[0].hop_instrumentation.push(bad_hop);
        assert!(matches!(
            evaluate_row(m12, ProbeOutcome::Executed(m12_nonzero)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { ref hop_id, .. },
                ..
            } if hop_id == "egress-leg"
        ));
    }

    #[test]
    fn break_test_m06_exact_copy_out_and_zero_copy_held_enforcement() {
        let m06 = row_by_id("M06");
        assert_eq!(
            m06.required_faults[0].expected_refusal_cause,
            RefusalCause::InvalidE2eIntegrity
        );

        let mut zero_copy_m06 = passing_evidence_for(&m06);
        zero_copy_m06.subcases[0].hop_instrumentation[0].rx_copy_payload_into_calls = 0;
        zero_copy_m06.subcases[0].hop_instrumentation[0].rx_payload_borrow_calls = 1;
        let res = evaluate_row(m06.clone(), ProbeOutcome::Executed(zero_copy_m06));
        assert!(matches!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::ApiPassCountMismatch { .. },
                ..
            }
        ));

        // Egress hop of M06 must enforce Held zero-copy (copy_out == 0) and distinct 4 origins.
        let mut copy_on_egress_m06 = passing_evidence_for(&m06);
        copy_on_egress_m06.subcases[0].hop_instrumentation[1].rx_copy_payload_into_calls = 1;
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(copy_on_egress_m06)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { .. },
                ..
            }
        ));

        let mut dup_origin_m06 = passing_evidence_for(&m06);
        dup_origin_m06.subcases[0].hop_instrumentation[1].sender_origin = 2;
        assert!(matches!(
            evaluate_row(m06, ProbeOutcome::Executed(dup_origin_m06)).status,
            RowStatus::Fail {
                reason: FailReason::DuplicateOrInvalidOrigin { .. },
                ..
            }
        ));

        // M02 Replay fault requires an intact initialized ReplayWindowSnapshot.
        let m02 = row_by_id("M02");
        let mut missing_replay = passing_evidence_for(&m02);
        missing_replay
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_window = None;
        assert!(matches!(
            evaluate_row(m02.clone(), ProbeOutcome::Executed(missing_replay)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        let mut mutated_replay = passing_evidence_for(&m02);
        mutated_replay
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_window = Some(ReplayWindowSnapshot {
            before_high_water: 1,
            after_high_water: 2,
            before_bitmap: u64::MAX,
            after_bitmap: u64::MAX,
        });
        assert!(matches!(
            evaluate_row(m02, ProbeOutcome::Executed(mutated_replay)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        for zero_copy_id in ["M01", "M02", "M04", "M16"] {
            let spec = row_by_id(zero_copy_id);
            let mut ev = passing_evidence_for(&spec);
            ev.subcases[0].hop_instrumentation[0].rx_copy_payload_into_calls = 1;
            let res_zc = evaluate_row(spec, ProbeOutcome::Executed(ev));
            assert!(matches!(
                res_zc.status,
                RowStatus::Fail {
                    reason: FailReason::ApiPassBudgetExceeded { .. },
                    ..
                }
            ));
        }
    }

    #[test]
    fn break_test_m16_missing_recipient_and_duplicate_recipient_both_fail_red() {
        let m16 = row_by_id("M16");
        let mut missing_sub = passing_evidence_for(&m16);
        missing_sub.subcases[0].deliveries.pop();
        let res_missing = evaluate_row(m16.clone(), ProbeOutcome::Executed(missing_sub));
        assert!(matches!(
            res_missing.status,
            RowStatus::Fail {
                reason: FailReason::IncompleteFanout { .. },
                ..
            }
        ));

        let mut dup_sub = passing_evidence_for(&m16);
        dup_sub.subcases[0].deliveries[1].recipient_id = "sub-1".to_owned();
        let res_dup = evaluate_row(m16.clone(), ProbeOutcome::Executed(dup_sub));
        assert!(matches!(
            res_dup.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateRecipientDelivery { .. },
                ..
            }
        ));

        let valid = passing_evidence_for(&m16);
        let res_pass = evaluate_row(m16, ProbeOutcome::Executed(valid));
        assert!(matches!(res_pass.status, RowStatus::Pass { .. }));
    }

    #[test]
    fn break_test_combined_rows_cannot_pass_by_exercising_only_one_half() {
        for combined_id in [
            "M03", "M04", "M05", "M07", "M11", "M12", "M13", "M14", "M15",
        ] {
            let spec = row_by_id(combined_id);
            let mut partial = passing_evidence_for(&spec);
            let omitted = partial.subcases.pop().expect("subcase").subcase_id;
            let res = evaluate_row(spec, ProbeOutcome::Executed(partial));
            assert_eq!(
                res.status,
                RowStatus::Fail {
                    reason: FailReason::MissingSubcaseCoverage {
                        missing: vec![omitted],
                    },
                    executed_tools: vec![VerificationTool::TwoProc],
                },
            );
        }
    }

    #[test]
    fn break_test_m12_and_m13_require_explicit_refusal_cause_zero_egress_and_replay_intact() {
        let m12 = row_by_id("M12");
        let mut no_cause = passing_evidence_for(&m12);
        no_cause.subcases[0].observed_refusal_cause = None;
        assert!(matches!(
            evaluate_row(m12.clone(), ProbeOutcome::Executed(no_cause)).status,
            RowStatus::Fail {
                reason: FailReason::MissingRefusalCause { .. },
                ..
            }
        ));

        let mut wrong_cause = passing_evidence_for(&m12);
        wrong_cause.subcases[0].observed_refusal_cause = Some(RefusalCause::ExpiredTtl);
        assert!(matches!(
            evaluate_row(m12.clone(), ProbeOutcome::Executed(wrong_cause)).status,
            RowStatus::Fail {
                reason: FailReason::RefusalCauseMismatch { .. },
                ..
            }
        ));

        let mut leaked_delivery = passing_evidence_for(&m12);
        leaked_delivery.subcases[0]
            .deliveries
            .push(DeliveryObservation {
                recipient_id: "sub-1".to_owned(),
                observed_payload_bytes: b"leaked".to_vec(),
            });
        assert!(matches!(
            evaluate_row(m12.clone(), ProbeOutcome::Executed(leaked_delivery)).status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedDelivery { .. },
                ..
            }
        ));

        let mut leaked = passing_evidence_for(&m12);
        leaked.subcases[0].observed_egress_bytes = 64;
        assert!(matches!(
            evaluate_row(m12, ProbeOutcome::Executed(leaked)).status,
            RowStatus::Fail {
                reason: FailReason::EgressBytesNotZero { .. },
                ..
            }
        ));

        let m13 = row_by_id("M13");
        let mut missing_replay = passing_evidence_for(&m13);
        missing_replay.subcases[0].replay_window = None;
        assert!(matches!(
            evaluate_row(m13.clone(), ProbeOutcome::Executed(missing_replay)).status,
            RowStatus::Fail {
                reason: FailReason::ReplayStateMutatedOrUnobserved { .. },
                ..
            }
        ));

        let mut mutated_replay = passing_evidence_for(&m13);
        mutated_replay.subcases[0].replay_window = Some(ReplayWindowSnapshot {
            before_high_water: 42,
            after_high_water: 43,
            before_bitmap: 0b1011,
            after_bitmap: 0b1111,
        });
        assert!(matches!(
            evaluate_row(m13, ProbeOutcome::Executed(mutated_replay)).status,
            RowStatus::Fail {
                reason: FailReason::ReplayStateMutatedOrUnobserved { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_executed_tools_guard_and_verification_status_split() {
        let m03 = row_by_id("M03");

        // 1. Empty executed_tools -> EmptyExecutedTools + VerificationStatus::NotRun.
        let mut empty = passing_evidence_for(&m03);
        empty.executed_tools.clear();
        let res_empty = evaluate_row(m03.clone(), ProbeOutcome::Executed(empty));
        assert_eq!(
            res_empty.status,
            RowStatus::Fail {
                reason: FailReason::EmptyExecutedTools,
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_empty.verification, VerificationStatus::NotRun);
        assert_eq!(res_empty.unrun_planned_tools, m03.planned_tools);

        // 2. Duplicate tool (both repeated alone and appended to all planned tools) -> NotRun.
        let mut dup = passing_evidence_for(&m03);
        dup.executed_tools = vec![VerificationTool::TwoProc, VerificationTool::TwoProc];
        let res_dup = evaluate_row(m03.clone(), ProbeOutcome::Executed(dup));
        assert_eq!(
            res_dup.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateExecutedTool {
                    tool: VerificationTool::TwoProc,
                },
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_dup.verification, VerificationStatus::NotRun);

        let mut dup_all = passing_evidence_for(&m03);
        dup_all.executed_tools = m03.planned_tools.to_vec();
        dup_all.executed_tools.push(VerificationTool::TwoProc);
        let res_dup_all = evaluate_row(m03.clone(), ProbeOutcome::Executed(dup_all));
        assert_eq!(res_dup_all.verification, VerificationStatus::NotRun);

        // 3. Unexpected tool not in planned_tools (both paired with TwoProc and alone) -> NotRun.
        let mut unexpected = passing_evidence_for(&m03);
        unexpected.executed_tools = vec![VerificationTool::TwoProc, VerificationTool::Loom];
        let res_unexpected = evaluate_row(m03.clone(), ProbeOutcome::Executed(unexpected));
        assert_eq!(
            res_unexpected.status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedExecutedTool {
                    tool: VerificationTool::Loom,
                },
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_unexpected.verification, VerificationStatus::NotRun);

        let mut loom_only = passing_evidence_for(&m03);
        loom_only.executed_tools = vec![VerificationTool::Loom];
        assert_eq!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(loom_only)).verification,
            VerificationStatus::NotRun
        );

        // 4. Missing required TwoProc -> MissingRequiredTool + NotRun.
        let mut missing_two_proc = passing_evidence_for(&m03);
        missing_two_proc.executed_tools = vec![VerificationTool::StaticVectors];
        let res_missing = evaluate_row(m03.clone(), ProbeOutcome::Executed(missing_two_proc));
        assert!(matches!(
            res_missing.status,
            RowStatus::Fail {
                reason: FailReason::MissingRequiredTool {
                    tool: VerificationTool::TwoProc
                },
                ..
            }
        ));
        assert_eq!(res_missing.verification, VerificationStatus::NotRun);

        // 5. Direct derive_verification refuses to credit invalid tool lists.
        let forged_fail = RowStatus::Fail {
            reason: FailReason::DuplicateExecutedTool {
                tool: VerificationTool::TwoProc,
            },
            executed_tools: m03.planned_tools.to_vec(),
        };
        assert_eq!(
            derive_verification(m03.planned_tools, &forged_fail),
            (VerificationStatus::NotRun, m03.planned_tools.to_vec())
        );

        // 6. InvalidScenario scores Fail + VerificationStatus::NotRun.
        let res_invalid_scenario = evaluate_row(
            m03.clone(),
            ProbeOutcome::InvalidScenario {
                detail: "duplicate plain protection".to_owned(),
            },
        );
        assert!(matches!(
            res_invalid_scenario.status,
            RowStatus::Fail {
                reason: FailReason::InvalidScenario { .. },
                ..
            }
        ));
        assert_eq!(
            res_invalid_scenario.verification,
            VerificationStatus::NotRun
        );

        // 7. Full planned toolset yields VerificationStatus::Complete.
        let mut complete = passing_evidence_for(&m03);
        complete.executed_tools = m03.planned_tools.to_vec();
        let res_complete = evaluate_row(m03, ProbeOutcome::Executed(complete));
        assert_eq!(res_complete.verification, VerificationStatus::Complete);
        assert!(res_complete.unrun_planned_tools.is_empty());
    }

    #[test]
    fn break_test_codec_abort_after_reserve_requires_zero_readback_and_counter_advance() {
        let m03 = row_by_id("M03");

        // 1. Missing abort_scrub -> FalseGreenDetected.
        let mut missing = passing_evidence_for(&m03);
        missing.planted_fault_checks[0].abort_scrub = None;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(missing)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 2. Empty readback -> FalseGreenDetected.
        let mut empty_readback = passing_evidence_for(&m03);
        empty_readback.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
            slot_bytes_readback: Vec::new(),
            sender_counter_before: 7,
            sender_counter_after: 8,
        });
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(empty_readback)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 3. Nonzero byte in readback -> FalseGreenDetected.
        let mut nonzero = passing_evidence_for(&m03);
        let mut dirty = vec![0_u8; 64];
        dirty[17] = 0xA5;
        nonzero.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
            slot_bytes_readback: dirty,
            sender_counter_before: 7,
            sender_counter_after: 8,
        });
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(nonzero)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 4. Non-advancing, jumped, or wrapped counter -> FalseGreenDetected.
        for (before, after) in [(7, 7), (7, 9), (u64::MAX, 0)] {
            let mut bad_ctr = passing_evidence_for(&m03);
            bad_ctr.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
                slot_bytes_readback: vec![0_u8; 64],
                sender_counter_before: before,
                sender_counter_after: after,
            });
            assert!(matches!(
                evaluate_row(m03.clone(), ProbeOutcome::Executed(bad_ctr)).status,
                RowStatus::Fail {
                    reason: FailReason::FalseGreenDetected {
                        fault: FaultInjectionKind::CodecAbortAfterReserve,
                        ..
                    },
                    ..
                }
            ));
        }

        // 5. Leaked egress bytes on MustBeZeroEgress fault -> FalseGreenDetected.
        let mut leaked_egress = passing_evidence_for(&m03);
        leaked_egress.planted_fault_checks[0].observed_egress_bytes = 1;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(leaked_egress)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 6. M03 BitFlip leaking delivery -> FalseGreenDetected.
        let mut bitflip_leaked = passing_evidence_for(&m03);
        let flip_check = bitflip_leaked
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .expect("M03 BitFlip");
        flip_check.observed_deliveries = 1;
        flip_check.observed_refusal_cause = None;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(bitflip_leaked)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn catalog_enforces_safety_boundary_protection_bindings_and_no_oracle_tags() {
        let rows = matrix_catalog();
        assert_eq!(rows.len(), MATRIX_ROW_COUNT);
        let mut has_direct_safety_serialized_plain = false;

        for (idx, row) in rows.iter().enumerate() {
            assert_eq!(row.id, format!("M{:02}", idx + 1));
            assert!(!row.path.contains("iceoryx2(QM)"));
            assert!(!row.path.contains("LoLa(QM)"));
            if row.category == RowCategory::DirectSafetyShm
                && row.wire_and_safety_mode.contains("Serialized")
                && row.wire_and_safety_mode.contains("Plain")
            {
                has_direct_safety_serialized_plain = true;
            }
            for tool in row.planned_tools {
                assert_ne!(tool.as_str(), "Oracle");
            }
            let is_black_channel = matches!(row.id, "M08" | "M09" | "M10");
            for sub in row.required_subcases {
                if let SubcaseKind::PositiveDelivery {
                    required_hops,
                    require_black_channel_frame_match,
                    ..
                } = sub.kind
                {
                    let expected_hops = if is_black_channel || row.id == "M06" {
                        2
                    } else {
                        1
                    };
                    assert_eq!(required_hops, expected_hops);
                    assert_eq!(require_black_channel_frame_match, is_black_channel);
                }
            }
        }
        assert!(has_direct_safety_serialized_plain);

        let m03 = row_by_id("M03");
        assert!(matches!(
            m03.required_subcases[0].kind,
            SubcaseKind::PositiveDelivery {
                protection: SubcaseProtection::Plain,
                expected_encoding_id: Some(2),
                ..
            }
        ));
        assert!(matches!(
            m03.required_subcases[1].kind,
            SubcaseKind::PositiveDelivery {
                protection: SubcaseProtection::E2eProfile1,
                expected_encoding_id: Some(0xF102),
                ..
            }
        ));
    }

    #[test]
    fn all_16_rows_pass_when_complete_observed_evidence_is_supplied_and_stay_not_run_when_unwired()
    {
        let board_unwired = CapabilityBoard::evaluate(&UnwiredAdapter);
        let summary_unwired = board_unwired.summary();
        assert_eq!(summary_unwired.total, MATRIX_ROW_COUNT);
        assert_eq!(summary_unwired.pass, 0);
        assert_eq!(summary_unwired.fail, 0);
        assert_eq!(summary_unwired.not_run, MATRIX_ROW_COUNT);
        assert_eq!(summary_unwired.capabilities.not_implemented, 3);
        assert_eq!(summary_unwired.capabilities.not_run, 7);
        assert_eq!(summary_unwired.verification_not_run, MATRIX_ROW_COUNT);

        for cap in &board_unwired.capabilities {
            if matches!(cap.id, "C06" | "C07" | "C08") {
                assert_eq!(cap.status, CapabilityConformanceStatus::NotImplemented);
            } else {
                assert_eq!(cap.status, CapabilityConformanceStatus::NotRun);
            }
        }

        struct AllPassAdapter;
        impl ProbeAdapter for AllPassAdapter {
            fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
                ProbeOutcome::Executed(passing_evidence_for(spec))
            }
        }

        let board_pass = CapabilityBoard::evaluate(&AllPassAdapter);
        let summary_pass = board_pass.summary();
        assert_eq!(summary_pass.pass, MATRIX_ROW_COUNT);
        assert_eq!(summary_pass.fail, 0);
        assert_eq!(summary_pass.not_run, 0);
        assert_eq!(summary_pass.capabilities.pass, 7);
        assert_eq!(summary_pass.capabilities.not_implemented, 3);
        assert_eq!(summary_pass.verification_partial, MATRIX_ROW_COUNT);

        for row in &board_pass.rows {
            assert!(matches!(row.status, RowStatus::Pass { .. }));
            assert!(!row.spec.path.contains("iceoryx2(QM)"));
            assert!(!row.spec.path.contains("LoLa(QM)"));
            assert!(row.spec.category != RowCategory::DirectSafetyShm || row.spec.id != "M12");
        }
        assert!(STANDING_DISCLOSURES.contains("PRODUCT_QUALIFICATION_PASS = false"));
    }

    #[test]
    fn break_test_positive_subcase_rejects_contradictory_refusal_cause() {
        let m03 = row_by_id("M03");
        let mut contradictory = passing_evidence_for(&m03);
        contradictory.subcases[0].observed_refusal_cause = Some(RefusalCause::ExpiredTtl);
        let res = evaluate_row(m03, ProbeOutcome::Executed(contradictory));
        assert!(matches!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedRefusalOnPositiveRow {
                    ref subcase_id,
                    observed_cause: RefusalCause::ExpiredTtl,
                },
                ..
            } if subcase_id == "iceoryx2_protobuf_plain"
        ));
    }

    #[test]
    fn break_test_exact_tx_custody_rejects_surplus_or_missing_reserve_commit_abort() {
        let m03 = row_by_id("M03");

        // 1. Surplus reserve (uncommitted & unaborted reservation leak) -> UnverifiedTraitPath.
        let mut surplus_reserve = passing_evidence_for(&m03);
        surplus_reserve.subcases[0].hop_instrumentation[0].tx_reserve_calls = 2;
        surplus_reserve.subcases[0].hop_instrumentation[0].tx_commit_calls = 1;
        surplus_reserve.subcases[0].hop_instrumentation[0].tx_abort_calls = 0;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(surplus_reserve)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        // 2. Surplus commit without matching reserve -> UnverifiedTraitPath.
        let mut surplus_commit = passing_evidence_for(&m03);
        surplus_commit.subcases[0].hop_instrumentation[0].tx_reserve_calls = 1;
        surplus_commit.subcases[0].hop_instrumentation[0].tx_commit_calls = 2;
        surplus_commit.subcases[0].hop_instrumentation[0].tx_abort_calls = 0;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(surplus_commit)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        // 3. Surplus abort without matching reserve -> UnverifiedTraitPath.
        let mut surplus_abort = passing_evidence_for(&m03);
        surplus_abort.subcases[0].hop_instrumentation[0].tx_reserve_calls = 1;
        surplus_abort.subcases[0].hop_instrumentation[0].tx_commit_calls = 1;
        surplus_abort.subcases[0].hop_instrumentation[0].tx_abort_calls = 1;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(surplus_abort)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        // 4. Arithmetic overflow on commit + abort -> UnverifiedTraitPath.
        let mut overflow = passing_evidence_for(&m03);
        overflow.subcases[0].hop_instrumentation[0].tx_reserve_calls = 1;
        overflow.subcases[0].hop_instrumentation[0].tx_commit_calls = u32::MAX;
        overflow.subcases[0].hop_instrumentation[0].tx_abort_calls = 2;
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(overflow)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));

        // 5. Balanced reserve == commit + abort (e.g., 1 aborted + 1 committed = 2 reserves) passes.
        let mut balanced = passing_evidence_for(&m03);
        balanced.subcases[0].hop_instrumentation[0].tx_reserve_calls = 2;
        balanced.subcases[0].hop_instrumentation[0].tx_commit_calls = 1;
        balanced.subcases[0].hop_instrumentation[0].tx_abort_calls = 1;
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(balanced)).status,
            RowStatus::Pass { .. }
        ));
    }

    #[test]
    fn break_test_m06_and_m02_trait_refusal_enforce_requested_prepare_rx_access_class() {
        // M06 TraitPathRefusal must require `SourceAccess` requested at `prepare_rx`.
        let m06 = row_by_id("M06");
        for bad_class in [None, Some(LoanAccessClass::Held)] {
            let mut ev = passing_evidence_for(&m06);
            ev.planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
                .unwrap()
                .trait_path_refusal
                .as_mut()
                .unwrap()
                .requested_ingress_access_class = bad_class;
            assert!(matches!(
                evaluate_row(m06.clone(), ProbeOutcome::Executed(ev)).status,
                RowStatus::Fail {
                    reason: FailReason::FalseGreenDetected {
                        fault: FaultInjectionKind::TraitPathRefusal,
                        ..
                    },
                    ..
                }
            ));
        }

        // M02 TraitPathRefusal must require `Held` requested at `prepare_rx`.
        let m02 = row_by_id("M02");
        assert!(
            m02.required_faults
                .iter()
                .any(|f| f.fault == FaultInjectionKind::TraitPathRefusal)
        );
        for bad_class in [None, Some(LoanAccessClass::SourceAccess)] {
            let mut ev = passing_evidence_for(&m02);
            ev.planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
                .unwrap()
                .trait_path_refusal
                .as_mut()
                .unwrap()
                .requested_ingress_access_class = bad_class;
            assert!(matches!(
                evaluate_row(m02.clone(), ProbeOutcome::Executed(ev)).status,
                RowStatus::Fail {
                    reason: FailReason::FalseGreenDetected {
                        fault: FaultInjectionKind::TraitPathRefusal,
                        ..
                    },
                    ..
                }
            ));
        }
    }

    #[test]
    fn break_test_m08_cancel_recovery_enforces_exposure_zero_retry_and_followup_delivery() {
        let m08 = row_by_id("M08");

        // Retry after uncertain exposure (attempts == 2) MUST FAIL.
        let mut retried = passing_evidence_for(&m08);
        retried
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelAfterExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .cancelled_frame_attempts = 2;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(retried)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelAfterExposure,
                    ..
                },
                ..
            }
        ));

        // Stranded kernel slot or missing follow-up delivery MUST FAIL.
        let mut stranded = passing_evidence_for(&m08);
        stranded
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelBeforeExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .followup_deliveries = 0;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(stranded)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelBeforeExposure,
                    ..
                },
                ..
            }
        ));

        // Truncated 1-byte black_channel_frames vector MUST FAIL (rejects short-frame / short-worker).
        let mut short_frame = passing_evidence_for(&m08);
        let bc = short_frame.subcases[0]
            .black_channel_frames
            .as_mut()
            .unwrap();
        bc.first_shm_egress_bytes.truncate(1);
        bc.last_shm_ingress_bytes.truncate(1);
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(short_frame)).status,
            RowStatus::Fail {
                reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                ..
            }
        ));

        // Truncated bit_flip frame (bitflip-truncate) MUST FAIL.
        let mut trunc_bf = passing_evidence_for(&m08);
        let bf = trunc_bf
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        bf.corrupted_frame_bytes = bf.source_frame_bytes.clone();
        bf.corrupted_frame_bytes.pop();
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(trunc_bf)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));

        // KeyMutation with priority mismatch (key-priority) MUST FAIL.
        let mut km_prio = passing_evidence_for(&m08);
        let km = km_prio
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap();
        km.published_priority = up_core::UPriority::CS2.to_i32();
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(km_prio)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ..
                },
                ..
            }
        ));

        // KeyMutation with undecodable metadata 0xff (key-invalid) MUST FAIL.
        let mut km_inv = passing_evidence_for(&m08);
        km_inv
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap()
            .published_metadata_bytes = vec![0xff];
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(km_inv)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m08_bitflip_rejects_pre_corrupted_extent_crc_payload_counter_and_passes_valid() {
        let m08 = row_by_id("M08");

        // 0. Valid 69-byte pre-flip frame (32-byte Topic header + 37-byte plaintext payload)
        //    + exact 1-bit payload flip -> PASSES.
        let clean = passing_evidence_for(&m08);
        let clean_bf = clean
            .planted_fault_checks
            .iter()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_ref()
            .unwrap();
        assert_eq!(clean_bf.source_frame_bytes.len(), 69);
        assert_eq!(clean_bf.corrupted_frame_bytes.len(), 69);
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(clean)).status,
            RowStatus::Pass {
                verified_fault_hooks: 8,
                ..
            }
        ));

        // 1. Pre-corrupted extent (declared 68 on 69-byte frame -> E2eError::Corrupt BEFORE flip)
        //    MUST FAIL with pre-fault E2E diagnostic.
        let mut bad_extent = passing_evidence_for(&m08);
        let bf = bad_extent
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        let extent_68 = u32::try_from(bf.source_frame_bytes.len() - 1).unwrap();
        assert_eq!(extent_68, 68);
        bf.source_frame_bytes[4..8].copy_from_slice(&extent_68.to_be_bytes());
        bf.corrupted_frame_bytes = bf.source_frame_bytes.clone();
        bf.corrupted_frame_bytes[bf.expected_flip_offset] ^= 0x01;
        let res_extent = evaluate_row(m08.clone(), ProbeOutcome::Executed(bad_extent));
        assert!(matches!(
            res_extent.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("E2eProfile1::verify_serialized") && detail.contains("Corrupt")
        ));

        // 2. Pre-corrupted CRC before Classic flip (post-flip still differs by 1 payload bit)
        //    MUST FAIL with E2eError::Corrupt diagnostic.
        let mut bad_crc = passing_evidence_for(&m08);
        let bf_crc = bad_crc
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        bf_crc.source_frame_bytes[24] ^= 0x01;
        bf_crc.corrupted_frame_bytes = bf_crc.source_frame_bytes.clone();
        bf_crc.corrupted_frame_bytes[bf_crc.expected_flip_offset] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(bad_crc)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("E2eProfile1::verify_serialized") && detail.contains("Corrupt")
        ));

        // 3. Wrong plaintext payload bytes sealed in pre_flip_bytes MUST FAIL.
        let mut wrong_payload = passing_evidence_for(&m08);
        let bf_pay = wrong_payload
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        let other_payload = b"different-plaintext-payload-000000001".to_vec();
        let resealed_other =
            test_sealed_e2e_topic_frame(DataId::new(bf_pay.expected_data_id), 1, &other_payload);
        bf_pay.source_frame_bytes = resealed_other.clone();
        bf_pay.corrupted_frame_bytes = resealed_other;
        bf_pay.corrupted_frame_bytes[bf_pay.expected_flip_offset] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wrong_payload)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("plaintext payload mismatch")
        ));

        // 4. Wrong sender counter in pre_flip_bytes (counter = 2 vs expected = 1) MUST FAIL.
        let mut wrong_counter = passing_evidence_for(&m08);
        let bf_ctr = wrong_counter
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        let resealed_ctr2 = test_sealed_e2e_topic_frame(
            DataId::new(bf_ctr.expected_data_id),
            2,
            &bf_ctr.expected_payload_bytes,
        );
        bf_ctr.source_frame_bytes = resealed_ctr2.clone();
        bf_ctr.corrupted_frame_bytes = resealed_ctr2;
        bf_ctr.corrupted_frame_bytes[bf_ctr.expected_flip_offset] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wrong_counter)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("sender counter mismatch")
        ));

        // 5. Wrong DataId sealed in pre_flip_bytes MUST FAIL.
        let mut wrong_id = passing_evidence_for(&m08);
        let bf_id = wrong_id
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        let other_id = test_default_data_id(0x8002);
        let resealed_other_id =
            test_sealed_e2e_topic_frame(other_id, 1, &bf_id.expected_payload_bytes);
        bf_id.source_frame_bytes = resealed_other_id.clone();
        bf_id.corrupted_frame_bytes = resealed_other_id;
        bf_id.corrupted_frame_bytes[bf_id.expected_flip_offset] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wrong_id)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("UndeclaredId")
        ));

        // 6. Bit-flip targeting the 32-byte header (offset 4 = extent) instead of payload MUST FAIL.
        let mut header_flip = passing_evidence_for(&m08);
        let bf_hdr = header_flip
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        bf_hdr.expected_flip_offset = 4;
        bf_hdr.corrupted_frame_bytes = bf_hdr.source_frame_bytes.clone();
        bf_hdr.corrupted_frame_bytes[4] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(header_flip)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("outside CRC-covered payload range")
        ));

        // 7. Plain encoding (not PrivateUse) in outer metadata on BitFlip MUST FAIL.
        let mut plain_meta = passing_evidence_for(&m08);
        let bf_plain = plain_meta
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .unwrap()
            .bit_flip
            .as_mut()
            .unwrap();
        let plain_bytes = test_publish_metadata_bytes(0x8001, PROTOBUF_ENCODING.0);
        bf_plain.source_outer_metadata_bytes = plain_bytes.clone();
        bf_plain.observed_outer_metadata_bytes = plain_bytes;
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(plain_meta)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ref detail,
                },
                ..
            } if detail.contains("not private-use")
        ));
    }

    #[test]
    fn break_test_m08_all_other_faults_reject_pre_corrupted_e2e_frame_and_missing_baseline() {
        let m08 = row_by_id("M08");
        let non_bitflip_faults = [
            FaultInjectionKind::KeyMutation,
            FaultInjectionKind::UnknownMetadata,
            FaultInjectionKind::WithheldRelease,
            FaultInjectionKind::CancelBeforeExposure,
            FaultInjectionKind::CancelAfterExposure,
            FaultInjectionKind::ForcedClassicFallbackOnLoan,
            FaultInjectionKind::TraitPathRefusal,
        ];

        for fault in non_bitflip_faults {
            // 1. Pre-corrupted extent (len - 1 in header [4..8]) MUST FAIL.
            let mut bad_extent = passing_evidence_for(&m08);
            let pre = bad_extent
                .planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == fault)
                .unwrap()
                .pre_fault_e2e
                .as_mut()
                .unwrap();
            let bad_len = u32::try_from(pre.frame_bytes.len() - 1).unwrap();
            pre.frame_bytes[4..8].copy_from_slice(&bad_len.to_be_bytes());
            assert!(
                matches!(
                    evaluate_row(m08.clone(), ProbeOutcome::Executed(bad_extent)).status,
                    RowStatus::Fail {
                        reason: FailReason::FalseGreenDetected { fault: f, .. },
                        ..
                    } if f == fault
                ),
                "{fault:?} must reject pre-corrupted E2E extent"
            );

            // 2. Pre-corrupted CRC MUST FAIL.
            let mut bad_crc = passing_evidence_for(&m08);
            bad_crc
                .planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == fault)
                .unwrap()
                .pre_fault_e2e
                .as_mut()
                .unwrap()
                .frame_bytes[24] ^= 0x01;
            assert!(
                matches!(
                    evaluate_row(m08.clone(), ProbeOutcome::Executed(bad_crc)).status,
                    RowStatus::Fail {
                        reason: FailReason::FalseGreenDetected { fault: f, .. },
                        ..
                    } if f == fault
                ),
                "{fault:?} must reject pre-corrupted E2E CRC"
            );

            // 3. Missing pre_fault_e2e baseline MUST FAIL.
            let mut missing_pre = passing_evidence_for(&m08);
            missing_pre
                .planted_fault_checks
                .iter_mut()
                .find(|c| c.fault == fault)
                .unwrap()
                .pre_fault_e2e = None;
            assert!(
                matches!(
                    evaluate_row(m08.clone(), ProbeOutcome::Executed(missing_pre)).status,
                    RowStatus::Fail {
                        reason: FailReason::FalseGreenDetected { fault: f, .. },
                        ..
                    } if f == fault
                ),
                "{fault:?} must reject missing pre_fault_e2e evidence"
            );
        }

        // UnknownMetadata with purely canonical metadata (no trailing unknown field) MUST FAIL.
        let mut um_canonical = passing_evidence_for(&m08);
        um_canonical
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::UnknownMetadata)
            .unwrap()
            .pre_fault_e2e
            .as_mut()
            .unwrap()
            .outer_metadata_bytes =
            test_publish_metadata_bytes(0x8001, PROTOBUF_E2E_PROFILE1_ENCODING.0);
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(um_canonical)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::UnknownMetadata,
                    ..
                },
                ..
            }
        ));

        // KeyMutation with malformed non-11-segment key expression MUST FAIL.
        let mut km_bad_key = passing_evidence_for(&m08);
        km_bad_key
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap()
            .published_key_expr = "invalid/key".to_owned();
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(km_bad_key)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ..
                },
                ..
            }
        ));

        // M08 TraitPathRefusal requesting Held instead of SourceAccess MUST FAIL.
        let mut tr_held = passing_evidence_for(&m08);
        tr_held
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
            .unwrap()
            .trait_path_refusal
            .as_mut()
            .unwrap()
            .requested_ingress_access_class = Some(LoanAccessClass::Held);
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(tr_held)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m08_key_mutation_rejects_wire_qos_mismatch_and_noncanonical_metadata() {
        let m08 = row_by_id("M08");

        // 1. Wire QoS mismatch: sender self-reports CS1, differential witness drops.
        let mut wire_qos_drop = passing_evidence_for(&m08);
        let km = wire_qos_drop
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap();
        km.observed_wire_priority = None;
        km.key_only_witness_delivered = 0;
        km.key_only_witness_malformed_dropped = 1;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wire_qos_drop)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ref detail,
                },
                ..
            } if detail.contains("wire QoS")
        ));

        // 2. Author variant: witness reports wrong wire priority (CS2 vs decoded CS1).
        let mut wrong_wire_prio = passing_evidence_for(&m08);
        wrong_wire_prio
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap()
            .observed_wire_priority = Some(up_core::UPriority::CS2.to_i32());
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wrong_wire_prio)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ..
                },
                ..
            }
        ));

        // 3. Non-canonical published metadata with trailing unknown field bytes.
        let mut km_extra = passing_evidence_for(&m08);
        km_extra
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::KeyMutation)
            .unwrap()
            .key_mutation
            .as_mut()
            .unwrap()
            .published_metadata_bytes
            .extend_from_slice(&[0x98, 0x06, 0x01]);
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(km_extra)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::KeyMutation,
                    ref detail,
                },
                ..
            } if detail.contains("non-canonical")
        ));
    }

    #[test]
    fn break_test_m08_unknown_metadata_rejects_duplicate_known_field_and_malformed_suffix() {
        let m08 = row_by_id("M08");

        // 1. Duplicate known TTL field #6 = 5000 (`[0x30, 0x88, 0x27]`).
        let mut dup_ttl = passing_evidence_for(&m08);
        let base_meta = test_publish_metadata_bytes(0x8001, PROTOBUF_E2E_PROFILE1_ENCODING.0);
        let mut with_dup_ttl = base_meta.clone();
        with_dup_ttl.extend_from_slice(&[0x30, 0x88, 0x27]);
        dup_ttl
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::UnknownMetadata)
            .unwrap()
            .pre_fault_e2e
            .as_mut()
            .unwrap()
            .outer_metadata_bytes = with_dup_ttl;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(dup_ttl)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::UnknownMetadata,
                    ref detail,
                },
                ..
            } if detail.contains("#6")
        ));

        // 2. Author variant: unknown field followed by duplicate known TTL field.
        let mut mixed_suffix = passing_evidence_for(&m08);
        let mut with_mixed = base_meta.clone();
        with_mixed.extend_from_slice(&[0x98, 0x06, 0x01, 0x30, 0x88, 0x27]);
        mixed_suffix
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::UnknownMetadata)
            .unwrap()
            .pre_fault_e2e
            .as_mut()
            .unwrap()
            .outer_metadata_bytes = with_mixed;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(mixed_suffix)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::UnknownMetadata,
                    ..
                },
                ..
            }
        ));

        // 3. Author variant: valid length-delimited unknown field #100 passes.
        let mut valid_ld = passing_evidence_for(&m08);
        let mut with_ld = base_meta;
        with_ld.extend_from_slice(&[0xa2, 0x06, 0x02, 0xab, 0xcd]);
        valid_ld
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::UnknownMetadata)
            .unwrap()
            .pre_fault_e2e
            .as_mut()
            .unwrap()
            .outer_metadata_bytes = with_ld;
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(valid_ld)).status,
            RowStatus::Pass { .. }
        ));
    }

    #[test]
    fn break_test_m08_cancel_after_exposure_binds_frame1_wire_and_outer_metadata() {
        let m08 = row_by_id("M08");

        // 1. Frame-1 received outer metadata carries a mutated TTL (5001 vs 5000).
        let mut ttl_mut = passing_evidence_for(&m08);
        let topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("topic");
        let uuid = uuid_v7_at_ms(1_798_851_970_000, 0x42);
        let mutated_attrs =
            build_publish_attributes(uuid, &topic, PROTOBUF_E2E_PROFILE1_ENCODING, 5_001)
                .expect("attrs 5001");
        let mutated_meta = encode_attributes_wire(&mutated_attrs).expect("encode 5001");
        ttl_mut
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelAfterExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .first_frame_evidence
            .as_mut()
            .unwrap()
            .last_outer_metadata_bytes = mutated_meta;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(ttl_mut)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelAfterExposure,
                    ..
                },
                ..
            }
        ));

        // 2. Author variant: frame-1 received wire bytes differ from sender egress wire bytes.
        let mut wire_mut = passing_evidence_for(&m08);
        wire_mut
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelAfterExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .first_frame_evidence
            .as_mut()
            .unwrap()
            .last_shm_ingress_bytes[0] ^= 0x01;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(wire_mut)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelAfterExposure,
                    ..
                },
                ..
            }
        ));

        // 3. Author variant: CancelAfterExposure missing first_frame_evidence MUST FAIL.
        let mut missing_f1 = passing_evidence_for(&m08);
        missing_f1
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelAfterExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .first_frame_evidence = None;
        assert!(matches!(
            evaluate_row(m08.clone(), ProbeOutcome::Executed(missing_f1)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelAfterExposure,
                    ..
                },
                ..
            }
        ));

        // 4. Author variant: CancelBeforeExposure reporting unexpected frame-1 evidence MUST FAIL.
        let mut unexpected_f1 = passing_evidence_for(&m08);
        let pre = unexpected_f1
            .planted_fault_checks
            .iter()
            .find(|c| c.fault == FaultInjectionKind::CancelBeforeExposure)
            .unwrap()
            .pre_fault_e2e
            .as_ref()
            .unwrap()
            .clone();
        unexpected_f1
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::CancelBeforeExposure)
            .unwrap()
            .cancel_recovery
            .as_mut()
            .unwrap()
            .first_frame_evidence = Some(BlackChannelFrameEvidence {
            first_shm_egress_bytes: pre.frame_bytes.clone(),
            last_shm_ingress_bytes: pre.frame_bytes,
            first_outer_metadata_bytes: pre.outer_metadata_bytes.clone(),
            last_outer_metadata_bytes: pre.outer_metadata_bytes,
        });
        assert!(matches!(
            evaluate_row(m08, ProbeOutcome::Executed(unexpected_f1)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CancelBeforeExposure,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m06_midcopy_source_mutation_rejects_precorrupted_noop_and_wrong_offset() {
        let m06 = row_by_id("M06");
        assert!(matches!(
            evaluate_row(
                m06.clone(),
                ProbeOutcome::Executed(passing_evidence_for(&m06))
            )
            .status,
            RowStatus::Pass { .. }
        ));

        // 1. Frame pre-corrupted before publish with no mid-copy mutation (mask 0x00).
        let mut pre_noop = passing_evidence_for(&m06);
        let mc = pre_noop
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::MidCopySourceMutation)
            .unwrap()
            .mid_copy_source_mutation
            .as_mut()
            .unwrap();
        mc.pre_mutation_frame_bytes[NATIVE_COVERED_FLIP_WIRE_OFFSET] ^= 0x01;
        mc.post_mutation_frame_bytes = mc.pre_mutation_frame_bytes.clone();
        mc.observed_receiver_frame_bytes = mc.post_mutation_frame_bytes.clone();
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(pre_noop)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    ref detail,
                },
                ..
            } if detail.contains("verify_spans")
        ));

        // 2. Valid pre-mutation frame with no mid-copy bit flip (0-bit diff).
        let mut noop = passing_evidence_for(&m06);
        let mc = noop
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::MidCopySourceMutation)
            .unwrap()
            .mid_copy_source_mutation
            .as_mut()
            .unwrap();
        mc.post_mutation_frame_bytes = mc.pre_mutation_frame_bytes.clone();
        mc.observed_receiver_frame_bytes = mc.post_mutation_frame_bytes.clone();
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(noop)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    ref detail,
                },
                ..
            } if detail.contains("exact 1-bit XOR")
        ));

        // 3. Author variant: pre-corrupted CRC BEFORE publish + 1-bit covered flip during mid-copy.
        let mut pre_crc = passing_evidence_for(&m06);
        let mc = pre_crc
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::MidCopySourceMutation)
            .unwrap()
            .mid_copy_source_mutation
            .as_mut()
            .unwrap();
        mc.pre_mutation_frame_bytes[FrameKind::Topic.crc_offset()] ^= 0x01;
        mc.post_mutation_frame_bytes[FrameKind::Topic.crc_offset()] ^= 0x01;
        mc.observed_receiver_frame_bytes = mc.post_mutation_frame_bytes.clone();
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(pre_crc)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    ref detail,
                },
                ..
            } if detail.contains("verify_spans")
        ));

        // 4. Author variant: mid-copy flips an interior padding byte instead of covered offset.
        let mut pad_flip = passing_evidence_for(&m06);
        let mc = pad_flip
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::MidCopySourceMutation)
            .unwrap()
            .mid_copy_source_mutation
            .as_mut()
            .unwrap();
        mc.post_mutation_frame_bytes = mc.pre_mutation_frame_bytes.clone();
        mc.post_mutation_frame_bytes[FrameKind::Topic.header_size() + NATIVE_PADDING_OFFSET_A] ^=
            0x01;
        mc.observed_receiver_frame_bytes = mc.post_mutation_frame_bytes.clone();
        assert!(matches!(
            evaluate_row(m06.clone(), ProbeOutcome::Executed(pad_flip)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    ..
                },
                ..
            }
        ));

        // 5. Author variant: missing mid_copy_source_mutation evidence MUST FAIL.
        let mut missing_mc = passing_evidence_for(&m06);
        missing_mc
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::MidCopySourceMutation)
            .unwrap()
            .mid_copy_source_mutation = None;
        assert!(matches!(
            evaluate_row(m06, ProbeOutcome::Executed(missing_mc)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_per_frame_per_hop_copy_budget_rejects_summed_hide_and_third_copy() {
        let m09 = row_by_id("M09");
        assert!(matches!(
            evaluate_row(
                m09.clone(),
                ProbeOutcome::Executed(passing_evidence_for(&m09))
            )
            .status,
            RowStatus::Pass {
                verified_subcases: 1,
                total_tx_slot_writes: 4,
                total_rx_payload_borrows: 2,
                total_rx_copy_out_calls: 2,
                held_pointer_identities_verified: 2,
                total_observed_deliveries: 2,
                verified_fault_hooks: 2,
                ..
            }
        ));

        // 1. Multi-frame subcase omitting frame_observations (attempting to hide 2 frames in a summed total) MUST FAIL.
        let mut summed_only = passing_evidence_for(&m09);
        summed_only.subcases[0].frame_observations.clear();
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(summed_only)).status,
            RowStatus::Fail {
                reason: FailReason::PerFrameObservationMismatch {
                    expected_frames: 2,
                    observed_frames: 0,
                    ..
                },
                ..
            }
        ));

        // 2. Third copy across two frames on Hop 0 (frame 0 = 1 copy, frame 1 = 2 copies) MUST FAIL.
        let mut third_copy_hop0 = passing_evidence_for(&m09);
        third_copy_hop0.subcases[0].frame_observations[1].hop_instrumentation[0]
            .rx_copy_payload_into_calls = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(third_copy_hop0)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { ref hop_id, .. },
                ..
            } if hop_id == "hop-1"
        ));

        // 3. Valid-looking Held ingress substituted on frame 0 Hop 0 ALONE (frame 1 untouched)
        // MUST FAIL immediately with LoanAccessClassMismatch before any generic Held branch runs.
        let mut held_ingress_only = passing_evidence_for(&m09);
        let wire_len0 = held_ingress_only.subcases[0].frame_observations[0]
            .black_channel_frames
            .as_ref()
            .unwrap()
            .first_shm_egress_bytes
            .len();
        let f0_hop0 =
            &mut held_ingress_only.subcases[0].frame_observations[0].hop_instrumentation[0];
        f0_hop0.rx_copy_payload_into_calls = 0;
        f0_hop0.rx_payload_borrow_calls = 1;
        f0_hop0.rx_held_evidence_calls = 1;
        f0_hop0.rx_source_access_evidence_calls = 0;
        f0_hop0.held_pointer_identity = Some(PointerIdentityObservation {
            borrowed_ptr_addr: 0x7f00_0000_3000,
            evidence_payload_base: 0x7f00_0000_3000,
            evidence_payload_align: 8,
            evidence_extent: u32::try_from(wire_len0).unwrap(),
            observed_len: wire_len0,
            evidence_initialized_len: u32::try_from(wire_len0).unwrap(),
        });
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(held_ingress_only)).status,
            RowStatus::Fail {
                reason: FailReason::LoanAccessClassMismatch { ref hop_id, .. },
                ..
            } if hop_id == "hop-1"
        ));

        // 3b. SourceAccess ingress with forbidden payload borrow on frame 0 Hop 0 MUST FAIL.
        let mut sa_borrow_ingress = passing_evidence_for(&m09);
        sa_borrow_ingress.subcases[0].frame_observations[0].hop_instrumentation[0]
            .rx_payload_borrow_calls = 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(sa_borrow_ingress)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { ref hop_id, .. },
                ..
            } if hop_id == "hop-1"
        ));

        // 4. Third copy across two frames on Held egress Hop 1 (frame 1 Hop 1 adds 1 copy) MUST FAIL.
        let mut third_copy_hop1 = passing_evidence_for(&m09);
        third_copy_hop1.subcases[0].frame_observations[1].hop_instrumentation[1]
            .rx_copy_payload_into_calls = 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(third_copy_hop1)).status,
            RowStatus::Fail {
                reason: FailReason::ApiPassBudgetExceeded { ref hop_id, .. },
                ..
            } if hop_id == "hop-2"
        ));

        // 5. Surplus TX commit on one frame (2 commits for 1 frame) MUST FAIL exact custody.
        let mut surplus_commit = passing_evidence_for(&m09);
        let f1_hop0 = &mut surplus_commit.subcases[0].frame_observations[1].hop_instrumentation[0];
        f1_hop0.tx_reserve_calls = 2;
        f1_hop0.tx_commit_calls = 2;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(surplus_commit)).status,
            RowStatus::Fail {
                reason: FailReason::UnverifiedTraitPath { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m09_replay_restart_rejects_window_reset_reused_pid_expired_ttl_and_altered_bytes()
    {
        let m09 = row_by_id("M09");

        // 1. Replay window reset on restart in positive subcase (`post_restart_window_floor = 2`).
        let mut reset_win = passing_evidence_for(&m09);
        reset_win.subcases[0]
            .qm_restart
            .as_mut()
            .unwrap()
            .post_restart_window_floor = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(reset_win)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { .. },
                ..
            }
        ));

        // 2. Reused pre-restart ingress PID in positive subcase.
        let mut reused_in = passing_evidence_for(&m09);
        let pre_in = reused_in.subcases[0]
            .qm_restart
            .as_ref()
            .unwrap()
            .pre_restart_ingress_pid;
        reused_in.subcases[0]
            .qm_restart
            .as_mut()
            .unwrap()
            .post_restart_ingress_pid = pre_in;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(reused_in)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { ref detail, .. },
                ..
            } if detail.contains("reused or duplicate OS PID")
        ));

        // 3. Reused pre-restart egress PID in positive subcase.
        let mut reused_eg = passing_evidence_for(&m09);
        let pre_eg = reused_eg.subcases[0]
            .qm_restart
            .as_ref()
            .unwrap()
            .pre_restart_egress_pid;
        reused_eg.subcases[0]
            .qm_restart
            .as_mut()
            .unwrap()
            .post_restart_egress_pid = pre_eg;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(reused_eg)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { ref detail, .. },
                ..
            } if detail.contains("reused or duplicate OS PID")
        ));

        // 4. Pre-restart QM workers not retired cleanly before replacement spawn.
        let mut dirty_retire = passing_evidence_for(&m09);
        dirty_retire.subcases[0]
            .qm_restart
            .as_mut()
            .unwrap()
            .pre_restart_workers_exited_cleanly = false;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(dirty_retire)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { .. },
                ..
            }
        ));

        // 5. Non-persistent safety receiver (different recipient PID on frame 1).
        let mut changed_rx = passing_evidence_for(&m09);
        changed_rx.subcases[0].deliveries[1].recipient_id = "sub-pid-9999".to_owned();
        changed_rx.subcases[0].frame_observations[1].deliveries[0].recipient_id =
            "sub-pid-9999".to_owned();
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(changed_rx)).status,
            RowStatus::Fail {
                reason: FailReason::DeliveryCountMismatch { .. },
                ..
            }
        ));

        // 6. One altered protected payload byte on post-restart frame 1.
        let mut altered_payload_f1 = passing_evidence_for(&m09);
        altered_payload_f1.subcases[0].frame_observations[1]
            .black_channel_frames
            .as_mut()
            .unwrap()
            .last_shm_ingress_bytes[FrameKind::Topic.header_size()] ^= 0x01;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(altered_payload_f1)).status,
            RowStatus::Fail {
                reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                ..
            }
        ));

        // 7. One altered outer metadata byte on post-restart frame 1.
        let mut altered_meta_f1 = passing_evidence_for(&m09);
        altered_meta_f1.subcases[0].frame_observations[1]
            .black_channel_frames
            .as_mut()
            .unwrap()
            .last_outer_metadata_bytes[0] ^= 0x01;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(altered_meta_f1)).status,
            RowStatus::Fail {
                reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                ..
            }
        ));

        // 8. Replay fault: expired TTL at judgment time MUST FAIL (expiry cannot masquerade as Replay).
        let mut expired_replay = passing_evidence_for(&m09);
        let rr = expired_replay
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap();
        rr.replay_frame.receiver_judged_at_ms =
            rr.replay_frame.frame_created_ms + u64::from(rr.replay_frame.frame_ttl_ms) + 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(expired_replay)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("expired")
        ));

        // 9. Replay fault: reused pre-restart PID MUST FAIL.
        let mut reused_replay_pid = passing_evidence_for(&m09);
        let rr_pid = reused_replay_pid
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap();
        rr_pid.qm_restart.post_restart_ingress_pid = rr_pid.qm_restart.pre_restart_ingress_pid;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(reused_replay_pid)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        // 10. Replay fault: pre-corrupted E2E frame masquerading as Replay MUST FAIL.
        let mut corrupt_replay = passing_evidence_for(&m09);
        let replay_check = corrupt_replay
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap();
        replay_check.pre_fault_e2e.as_mut().unwrap().frame_bytes[24] ^= 0x01;
        let rr_c = replay_check.replay_restart.as_mut().unwrap();
        rr_c.seed_frame.black_channel_frames.first_shm_egress_bytes[24] ^= 0x01;
        rr_c.seed_frame.black_channel_frames.last_shm_ingress_bytes[24] ^= 0x01;
        rr_c.replay_frame
            .black_channel_frames
            .first_shm_egress_bytes[24] ^= 0x01;
        rr_c.replay_frame
            .black_channel_frames
            .last_shm_ingress_bytes[24] ^= 0x01;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(corrupt_replay)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m09_wrong_data_id_rejects_acceptance_corrupt_expired_reused_pid_and_window_mutation()
     {
        let m09 = row_by_id("M09");

        // 1. Wrong Data-ID accepted (`observed_deliveries == 1`, no refusal) MUST FAIL.
        let mut accepted = passing_evidence_for(&m09);
        let check = accepted
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap();
        check.observed_deliveries = 1;
        check.observed_refusal_cause = None;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(accepted)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 2. Corrupted CRC frame masquerading as WrongDataId MUST FAIL.
        let mut corrupt_wd = passing_evidence_for(&m09);
        let wd = corrupt_wd
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap();
        wd.wrong_id_frame
            .black_channel_frames
            .first_shm_egress_bytes[24] ^= 0x01;
        wd.wrong_id_frame
            .black_channel_frames
            .last_shm_ingress_bytes[24] ^= 0x01;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(corrupt_wd)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 3. Expired TTL frame masquerading as WrongDataId MUST FAIL.
        let mut expired_wd = passing_evidence_for(&m09);
        let wd_exp = expired_wd
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap();
        wd_exp.wrong_id_frame.receiver_judged_at_ms = wd_exp.wrong_id_frame.frame_created_ms
            + u64::from(wd_exp.wrong_id_frame.frame_ttl_ms)
            + 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(expired_wd)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("expired")
        ));

        // 4. Mutated seeded replay window on WrongDataId MUST FAIL.
        let mut mutated_win = passing_evidence_for(&m09);
        mutated_win
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .replay_window
            .as_mut()
            .unwrap()
            .after_high_water = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(mutated_win)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 5. Reused pre-restart PID on WrongDataId MUST FAIL.
        let mut reused_pid = passing_evidence_for(&m09);
        let r = reused_pid
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .qm_restart
            .as_mut()
            .unwrap();
        r.post_restart_egress_pid = r.pre_restart_egress_pid;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(reused_pid)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 6. Failed follow-up valid admission at the same counter MUST FAIL.
        let mut bad_followup = passing_evidence_for(&m09);
        bad_followup
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .followup_valid_admitted = false;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(bad_followup)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 7. Altered outer metadata byte across transit on WrongDataId MUST FAIL.
        let mut altered_meta = passing_evidence_for(&m09);
        altered_meta
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .wrong_id_frame
            .black_channel_frames
            .last_outer_metadata_bytes[0] ^= 0x01;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(altered_meta)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m09_continuity_rejects_followup_reseed_empty_masks_below_floor_and_non_duplicate()
    {
        let m09 = row_by_id("M09");

        // 1. Replay follow-up reseeds a fresh window (floor=2, high=2) even though high reaches 2.
        let mut replay_reseed = passing_evidence_for(&m09);
        replay_reseed
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .followup_after_window
            .floor = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(replay_reseed)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("post-followup window mismatch")
        ));

        // 2. WrongDataId follow-up reseeds a fresh window (floor=2, high=2).
        let mut wd_reseed = passing_evidence_for(&m09);
        wd_reseed
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .followup_after_window
            .floor = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(wd_reseed)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("post-followup window mismatch")
        ));

        // 3. Empty all-zero seen_mask on Replay snapshot / windows MUST FAIL.
        let mut zero_mask_replay = passing_evidence_for(&m09);
        let rc = zero_mask_replay
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap();
        rc.replay_window.as_mut().unwrap().before_bitmap = 0;
        rc.replay_window.as_mut().unwrap().after_bitmap = 0;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(zero_mask_replay)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        // 4. Empty all-zero seen_mask on WrongDataId snapshot MUST FAIL.
        let mut zero_mask_wd = passing_evidence_for(&m09);
        let wc = zero_mask_wd
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap();
        wc.replay_window.as_mut().unwrap().before_bitmap = 0;
        wc.replay_window.as_mut().unwrap().after_bitmap = 0;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(zero_mask_wd)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ..
                },
                ..
            }
        ));

        // 5. Inconsistent post-followup seen_mask (bit 0 clear) MUST FAIL.
        let mut bad_mask_fu = passing_evidence_for(&m09);
        bad_mask_fu
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .followup_after_window
            .seen_mask = u64::MAX ^ 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(bad_mask_fu)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        // 6. BelowFloor replay (counter 1 judged against window joined at floor=2, high=2) MUST FAIL.
        let mut below_floor = passing_evidence_for(&m09);
        let rc_bf = below_floor
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap();
        let snap_bf = rc_bf.replay_window.as_mut().unwrap();
        snap_bf.before_high_water = 2;
        snap_bf.after_high_water = 2;
        let rr_bf = rc_bf.replay_restart.as_mut().unwrap();
        rr_bf.qm_restart.pre_restart_window_floor = 2;
        rr_bf.qm_restart.pre_restart_window_high = 2;
        rr_bf.qm_restart.post_restart_window_floor = 2;
        rr_bf.qm_restart.post_restart_window_high = 2;
        rr_bf.pre_judgment_window.floor = 2;
        rr_bf.pre_judgment_window.high_water = 2;
        rr_bf.followup_after_window.floor = 2;
        rr_bf.followup_after_window.high_water = 3;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(below_floor)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));

        // 7. Non-Duplicate observed replay refusal (BelowFloor) MUST FAIL.
        let mut non_dup = passing_evidence_for(&m09);
        non_dup
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .observed_replay_refusal = ObservedReplayRefusal::BelowFloor;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(non_dup)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("Duplicate")
        ));
    }

    #[test]
    fn break_test_m09_wire_binding_rejects_seed_ttl_followup_ttl_and_wrong_incarnation() {
        let m09 = row_by_id("M09");

        // 1. Mutated seed TTL across transit on Replay (5000 -> 4999) MUST FAIL.
        let mut seed_ttl = passing_evidence_for(&m09);
        let mutated_seed_meta = test_publish_metadata_bytes_at(
            0x8001,
            PROTOBUF_E2E_PROFILE1_ENCODING.0,
            1_798_851_970_000,
            0x42,
            4_999,
        );
        seed_ttl
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .seed_frame
            .black_channel_frames
            .last_outer_metadata_bytes = mutated_seed_meta;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(seed_ttl)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("seed outer metadata")
        ));

        // 2. Mutated follow-up TTL across transit on WrongDataId (5000 -> 4999) MUST FAIL.
        let mut fu_ttl = passing_evidence_for(&m09);
        let mutated_fu_meta = test_publish_metadata_bytes_at(
            0x8001,
            PROTOBUF_E2E_PROFILE1_ENCODING.0,
            1_798_851_970_300,
            0x53,
            4_999,
        );
        fu_ttl
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .followup_frame
            .black_channel_frames
            .last_outer_metadata_bytes = mutated_fu_meta;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(fu_ttl)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("followup outer metadata")
        ));

        // 3. CRC-valid WrongDataId frame sealed with another incarnation MUST FAIL.
        let mut wrong_epoch = passing_evidence_for(&m09);
        let wrong_id = test_default_data_id(0x8002);
        let other_inc = Incarnation::from_start(StartMillis::new(10_043).expect("start"), 0xDEAD);
        let wd = wrong_epoch
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap();
        let other_wire = test_sealed_e2e_topic_frame_with_incarnation(
            wrong_id,
            2,
            other_inc,
            &wd.wrong_id_frame.expected_payload_bytes,
        );
        wd.wrong_id_frame
            .black_channel_frames
            .first_shm_egress_bytes = other_wire.clone();
        wd.wrong_id_frame
            .black_channel_frames
            .last_shm_ingress_bytes = other_wire;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(wrong_epoch)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("incarnation")
        ));
    }

    #[test]
    fn break_test_m09_positive_scorer_rejects_third_delivered_duplicate_and_extra_frame() {
        let m09 = row_by_id("M09");

        // 1. Matched 1, 2, 2 third delivered duplicate appended to positive subcase MUST FAIL.
        let mut dup_122 = passing_evidence_for(&m09);
        let obs = &mut dup_122.subcases[0];
        let repeated = obs.frame_observations[1].clone();
        obs.observed_sent += 1;
        obs.observed_egress_bytes += repeated
            .black_channel_frames
            .as_ref()
            .unwrap()
            .first_shm_egress_bytes
            .len();
        obs.deliveries.extend(repeated.deliveries.clone());
        obs.frame_observations.push(repeated);
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(dup_122)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { .. },
                ..
            }
        ));

        // 2. Matched 1, 2, 2 even with distinct UUID on frame 2 MUST STILL FAIL on ReplayWindow Duplicate.
        let mut dup_122_fresh_uuid = passing_evidence_for(&m09);
        let obs = &mut dup_122_fresh_uuid.subcases[0];
        let mut repeated = obs.frame_observations[1].clone();
        let meta3 = test_publish_metadata_bytes_at(
            0x8001,
            PROTOBUF_E2E_PROFILE1_ENCODING.0,
            1_798_851_970_900,
            0x99,
            5_000,
        );
        repeated
            .black_channel_frames
            .as_mut()
            .unwrap()
            .first_outer_metadata_bytes = meta3.clone();
        repeated
            .black_channel_frames
            .as_mut()
            .unwrap()
            .last_outer_metadata_bytes = meta3;
        obs.observed_sent += 1;
        obs.observed_egress_bytes += repeated
            .black_channel_frames
            .as_ref()
            .unwrap()
            .first_shm_egress_bytes
            .len();
        obs.deliveries.extend(repeated.deliveries.clone());
        obs.frame_observations.push(repeated);
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(dup_122_fresh_uuid)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { ref detail, .. },
                ..
            } if detail.contains("Duplicate")
        ));

        // 3. Valid 1, 2, 3 extra frame beyond the two evidenced scenario frames MUST FAIL.
        let mut extra_123 = passing_evidence_for(&m09);
        let obs = &mut extra_123.subcases[0];
        let data_id = test_default_data_id(0x8001);
        let payload3 = b"verified-third-frame-m09".to_vec();
        let wire3 = test_sealed_e2e_topic_frame(data_id, 3, &payload3);
        let meta3 = test_publish_metadata_bytes_at(
            0x8001,
            PROTOBUF_E2E_PROFILE1_ENCODING.0,
            1_798_851_970_900,
            0x9A,
            5_000,
        );
        let d3 = DeliveryObservation {
            recipient_id: obs.deliveries[0].recipient_id.clone(),
            observed_payload_bytes: payload3.clone(),
        };
        obs.observed_sent = 3;
        obs.observed_egress_bytes += wire3.len();
        obs.deliveries.push(d3.clone());
        obs.frame_observations.push(FrameObservation {
            expected_payload_bytes: payload3,
            deliveries: vec![d3],
            hop_instrumentation: passing_black_channel_fault_hops(
                m09.api_pass_expectation,
                wire3.len(),
            ),
            black_channel_frames: Some(BlackChannelFrameEvidence {
                first_shm_egress_bytes: wire3.clone(),
                last_shm_ingress_bytes: wire3,
                first_outer_metadata_bytes: meta3.clone(),
                last_outer_metadata_bytes: meta3,
            }),
        });
        obs.qm_restart.as_mut().unwrap().post_restart_window_high = 3;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(extra_123)).status,
            RowStatus::Fail {
                reason: FailReason::QmRestartInvariantViolated { ref detail, .. },
                ..
            } if detail.contains("requires exactly 2 transmitted frames")
        ));
    }

    #[test]
    fn break_test_m09_fault_runs_reject_extra_held_copy_source_copy_hot_alloc_and_custody_loss() {
        let m09 = row_by_id("M09");

        // 1. Extra Held copy on WrongDataId frame Hop 1 MUST FAIL.
        let mut held_wrong = passing_evidence_for(&m09);
        held_wrong
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .wrong_id_frame
            .hop_instrumentation[1]
            .rx_copy_payload_into_calls = 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(held_wrong)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("Held safety egress hop requires 0 rx_copy_payload_into_calls")
        ));

        // 2. Extra Held copy on Replay valid follow-up recovery frame Hop 1 MUST FAIL.
        let mut held_fu = passing_evidence_for(&m09);
        held_fu
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .followup_frame
            .hop_instrumentation[1]
            .rx_copy_payload_into_calls = 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(held_fu)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("Held safety egress hop requires 0 rx_copy_payload_into_calls")
        ));

        // 3. Extra SourceAccess copy on Replay fault frame Hop 0 MUST FAIL.
        let mut extra_sa = passing_evidence_for(&m09);
        extra_sa
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .replay_frame
            .hop_instrumentation[0]
            .rx_copy_payload_into_calls = 2;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(extra_sa)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ref detail,
                },
                ..
            } if detail.contains("max allowed 1 per frame per hop")
        ));

        // 4. Non-zero SHM hot allocation on WrongDataId follow-up frame MUST FAIL.
        let mut hot_alloc = passing_evidence_for(&m09);
        hot_alloc
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::WrongDataId)
            .unwrap()
            .wrong_data_id
            .as_mut()
            .unwrap()
            .followup_frame
            .hop_instrumentation[1]
            .rx_hot_alloc_calls = 1;
        assert!(matches!(
            evaluate_row(m09.clone(), ProbeOutcome::Executed(hot_alloc)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::WrongDataId,
                    ref detail,
                },
                ..
            } if detail.contains("GlobalAlloc")
        ));

        // 5. Broken lease custody (rx_release_calls == 0) on Replay seed frame MUST FAIL.
        let mut leaked_lease = passing_evidence_for(&m09);
        leaked_lease
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::Replay)
            .unwrap()
            .replay_restart
            .as_mut()
            .unwrap()
            .seed_frame
            .hop_instrumentation[0]
            .rx_release_calls = 0;
        assert!(matches!(
            evaluate_row(m09, ProbeOutcome::Executed(leaked_lease)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::Replay,
                    ..
                },
                ..
            }
        ));
    }
}
