// SPDX-License-Identifier: Apache-2.0

//! Fail-closed matrix scoring engine derived strictly from observed subcase
//! deliveries, payload equality, recipient fan-out counts, refusal causes,
//! replay state snapshots, Black-Channel boundary frame equality, planted-fault
//! observations (including post-abort SHM slot scrub readback and trait-path
//! refusal), executed-tool guards, and per-hop shipping trait-path +
//! `GlobalAlloc` + pointer-identity instrumentation (zero adapter-supplied pass
//! booleans and zero probe-declared copy counts).

use std::collections::{BTreeMap, BTreeSet};

use crate::capability::{evaluate_capability_conformance, summarize_capabilities};
use crate::catalog::matrix_catalog;
use crate::model::{
    ApiPassExpectation, BoardSummary, CapabilityConformanceRow, FailReason, FaultEgressRule,
    FaultInjectionKind, HopInstrumentation, MatrixRowResult, MatrixRowSpec, ProbeEvidence,
    ProbeOutcome, RefusalEgressRule, ReplayWindowRule, RequiredFaultSpec, RowStatus, SubcaseKind,
    SubcaseObservation, SubcaseSpec, VerificationStatus, VerificationTool,
};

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
            Some(Err(_)) => ProbeOutcome::Executed(ProbeEvidence {
                subcases: Vec::new(),
                planted_fault_checks: Vec::new(),
                executed_tools: Vec::new(),
            }),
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

    // 3. Validate planted-fault hook coverage and observed rejections.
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
        if let Err(reason) = score_fault_check(req, check) {
            return fail(reason);
        }
    }

    // 4. Score every required subcase strictly from observed counts, payloads,
    //    recipients, refusal causes, replay snapshots, Black-Channel frame
    //    equality, and real per-hop trait-path / GlobalAlloc / pointer-identity
    //    instrumentation.
    let mut totals = SubcaseScoreTotals::default();
    for req in spec.required_subcases {
        let obs = observed_subcases[req.id];
        match score_subcase(*req, obs) {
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
                    "missing trait_path_refusal evidence proving inherent port readiness while trait refused ({})",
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
        if refusal.refused_status_code == 0 {
            return Err(FailReason::FalseGreenDetected {
                fault: check.fault,
                detail: format!(
                    "trait_path_refusal recorded OK status code 0 instead of a refusal ({})",
                    check.detail
                ),
            });
        }
    }

    Ok(())
}

fn score_subcase(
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
            expected_recipients,
            api_pass_expectation,
            required_hops,
            require_black_channel_frame_match,
        } => score_positive_subcase(
            obs,
            expected_recipients,
            api_pass_expectation,
            required_hops,
            require_black_channel_frame_match,
        ),
        SubcaseKind::NegativeRefusal {
            expected_cause,
            egress_rule,
            replay_rule,
        } => score_negative_subcase(obs, expected_cause, egress_rule, replay_rule),
    }
}

fn score_positive_subcase(
    obs: &SubcaseObservation,
    expected_recipients: u32,
    api_pass_expectation: ApiPassExpectation,
    required_hops: usize,
    require_black_channel_frame_match: bool,
) -> Result<SubcaseScoreTotals, FailReason> {
    if obs.deliveries.is_empty() {
        return Err(FailReason::ZeroDeliveriesOnPositiveRow {
            subcase_id: obs.subcase_id.clone(),
        });
    }
    if obs.expected_payload_bytes.is_empty() {
        return Err(FailReason::ZeroBytesOnPositiveRow {
            subcase_id: obs.subcase_id.clone(),
        });
    }

    let mut per_recipient: BTreeMap<&str, u32> = BTreeMap::new();
    let mut verified_bytes: usize = 0;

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

    let expected_deliveries = obs.observed_sent.saturating_mul(expected_recipients);
    let observed_deliveries = u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX);
    let distinct_recipients = per_recipient.len();

    if expected_recipients > 1
        && (distinct_recipients < expected_recipients as usize
            || observed_deliveries < expected_deliveries
            || per_recipient.values().any(|&c| c != obs.observed_sent))
    {
        return Err(FailReason::IncompleteFanout {
            subcase_id: obs.subcase_id.clone(),
            expected_recipients,
            observed_distinct_recipients: distinct_recipients,
            expected_deliveries,
            observed_deliveries,
        });
    }

    if observed_deliveries != expected_deliveries
        || distinct_recipients != expected_recipients as usize
    {
        return Err(FailReason::DeliveryCountMismatch {
            subcase_id: obs.subcase_id.clone(),
            sent: obs.observed_sent,
            expected_deliveries,
            delivered: observed_deliveries,
        });
    }

    // Require exact per-hop shipping trait-path, allocator, and API-level pass
    // instrumentation with unique non-empty hop IDs and distinct non-zero origins.
    let mut totals = validate_positive_hop_instrumentation(
        &obs.subcase_id,
        required_hops,
        api_pass_expectation,
        &obs.hop_instrumentation,
    )?;

    if require_black_channel_frame_match {
        let Some(bc) = obs.black_channel_frames.as_ref() else {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: "missing black_channel_frames evidence".to_owned(),
            });
        };
        if bc.first_shm_egress_bytes.is_empty() || bc.last_shm_ingress_bytes.is_empty() {
            return Err(FailReason::BlackChannelFrameMissingOrMismatch {
                subcase_id: obs.subcase_id.clone(),
                detail: format!(
                    "black_channel_frames slices must be non-empty (first_shm_egress_len={}, last_shm_ingress_len={})",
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

fn validate_positive_hop_instrumentation(
    subcase_id: &str,
    required_hops: usize,
    expectation: ApiPassExpectation,
    hops: &[HopInstrumentation],
) -> Result<SubcaseScoreTotals, FailReason> {
    if hops.len() != required_hops {
        return Err(FailReason::HopInstrumentationCountMismatch {
            subcase_id: subcase_id.to_owned(),
            expected_hops: required_hops,
            observed_hops: hops.len(),
        });
    }
    let _ = validate_hop_ids(subcase_id, hops)?;
    let mut totals = SubcaseScoreTotals::default();

    for hop in hops {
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

        let tx_ok = hop.tx_prepare_calls >= 1
            && hop.tx_reserve_calls >= 1
            && hop.tx_slot_mut_calls >= 1
            && hop.tx_commit_calls >= 1;
        let rx_read_ok = hop.rx_payload_borrow_calls >= 1 || hop.rx_copy_payload_into_calls >= 1;
        let rx_ok = hop.rx_prepare_calls >= 1
            && hop.rx_poll_hits >= 1
            && rx_read_ok
            && hop.rx_release_calls >= 1;
        if !tx_ok || !rx_ok {
            return Err(FailReason::UnverifiedTraitPath {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                detail: format!(
                    "tx(prepare={},reserve={},slot_mut={},commit={}) rx(prepare={},poll_hits={},payload={},copy_out={},release={})",
                    hop.tx_prepare_calls,
                    hop.tx_reserve_calls,
                    hop.tx_slot_mut_calls,
                    hop.tx_commit_calls,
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

        let ptr_verified = check_api_pass_expectation(subcase_id, hop, expectation)?;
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
) -> Result<(), FailReason> {
    let Some(obs) = hop.held_pointer_identity else {
        return Err(FailReason::HeldPointerIdentityMismatch {
            subcase_id: subcase_id.to_owned(),
            hop_id: hop.hop_id.clone(),
            detail: "missing held_pointer_identity observation".to_owned(),
        });
    };
    if !obs.matches_held_loan() {
        return Err(FailReason::HeldPointerIdentityMismatch {
            subcase_id: subcase_id.to_owned(),
            hop_id: hop.hop_id.clone(),
            detail: format!(
                "borrowed_ptr_addr=0x{:x}, evidence_payload_base=0x{:x}, observed_len={}, evidence_initialized_len={}",
                obs.borrowed_ptr_addr,
                obs.evidence_payload_base,
                obs.observed_len,
                obs.evidence_initialized_len
            ),
        });
    }
    Ok(())
}

fn check_api_pass_expectation(
    subcase_id: &str,
    hop: &HopInstrumentation,
    expectation: ApiPassExpectation,
) -> Result<bool, FailReason> {
    match expectation {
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
            if hop.rx_payload_borrow_calls == 0 {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: "ZeroCopyHeld requires >= 1 rx_payload_borrow_calls".to_owned(),
                });
            }
            require_held_pointer_identity(subcase_id, hop)?;
            Ok(true)
        }
        ApiPassExpectation::SingleWriteBoundedSlot => {
            if hop.tx_slot_mut_calls != 1 {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "SingleWriteBoundedSlot requires tx_slot_mut_calls == 1, observed {}",
                        hop.tx_slot_mut_calls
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
            if hop.rx_payload_borrow_calls == 0 {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: "SingleWriteBoundedSlot requires >= 1 rx_payload_borrow_calls"
                        .to_owned(),
                });
            }
            require_held_pointer_identity(subcase_id, hop)?;
            Ok(true)
        }
        ApiPassExpectation::ExactCopyOut {
            expected_copy_out_calls,
        } => {
            if hop.rx_copy_payload_into_calls != expected_copy_out_calls {
                return Err(FailReason::ApiPassCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "expected exactly {expected_copy_out_calls} rx_copy_payload_into_calls, observed {}",
                        hop.rx_copy_payload_into_calls
                    ),
                });
            }
            if hop.rx_payload_borrow_calls != 0 {
                return Err(FailReason::ApiPassBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "SourceAccess ExactCopyOut forbids Rx::payload borrows, observed {}",
                        hop.rx_payload_borrow_calls
                    ),
                });
            }
            Ok(false)
        }
        ApiPassExpectation::MaxCopyOut { max_copy_out_calls } => {
            if hop.rx_copy_payload_into_calls > max_copy_out_calls {
                return Err(FailReason::ApiPassBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop.hop_id.clone(),
                    detail: format!(
                        "observed {} rx_copy_payload_into_calls, max allowed {max_copy_out_calls}",
                        hop.rx_copy_payload_into_calls
                    ),
                });
            }
            if hop.rx_payload_borrow_calls > 0 {
                require_held_pointer_identity(subcase_id, hop)?;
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
        AbortScrubEvidence, BlackChannelFrameEvidence, CapabilityConformanceStatus,
        DeliveryObservation, FaultCheckEvidence, HopInstrumentation, RefusalCause,
        ReplayWindowSnapshot, RowCategory, STANDING_DISCLOSURES, TraitPathRefusalEvidence,
        VerificationStatus, VerificationTool,
    };

    fn row_by_id(id: &str) -> MatrixRowSpec {
        matrix_catalog()
            .into_iter()
            .find(|r| r.id == id)
            .expect("row id must exist in catalog")
    }

    fn passing_hop(
        hop_id: String,
        expectation: ApiPassExpectation,
        payload_len: usize,
    ) -> HopInstrumentation {
        let len_u32 = u32::try_from(payload_len).unwrap_or(u32::MAX);
        match expectation {
            ApiPassExpectation::ExactCopyOut {
                expected_copy_out_calls,
            } => HopInstrumentation {
                hop_id,
                sender_origin: 1,
                receiver_origin: 2,
                tx_prepare_calls: 1,
                tx_reserve_calls: 1,
                tx_slot_mut_calls: 1,
                tx_commit_calls: 1,
                rx_prepare_calls: 1,
                rx_poll_hits: 1,
                rx_payload_borrow_calls: 0,
                rx_copy_payload_into_calls: expected_copy_out_calls,
                rx_release_calls: 1,
                tx_hot_alloc_calls: 0,
                rx_hot_alloc_calls: 0,
                tx_cold_alloc_calls: 41,
                rx_cold_alloc_calls: 12,
                held_pointer_identity: None,
            },
            _ => HopInstrumentation {
                hop_id,
                sender_origin: 1,
                receiver_origin: 2,
                tx_prepare_calls: 1,
                tx_reserve_calls: 1,
                tx_slot_mut_calls: 1,
                tx_commit_calls: 1,
                rx_prepare_calls: 1,
                rx_poll_hits: 1,
                rx_payload_borrow_calls: 1,
                rx_copy_payload_into_calls: 0,
                rx_release_calls: 1,
                tx_hot_alloc_calls: 0,
                rx_hot_alloc_calls: 0,
                tx_cold_alloc_calls: 41,
                rx_cold_alloc_calls: 12,
                held_pointer_identity: Some(PointerIdentityObservation {
                    borrowed_ptr_addr: 0x7f00_0000_1000,
                    evidence_payload_base: 0x7f00_0000_1000,
                    observed_len: payload_len,
                    evidence_initialized_len: len_u32,
                }),
            },
        }
    }

    fn passing_subcase_for(spec: SubcaseSpec) -> SubcaseObservation {
        let payload = format!("verified-payload-for-{}", spec.id).into_bytes();
        match spec.kind {
            SubcaseKind::PositiveDelivery {
                expected_recipients,
                api_pass_expectation,
                required_hops,
                require_black_channel_frame_match,
            } => {
                let hop_instrumentation = (1..=required_hops)
                    .map(|idx| {
                        passing_hop(format!("hop-{idx}"), api_pass_expectation, payload.len())
                    })
                    .collect();
                let deliveries = (1..=expected_recipients)
                    .map(|idx| DeliveryObservation {
                        recipient_id: format!("sub-{idx}"),
                        observed_payload_bytes: payload.clone(),
                    })
                    .collect();
                let black_channel_frames = if require_black_channel_frame_match {
                    let frame = format!("e2e-protected-frame-for-{}", spec.id).into_bytes();
                    let meta = format!("outer-attributes-meta-for-{}", spec.id).into_bytes();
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
                    observed_egress_bytes: payload.len() * expected_recipients as usize,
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
                observed_egress_bytes: 0,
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
                .map(|&s| passing_subcase_for(s))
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
                        Some(TraitPathRefusalEvidence {
                            inherent_ready_probes: 1,
                            refused_status_code: 14,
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

        // 5. TraitPathRefusal fault missing inherent readiness or leaking delivery -> FalseGreenDetected.
        let mut no_inherent = passing_evidence_for(&m03);
        no_inherent
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
            .unwrap()
            .trait_path_refusal
            .as_mut()
            .unwrap()
            .inherent_ready_probes = 0;
        let res_inherent = evaluate_row(m03.clone(), ProbeOutcome::Executed(no_inherent));
        assert!(matches!(
            res_inherent.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        let mut bypass_leaked = passing_evidence_for(&m03);
        let tr_check = bypass_leaked
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::TraitPathRefusal)
            .unwrap();
        tr_check.observed_deliveries = 1;
        tr_check.observed_refusal_cause = None;
        let res_bypass = evaluate_row(m03.clone(), ProbeOutcome::Executed(bypass_leaked));
        assert!(matches!(
            res_bypass.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    ..
                },
                ..
            }
        ));

        // 6. Clean instrumented M03 evidence passes.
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
    fn break_test_m06_exact_copy_out_and_zero_copy_held_enforcement() {
        let m06 = row_by_id("M06");
        assert_eq!(
            m06.required_faults[0].expected_refusal_cause,
            RefusalCause::InvalidE2eIntegrity
        );

        let mut zero_copy_m06 = passing_evidence_for(&m06);
        zero_copy_m06.subcases[0].hop_instrumentation[0].rx_copy_payload_into_calls = 0;
        zero_copy_m06.subcases[0].hop_instrumentation[0].rx_payload_borrow_calls = 1;
        let res = evaluate_row(m06, ProbeOutcome::Executed(zero_copy_m06));
        assert!(matches!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::ApiPassCountMismatch { .. },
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

        let mut missing_two_proc = passing_evidence_for(&m03);
        missing_two_proc.executed_tools = vec![VerificationTool::StaticVectors];
        assert!(matches!(
            evaluate_row(m03.clone(), ProbeOutcome::Executed(missing_two_proc)).status,
            RowStatus::Fail {
                reason: FailReason::MissingRequiredTool {
                    tool: VerificationTool::TwoProc
                },
                ..
            }
        ));

        let mut complete = passing_evidence_for(&m03);
        complete.executed_tools = m03.planned_tools.to_vec();
        let res_complete = evaluate_row(m03, ProbeOutcome::Executed(complete));
        assert_eq!(res_complete.verification, VerificationStatus::Complete);
        assert!(res_complete.unrun_planned_tools.is_empty());
    }

    #[test]
    fn break_test_codec_abort_after_reserve_requires_zero_readback_and_counter_advance() {
        let m03 = row_by_id("M03");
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

        let mut bad_ctr = passing_evidence_for(&m03);
        bad_ctr.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
            slot_bytes_readback: vec![0_u8; 64],
            sender_counter_before: 7,
            sender_counter_after: 7,
        });
        assert!(matches!(
            evaluate_row(m03, ProbeOutcome::Executed(bad_ctr)).status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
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
        assert_eq!(summary_unwired.capabilities.not_run, 5);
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
        assert_eq!(summary_pass.capabilities.pass, 5);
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
}
