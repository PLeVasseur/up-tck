// SPDX-License-Identifier: Apache-2.0

//! Zero self-deception matrix scoring engine derived strictly from observed
//! subcase deliveries, payload equality, recipient fan-out counts, refusal
//! causes, replay state snapshots, Black-Channel boundary frame equality,
//! planted-fault observations (including post-abort SHM slot scrub readback),
//! executed-tool guards, and per-hop probe-declared copy counts (with zero
//! adapter-supplied pass booleans).

use std::collections::{BTreeMap, BTreeSet};

use crate::catalog::matrix_catalog;
use crate::model::{
    BoardSummary, CopyExpectation, FailReason, FaultEgressRule, FaultInjectionKind, HopCopyCount,
    MatrixRowResult, MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalEgressRule,
    ReplayWindowRule, RequiredFaultSpec, RowStatus, SubcaseKind, SubcaseObservation, SubcaseSpec,
    VerificationStatus, VerificationTool,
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

/// Evaluated capability board over all matrix rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityBoard {
    /// Scored rows in canonical `M01..M16` order.
    pub rows: Vec<MatrixRowResult>,
}

impl CapabilityBoard {
    /// Runs `adapter` across all `M01..M16` specs and enforces zero self-deception scoring.
    #[must_use]
    pub fn evaluate<A: ProbeAdapter>(adapter: &A) -> Self {
        let rows = matrix_catalog()
            .into_iter()
            .map(|spec| {
                let outcome = adapter.run_row(&spec);
                evaluate_row(spec, outcome)
            })
            .collect();
        Self { rows }
    }

    /// Computes exact compatibility and verification totals dynamically from row results.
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
/// per-hop probe-declared copy counts:
/// 1. `ProbeOutcome::NotRun` stays `RowStatus::NotRun` and `VerificationStatus::NotRun`.
/// 2. `executed_tools` must be non-empty, duplicate-free, a subset of
///    `spec.planned_tools`, and contain `VerificationTool::TwoProc` whenever
///    `spec.planned_tools` contains `VerificationTool::TwoProc`.
/// 3. Every required subcase in `spec.required_subcases` must be observed once
///    with no duplicates and no unexpected subcases.
/// 4. Every positive subcase enforces `sent >= 1`, non-empty byte-equal payloads,
///    exact fan-out conservation (`observed_deliveries == sent * expected_recipients`),
///    exact distinct recipient count (catching `M16` 1/2 partial fan-out and
///    duplicate-recipient deliveries), exact per-hop probe-declared copy coverage,
///    and optional Black-Channel egress/ingress frame equality (`M08..M10`).
/// 5. Every negative refusal subcase enforces `sent >= 1`, zero deliveries,
///    explicit matching refusal cause, optional zero egress bytes / zero copies,
///    and optional intact replay window state.
/// 6. Every required planted fault in `spec.required_faults` must be injected
///    (`injected_events >= 1`) with no duplicates and rejected with zero deliveries,
///    optional zero egress bytes, explicit matching refusal cause, and (for
///    `CodecAbortAfterReserve`) non-empty all-zero post-abort slot readback plus
///    `sender_counter_after == sender_counter_before + 1`; otherwise it is
///    automatically demoted to `FailReason::FalseGreenDetected`.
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

fn score_evidence(spec: &MatrixRowSpec, ev: &ProbeEvidence) -> RowStatus {
    let executed_tools = ev.executed_tools.clone();
    let fail = |reason: FailReason| RowStatus::Fail {
        reason,
        executed_tools: executed_tools.clone(),
    };

    // 1. Validate executed_tools (non-empty, dup-free, subset of planned, TwoProc required).
    //    A rejected/malformed tool list is never credited as executed tool coverage.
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

    // 2. Validate planted-fault hook coverage and observed rejections.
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
    //    recipients, refusal causes, replay snapshots, Black-Channel frame equality,
    //    and per-hop probe-declared copy budgets.
    let mut max_declared_hop_copies: u32 = 0;
    let mut total_observed_deliveries: u32 = 0;
    let mut total_observed_bytes: usize = 0;

    for req in spec.required_subcases {
        let obs = observed_subcases[req.id];
        match score_subcase(*req, obs) {
            Ok((copies, deliveries, bytes)) => {
                max_declared_hop_copies = max_declared_hop_copies.max(copies);
                total_observed_deliveries = total_observed_deliveries.saturating_add(deliveries);
                total_observed_bytes = total_observed_bytes.saturating_add(bytes);
            }
            Err(reason) => return fail(reason),
        }
    }

    RowStatus::Pass {
        verified_subcases: spec.required_subcases.len(),
        max_declared_hop_copies,
        total_observed_deliveries,
        total_observed_bytes,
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

    // CodecAbortAfterReserve requires post-abort zero slot readback
    // and exact +1 sender counter advance.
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

    Ok(())
}

fn score_subcase(
    req: SubcaseSpec,
    obs: &SubcaseObservation,
) -> Result<(u32, u32, usize), FailReason> {
    if obs.observed_sent == 0 {
        return Err(FailReason::ZeroSentAttempted {
            subcase_id: obs.subcase_id.clone(),
        });
    }

    match req.kind {
        SubcaseKind::PositiveDelivery {
            expected_recipients,
            copy_expectation,
            required_copy_hops,
            require_black_channel_frame_match,
        } => score_positive_subcase(
            obs,
            expected_recipients,
            copy_expectation,
            required_copy_hops,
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
    copy_expectation: CopyExpectation,
    required_copy_hops: usize,
    require_black_channel_frame_match: bool,
) -> Result<(u32, u32, usize), FailReason> {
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

    // Require exact per-hop probe-declared copy coverage with non-empty unique hop IDs.
    let max_hop_copies = validate_positive_hop_copies(
        &obs.subcase_id,
        required_copy_hops,
        copy_expectation,
        &obs.declared_hop_copies,
    )?;

    // Require cross-domain Black-Channel first SHM egress vs last SHM ingress
    // payload AND outer UAttributes metadata byte equality.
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

    Ok((max_hop_copies, observed_deliveries, verified_bytes))
}

fn score_negative_subcase(
    obs: &SubcaseObservation,
    expected_cause: crate::model::RefusalCause,
    egress_rule: RefusalEgressRule,
    replay_rule: ReplayWindowRule,
) -> Result<(u32, u32, usize), FailReason> {
    if !obs.deliveries.is_empty() {
        let delivered_count = u32::try_from(obs.deliveries.len()).unwrap_or(u32::MAX);
        return Err(FailReason::UnexpectedDelivery {
            subcase_id: obs.subcase_id.clone(),
            delivered_count,
        });
    }

    let max_hop_copies =
        validate_negative_hop_copies(&obs.subcase_id, egress_rule, &obs.declared_hop_copies)?;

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

    Ok((max_hop_copies, 0, 0))
}

fn validate_hop_ids<'a>(
    subcase_id: &str,
    hops: &'a [HopCopyCount],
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

fn validate_positive_hop_copies(
    subcase_id: &str,
    required_copy_hops: usize,
    expectation: CopyExpectation,
    hops: &[HopCopyCount],
) -> Result<u32, FailReason> {
    if hops.len() != required_copy_hops {
        return Err(FailReason::HopCopyCountMismatch {
            subcase_id: subcase_id.to_owned(),
            expected_hops: required_copy_hops,
            declared_hops: hops.len(),
        });
    }
    let _ = validate_hop_ids(subcase_id, hops)?;
    let mut max_declared = 0_u32;
    for hop in hops {
        check_copy_expectation(subcase_id, &hop.hop_id, expectation, hop.declared_copies)?;
        max_declared = max_declared.max(hop.declared_copies);
    }
    Ok(max_declared)
}

fn validate_negative_hop_copies(
    subcase_id: &str,
    egress_rule: RefusalEgressRule,
    hops: &[HopCopyCount],
) -> Result<u32, FailReason> {
    let _ = validate_hop_ids(subcase_id, hops)?;
    let mut max_declared = 0_u32;
    for hop in hops {
        if egress_rule == RefusalEgressRule::ZeroEgressBytes && hop.declared_copies > 0 {
            return Err(FailReason::CopyBudgetExceeded {
                subcase_id: subcase_id.to_owned(),
                hop_id: hop.hop_id.clone(),
                max_allowed: 0,
                declared: hop.declared_copies,
            });
        }
        max_declared = max_declared.max(hop.declared_copies);
    }
    Ok(max_declared)
}

fn check_copy_expectation(
    subcase_id: &str,
    hop_id: &str,
    expectation: CopyExpectation,
    declared_copies: u32,
) -> Result<(), FailReason> {
    match expectation {
        CopyExpectation::ZeroCopy | CopyExpectation::ZeroEgressBytes => {
            if declared_copies > 0 {
                return Err(FailReason::CopyBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop_id.to_owned(),
                    max_allowed: 0,
                    declared: declared_copies,
                });
            }
        }
        CopyExpectation::ExactCopies { expected_copies } => {
            if declared_copies != expected_copies {
                return Err(FailReason::CopyCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop_id.to_owned(),
                    expected: expected_copies,
                    declared: declared_copies,
                });
            }
        }
        CopyExpectation::MaxCopies { max_copies } => {
            if declared_copies > max_copies {
                return Err(FailReason::CopyBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    hop_id: hop_id.to_owned(),
                    max_allowed: max_copies,
                    declared: declared_copies,
                });
            }
        }
        CopyExpectation::ZeroDelivery => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::MATRIX_ROW_COUNT;
    use crate::model::{
        AbortScrubEvidence, BlackChannelFrameEvidence, DeliveryObservation, FaultCheckEvidence,
        HopCopyCount, RefusalCause, ReplayWindowSnapshot, RowCategory, STANDING_DISCLOSURES,
        VerificationStatus, VerificationTool,
    };

    fn row_by_id(id: &str) -> MatrixRowSpec {
        matrix_catalog()
            .into_iter()
            .find(|r| r.id == id)
            .expect("row id must exist in catalog")
    }

    fn passing_subcase_for(spec: SubcaseSpec) -> SubcaseObservation {
        let payload = format!("verified-payload-for-{}", spec.id).into_bytes();
        match spec.kind {
            SubcaseKind::PositiveDelivery {
                expected_recipients,
                copy_expectation,
                required_copy_hops,
                require_black_channel_frame_match,
            } => {
                let declared_copies = match copy_expectation {
                    CopyExpectation::ZeroCopy => 0,
                    CopyExpectation::ExactCopies { expected_copies } => expected_copies,
                    CopyExpectation::MaxCopies { max_copies } => max_copies,
                    CopyExpectation::ZeroEgressBytes | CopyExpectation::ZeroDelivery => 0,
                };
                let declared_hop_copies = (1..=required_copy_hops)
                    .map(|idx| HopCopyCount {
                        hop_id: format!("hop-{idx}"),
                        declared_copies,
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
                    declared_hop_copies,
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
                declared_hop_copies: Vec::new(),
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
                    detail: "injected fault rejected with expected cause".to_owned(),
                })
                .collect(),
            executed_tools: vec![VerificationTool::TwoProc],
        }
    }

    #[test]
    fn break_test_m16_missing_recipient_and_duplicate_recipient_both_fail_red() {
        let m16 = row_by_id("M16");

        // 1. Missing recipient (1/2 subscribers delivered) MUST FAIL RED with IncompleteFanout.
        let mut missing_sub = passing_evidence_for(&m16);
        missing_sub.subcases[0].deliveries.pop();
        assert_eq!(missing_sub.subcases[0].deliveries.len(), 1);
        let res_missing = evaluate_row(m16.clone(), ProbeOutcome::Executed(missing_sub));
        assert_eq!(
            res_missing.status,
            RowStatus::Fail {
                reason: FailReason::IncompleteFanout {
                    subcase_id: "iceoryx2_two_subscriber_fanout_custody".to_owned(),
                    expected_recipients: 2,
                    observed_distinct_recipients: 1,
                    expected_deliveries: 2,
                    observed_deliveries: 1,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 2. Duplicate delivery to the SAME recipient (2 deliveries, both to sub-1) MUST FAIL RED!
        let mut dup_sub = passing_evidence_for(&m16);
        dup_sub.subcases[0].deliveries[1].recipient_id = "sub-1".to_owned();
        let res_dup = evaluate_row(m16.clone(), ProbeOutcome::Executed(dup_sub));
        assert_eq!(
            res_dup.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateRecipientDelivery {
                    subcase_id: "iceoryx2_two_subscriber_fanout_custody".to_owned(),
                    recipient_id: "sub-1".to_owned(),
                    expected_per_recipient: 1,
                    observed_for_recipient: 2,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 3. Delivering to BOTH distinct subscribers (sub-1 and sub-2) with byte-equal payload PASSES!
        let valid = passing_evidence_for(&m16);
        let res_pass = evaluate_row(m16, ProbeOutcome::Executed(valid));
        assert!(matches!(
            res_pass.status,
            RowStatus::Pass {
                verified_subcases: 1,
                max_declared_hop_copies: 0,
                total_observed_deliveries: 2,
                verified_fault_hooks: 2,
                ..
            }
        ));
        assert_eq!(res_pass.verification, VerificationStatus::Partial);
    }

    #[test]
    fn break_test_combined_rows_cannot_pass_by_exercising_only_one_half() {
        for combined_id in [
            "M03", "M04", "M05", "M07", "M11", "M12", "M13", "M14", "M15",
        ] {
            let spec = row_by_id(combined_id);
            assert!(
                spec.required_subcases.len() >= 2,
                "{combined_id} must require >= 2 subcases"
            );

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
                "{combined_id} must fail when any required subcase is omitted"
            );
        }
    }

    #[test]
    fn break_test_payload_mismatch_and_zero_deliveries_fail_without_adapter_booleans() {
        // M08 payload mismatch (1 byte corrupted or fabricated) MUST FAIL RED.
        let m08 = row_by_id("M08");
        let mut bad_payload = passing_evidence_for(&m08);
        bad_payload.subcases[0].deliveries[0].observed_payload_bytes = vec![0xAA];
        let res = evaluate_row(m08, ProbeOutcome::Executed(bad_payload));
        assert!(matches!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::PayloadMismatch { .. },
                ..
            }
        ));

        // M02 zero deliveries MUST FAIL RED.
        let m02 = row_by_id("M02");
        let mut zero_deliv = passing_evidence_for(&m02);
        zero_deliv.subcases[0].deliveries.clear();
        let res_m02 = evaluate_row(m02, ProbeOutcome::Executed(zero_deliv));
        assert!(matches!(
            res_m02.status,
            RowStatus::Fail {
                reason: FailReason::ZeroDeliveriesOnPositiveRow { .. },
                ..
            }
        ));
    }

    #[test]
    fn break_test_m12_and_m13_require_explicit_refusal_cause_zero_egress_and_replay_intact() {
        // M12 silent drop with no refusal cause MUST FAIL RED.
        let m12 = row_by_id("M12");
        let mut no_cause = passing_evidence_for(&m12);
        no_cause.subcases[0].observed_refusal_cause = None;
        let res_no_cause = evaluate_row(m12.clone(), ProbeOutcome::Executed(no_cause));
        assert_eq!(
            res_no_cause.status,
            RowStatus::Fail {
                reason: FailReason::MissingRefusalCause {
                    subcase_id: "iceoryx2_native_to_zenoh_refused".to_owned(),
                    expected_cause: RefusalCause::NativeToNetDisallowed,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // M12 leaking egress bytes MUST FAIL RED.
        let mut leaked = passing_evidence_for(&m12);
        leaked.subcases[0].observed_egress_bytes = 64;
        let res_leaked = evaluate_row(m12, ProbeOutcome::Executed(leaked));
        assert_eq!(
            res_leaked.status,
            RowStatus::Fail {
                reason: FailReason::EgressBytesNotZero {
                    subcase_id: "iceoryx2_native_to_zenoh_refused".to_owned(),
                    observed_bytes: 64,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // M13 omitting replay snapshot or mutating replay state MUST FAIL RED.
        let m13 = row_by_id("M13");
        let mut mutated_replay = passing_evidence_for(&m13);
        mutated_replay.subcases[0].replay_window = Some(ReplayWindowSnapshot {
            before_high_water: 42,
            after_high_water: 43,
            before_bitmap: 0b1011,
            after_bitmap: 0b1111,
        });
        let res_replay = evaluate_row(m13, ProbeOutcome::Executed(mutated_replay));
        assert_eq!(
            res_replay.status,
            RowStatus::Fail {
                reason: FailReason::ReplayStateMutatedOrUnobserved {
                    subcase_id: "invalid_e2e_drop_replay_intact".to_owned(),
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );
    }

    #[test]
    fn break_test_unrejected_or_wrong_cause_planted_fault_demotes_to_false_green() {
        let m08 = row_by_id("M08");

        // Fault delivered a message instead of dropping -> FalseGreenDetected.
        let mut leaked_fault = passing_evidence_for(&m08);
        leaked_fault.planted_fault_checks[0].observed_deliveries = 1;
        leaked_fault.planted_fault_checks[0].observed_refusal_cause = None;
        let res = evaluate_row(m08.clone(), ProbeOutcome::Executed(leaked_fault));
        assert!(matches!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));

        // Fault rejected with wrong refusal cause -> FalseGreenDetected.
        let mut wrong_cause = passing_evidence_for(&m08);
        wrong_cause.planted_fault_checks[0].observed_refusal_cause = Some(RefusalCause::ExpiredTtl);
        let res_wrong = evaluate_row(m08, ProbeOutcome::Executed(wrong_cause));
        assert!(matches!(
            res_wrong.status,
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
    fn break_test_m06_exact_copy_and_duplicate_fault_and_zero_copy_enforcement() {
        let m06 = row_by_id("M06");
        let mut zero_copy_m06 = passing_evidence_for(&m06);
        zero_copy_m06.subcases[0].declared_hop_copies[0].declared_copies = 0;
        let res = evaluate_row(m06.clone(), ProbeOutcome::Executed(zero_copy_m06));
        assert_eq!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::CopyCountMismatch {
                    subcase_id: "safety_streamer_iceoryx2_native_e2e".to_owned(),
                    hop_id: "hop-1".to_owned(),
                    expected: 1,
                    declared: 0,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        let mut dup_fault = passing_evidence_for(&m06);
        dup_fault
            .planted_fault_checks
            .push(dup_fault.planted_fault_checks[0].clone());
        let res_dup = evaluate_row(m06, ProbeOutcome::Executed(dup_fault));
        assert_eq!(
            res_dup.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateFaultHookRecord {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        for zero_copy_id in ["M01", "M02", "M04", "M16"] {
            let spec = row_by_id(zero_copy_id);
            let mut ev = passing_evidence_for(&spec);
            ev.subcases[0].declared_hop_copies[0].declared_copies = 1;
            let res_zc = evaluate_row(spec, ProbeOutcome::Executed(ev));
            assert!(matches!(
                res_zc.status,
                RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: 0,
                        declared: 1,
                        ..
                    },
                    ..
                }
            ));
        }
    }

    #[test]
    fn break_test_executed_tools_guard_and_verification_status_split() {
        let m03 = row_by_id("M03");

        // 1. Empty executed_tools fails with EmptyExecutedTools and VerificationStatus::NotRun.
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

        // 2. Duplicate tool fails with DuplicateExecutedTool and VerificationStatus::NotRun
        //    (even when all planned tools are present alongside the duplicate).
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
        assert_eq!(res_dup.unrun_planned_tools, m03.planned_tools);

        let mut dup_all_planned = passing_evidence_for(&m03);
        dup_all_planned.executed_tools = m03.planned_tools.to_vec();
        dup_all_planned
            .executed_tools
            .push(VerificationTool::TwoProc);
        let res_dup_all = evaluate_row(m03.clone(), ProbeOutcome::Executed(dup_all_planned));
        assert_eq!(
            res_dup_all.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateExecutedTool {
                    tool: VerificationTool::TwoProc,
                },
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_dup_all.verification, VerificationStatus::NotRun);
        assert_eq!(res_dup_all.unrun_planned_tools, m03.planned_tools);

        // 3. Tool outside spec.planned_tools fails with UnexpectedExecutedTool and
        //    VerificationStatus::NotRun (both paired with TwoProc and Loom alone).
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
        assert_eq!(res_unexpected.unrun_planned_tools, m03.planned_tools);

        let mut loom_only = passing_evidence_for(&m03);
        loom_only.executed_tools = vec![VerificationTool::Loom];
        let res_loom_only = evaluate_row(m03.clone(), ProbeOutcome::Executed(loom_only));
        assert_eq!(
            res_loom_only.status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedExecutedTool {
                    tool: VerificationTool::Loom,
                },
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_loom_only.verification, VerificationStatus::NotRun);
        assert_eq!(res_loom_only.unrun_planned_tools, m03.planned_tools);

        // 4. Missing required TwoProc fails with MissingRequiredTool and VerificationStatus::NotRun.
        let mut missing_two_proc = passing_evidence_for(&m03);
        missing_two_proc.executed_tools = vec![VerificationTool::StaticVectors];
        let res_missing = evaluate_row(m03.clone(), ProbeOutcome::Executed(missing_two_proc));
        assert_eq!(
            res_missing.status,
            RowStatus::Fail {
                reason: FailReason::MissingRequiredTool {
                    tool: VerificationTool::TwoProc,
                },
                executed_tools: Vec::new(),
            }
        );
        assert_eq!(res_missing.verification, VerificationStatus::NotRun);
        assert_eq!(res_missing.unrun_planned_tools, m03.planned_tools);

        // Direct derive_verification call also refuses to credit invalid executed_tools.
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

        // 5. Partial valid subset ([TwoProc]) yields Compatibility PASS + Verification PARTIAL with canonical unrun list.
        let partial = passing_evidence_for(&m03);
        let res_partial = evaluate_row(m03.clone(), ProbeOutcome::Executed(partial));
        assert!(matches!(res_partial.status, RowStatus::Pass { .. }));
        assert_eq!(res_partial.verification, VerificationStatus::Partial);
        assert_eq!(
            res_partial.unrun_planned_tools,
            vec![
                VerificationTool::StaticVectors,
                VerificationTool::Miri,
                VerificationTool::Kani,
                VerificationTool::Aeneas,
                VerificationTool::ElfQemu,
            ]
        );

        // 6. Full planned toolset yields Compatibility PASS + Verification COMPLETE with empty unrun list.
        let mut complete = passing_evidence_for(&m03);
        complete.executed_tools = m03.planned_tools.to_vec();
        let res_complete = evaluate_row(m03, ProbeOutcome::Executed(complete));
        assert!(matches!(res_complete.status, RowStatus::Pass { .. }));
        assert_eq!(res_complete.verification, VerificationStatus::Complete);
        assert!(res_complete.unrun_planned_tools.is_empty());
    }

    #[test]
    fn break_test_codec_abort_after_reserve_requires_zero_readback_and_counter_advance() {
        let m03 = row_by_id("M03");

        // 1. Missing abort_scrub demotes to FalseGreenDetected.
        let mut missing = passing_evidence_for(&m03);
        missing.planted_fault_checks[0].abort_scrub = None;
        let res_missing = evaluate_row(m03.clone(), ProbeOutcome::Executed(missing));
        assert!(matches!(
            res_missing.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 2. Empty slot_bytes_readback demotes to FalseGreenDetected.
        let mut empty_readback = passing_evidence_for(&m03);
        empty_readback.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
            slot_bytes_readback: Vec::new(),
            sender_counter_before: 7,
            sender_counter_after: 8,
        });
        let res_empty = evaluate_row(m03.clone(), ProbeOutcome::Executed(empty_readback));
        assert!(matches!(
            res_empty.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 3. Nonzero byte in slot_bytes_readback demotes to FalseGreenDetected.
        let mut nonzero = passing_evidence_for(&m03);
        let mut dirty = vec![0_u8; 64];
        dirty[17] = 0xA5;
        nonzero.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
            slot_bytes_readback: dirty,
            sender_counter_before: 7,
            sender_counter_after: 8,
        });
        let res_nonzero = evaluate_row(m03.clone(), ProbeOutcome::Executed(nonzero));
        assert!(matches!(
            res_nonzero.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    ..
                },
                ..
            }
        ));

        // 4. Non-advancing, jumped, or wrapped sender counter demotes to FalseGreenDetected.
        for (before, after) in [(7, 7), (7, 9), (u64::MAX, 0)] {
            let mut bad_ctr = passing_evidence_for(&m03);
            bad_ctr.planted_fault_checks[0].abort_scrub = Some(AbortScrubEvidence {
                slot_bytes_readback: vec![0_u8; 64],
                sender_counter_before: before,
                sender_counter_after: after,
            });
            let res_ctr = evaluate_row(m03.clone(), ProbeOutcome::Executed(bad_ctr));
            assert!(
                matches!(
                    res_ctr.status,
                    RowStatus::Fail {
                        reason: FailReason::FalseGreenDetected {
                            fault: FaultInjectionKind::CodecAbortAfterReserve,
                            ..
                        },
                        ..
                    }
                ),
                "counter ({before} -> {after}) must fail as FalseGreenDetected"
            );
        }

        // 5. M03 BitFlip fault leaking a delivery demotes to FalseGreenDetected.
        let mut bitflip_leaked = passing_evidence_for(&m03);
        let flip_check = bitflip_leaked
            .planted_fault_checks
            .iter_mut()
            .find(|c| c.fault == FaultInjectionKind::BitFlip)
            .expect("M03 must require BitFlip fault check");
        flip_check.observed_deliveries = 1;
        flip_check.observed_refusal_cause = None;
        let res_flip = evaluate_row(m03.clone(), ProbeOutcome::Executed(bitflip_leaked));
        assert!(matches!(
            res_flip.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    ..
                },
                ..
            }
        ));

        // 6. Valid all-zero readback + exact +1 sender counter + rejected BitFlip passes.
        let ok = passing_evidence_for(&m03);
        let res_ok = evaluate_row(m03, ProbeOutcome::Executed(ok));
        assert!(matches!(res_ok.status, RowStatus::Pass { .. }));
    }

    #[test]
    fn break_test_per_hop_probe_declared_copy_counts_on_m08_m03_and_m12() {
        let m08 = row_by_id("M08");

        // 1. M08 requires 2 SHM hops; submitting only 1 fails with HopCopyCountMismatch.
        let mut one_hop = passing_evidence_for(&m08);
        one_hop.subcases[0].declared_hop_copies.pop();
        let res_one = evaluate_row(m08.clone(), ProbeOutcome::Executed(one_hop));
        assert_eq!(
            res_one.status,
            RowStatus::Fail {
                reason: FailReason::HopCopyCountMismatch {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                    expected_hops: 2,
                    declared_hops: 1,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 2. M08 with empty hop_id fails with EmptyHopId.
        let mut empty_hop = passing_evidence_for(&m08);
        empty_hop.subcases[0].declared_hop_copies[1].hop_id = "   ".to_owned();
        let res_empty_hop = evaluate_row(m08.clone(), ProbeOutcome::Executed(empty_hop));
        assert_eq!(
            res_empty_hop.status,
            RowStatus::Fail {
                reason: FailReason::EmptyHopId {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 3. M08 with duplicate hop_id fails with DuplicateHopId.
        let mut dup_hop = passing_evidence_for(&m08);
        dup_hop.subcases[0].declared_hop_copies[1].hop_id = "hop-1".to_owned();
        let res_dup_hop = evaluate_row(m08.clone(), ProbeOutcome::Executed(dup_hop));
        assert_eq!(
            res_dup_hop.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateHopId {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                    hop_id: "hop-1".to_owned(),
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 4. M08 where 2nd hop exceeds per-hop copy budget fails with CopyBudgetExceeded naming hop-2.
        let mut hop2_over = passing_evidence_for(&m08);
        hop2_over.subcases[0].declared_hop_copies[0].declared_copies = 1;
        hop2_over.subcases[0].declared_hop_copies[1].declared_copies = 2;
        let res_hop2 = evaluate_row(m08, ProbeOutcome::Executed(hop2_over));
        assert_eq!(
            res_hop2.status,
            RowStatus::Fail {
                reason: FailReason::CopyBudgetExceeded {
                    subcase_id: "black_channel_iceoryx2_zenoh_roundtrip".to_owned(),
                    hop_id: "hop-2".to_owned(),
                    max_allowed: 1,
                    declared: 2,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );

        // 5. M12 ZeroEgressBytes negative refusal rejects any hop with declared_copies > 0.
        let m12 = row_by_id("M12");
        let mut m12_nonzero = passing_evidence_for(&m12);
        m12_nonzero.subcases[0]
            .declared_hop_copies
            .push(HopCopyCount {
                hop_id: "egress-leg".to_owned(),
                declared_copies: 1,
            });
        let res_m12 = evaluate_row(m12, ProbeOutcome::Executed(m12_nonzero));
        assert_eq!(
            res_m12.status,
            RowStatus::Fail {
                reason: FailReason::CopyBudgetExceeded {
                    subcase_id: "iceoryx2_native_to_zenoh_refused".to_owned(),
                    hop_id: "egress-leg".to_owned(),
                    max_allowed: 0,
                    declared: 1,
                },
                executed_tools: vec![VerificationTool::TwoProc],
            }
        );
    }

    #[test]
    fn break_test_black_channel_egress_ingress_frame_comparison_on_m08_m09_m10() {
        for bc_id in ["M08", "M09", "M10"] {
            let spec = row_by_id(bc_id);

            // 1. Missing black_channel_frames fails.
            let mut missing = passing_evidence_for(&spec);
            missing.subcases[0].black_channel_frames = None;
            let res_missing = evaluate_row(spec.clone(), ProbeOutcome::Executed(missing));
            assert!(
                matches!(
                    res_missing.status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when black_channel_frames is None"
            );

            // 2. Empty slices fail.
            let mut empty = passing_evidence_for(&spec);
            empty.subcases[0].black_channel_frames = Some(BlackChannelFrameEvidence {
                first_shm_egress_bytes: Vec::new(),
                last_shm_ingress_bytes: Vec::new(),
                first_outer_metadata_bytes: Vec::new(),
                last_outer_metadata_bytes: Vec::new(),
            });
            let res_empty = evaluate_row(spec.clone(), ProbeOutcome::Executed(empty));
            assert!(
                matches!(
                    res_empty.status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when black_channel_frames slices are empty"
            );

            // 3. Mutated payload frame across QM/network hop fails.
            let mut mutated = passing_evidence_for(&spec);
            let bc = mutated.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc.last_shm_ingress_bytes[0] ^= 0x01;
            let res_mutated = evaluate_row(spec.clone(), ProbeOutcome::Executed(mutated));
            assert!(
                matches!(
                    res_mutated.status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when first SHM egress differs from last SHM ingress"
            );

            // 4. Empty or mutated outer UAttributes metadata across QM/network hop fails.
            let mut mutated_meta = passing_evidence_for(&spec);
            let bc_meta = mutated_meta.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc_meta.last_outer_metadata_bytes[0] ^= 0x01;
            let res_mutated_meta = evaluate_row(spec.clone(), ProbeOutcome::Executed(mutated_meta));
            assert!(
                matches!(
                    res_mutated_meta.status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when first outer metadata differs from last outer metadata"
            );

            let mut empty_meta = passing_evidence_for(&spec);
            let bc_empty_meta = empty_meta.subcases[0]
                .black_channel_frames
                .as_mut()
                .expect("black_channel_frames");
            bc_empty_meta.first_outer_metadata_bytes.clear();
            bc_empty_meta.last_outer_metadata_bytes.clear();
            let res_empty_meta = evaluate_row(spec.clone(), ProbeOutcome::Executed(empty_meta));
            assert!(
                matches!(
                    res_empty_meta.status,
                    RowStatus::Fail {
                        reason: FailReason::BlackChannelFrameMissingOrMismatch { .. },
                        ..
                    }
                ),
                "{bc_id} must fail when outer metadata slices are empty"
            );
        }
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
        assert_eq!(summary_unwired.verification_complete, 0);
        assert_eq!(summary_unwired.verification_partial, 0);
        assert_eq!(summary_unwired.verification_not_run, MATRIX_ROW_COUNT);
        for row in &board_unwired.rows {
            assert!(row.status.executed_tools().is_empty());
            assert_eq!(row.verification, VerificationStatus::NotRun);
            assert_eq!(row.unrun_planned_tools, row.spec.planned_tools);
        }

        for spec in matrix_catalog() {
            let ev = passing_evidence_for(&spec);
            let res = evaluate_row(spec.clone(), ProbeOutcome::Executed(ev));
            assert!(
                matches!(res.status, RowStatus::Pass { .. }),
                "row {} should pass with full observed evidence, got {:?}",
                spec.id,
                res.status
            );
            assert_eq!(res.verification, VerificationStatus::Partial);

            let mut full = passing_evidence_for(&spec);
            full.executed_tools = spec.planned_tools.to_vec();
            let res_full = evaluate_row(spec.clone(), ProbeOutcome::Executed(full));
            assert!(matches!(res_full.status, RowStatus::Pass { .. }));
            assert_eq!(res_full.verification, VerificationStatus::Complete);
            assert!(res_full.unrun_planned_tools.is_empty());
        }
    }

    #[test]
    fn catalog_enforces_safety_boundary_direct_serialized_plain_and_no_oracle_tags() {
        let rows = matrix_catalog();
        assert_eq!(rows.len(), 16);
        let mut has_direct_safety_serialized_plain = false;

        for (idx, row) in rows.iter().enumerate() {
            assert_eq!(row.id, format!("M{:02}", idx + 1));
            assert!(
                !row.path.contains("iceoryx2(QM)"),
                "M14/catalog must never label iceoryx2 as QM: {}",
                row.id
            );
            assert!(
                !row.path.contains("LoLa(QM)"),
                "catalog must never label LoLa as QM: {}",
                row.id
            );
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
                    required_copy_hops,
                    require_black_channel_frame_match,
                    ..
                } = sub.kind
                {
                    let expected_hops = if is_black_channel { 2 } else { 1 };
                    assert_eq!(
                        required_copy_hops, expected_hops,
                        "row {} subcase {} hop count mismatch",
                        row.id, sub.id
                    );
                    assert_eq!(
                        require_black_channel_frame_match, is_black_channel,
                        "row {} subcase {} black-channel frame flag mismatch",
                        row.id, sub.id
                    );
                }
            }
        }
        assert!(
            has_direct_safety_serialized_plain,
            "direct safety SHM rows must explicitly cover Serialized Plain"
        );
        assert!(row_by_id("M14").path.contains("iceoryx2(no_std, Safety)"));
        assert!(STANDING_DISCLOSURES.contains("PRODUCTION = NO-GO"));
        assert!(STANDING_DISCLOSURES.contains("PRODUCT_QUALIFICATION_PASS = false"));
    }
}
