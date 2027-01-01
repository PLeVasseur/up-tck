// SPDX-License-Identifier: Apache-2.0

//! Zero self-deception matrix scoring engine derived strictly from observed
//! subcase deliveries, payload equality, recipient fan-out counts, refusal
//! causes, replay state snapshots, and planted-fault observations (with zero
//! adapter-supplied pass booleans).

use std::collections::{BTreeMap, BTreeSet};

use crate::catalog::matrix_catalog;
use crate::model::{
    BoardSummary, CopyExpectation, FailReason, FaultEgressRule, FaultInjectionKind,
    MatrixRowResult, MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalEgressRule,
    ReplayWindowRule, RequiredFaultSpec, RowStatus, SubcaseKind, SubcaseObservation, SubcaseSpec,
};

/// Pluggable probe executor invoked per matrix row.
pub trait ProbeAdapter {
    /// Executes or declines a single matrix row.
    fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome;
}

/// Honest Day-1 adapter reporting `NotRun` for every unwired matrix row.
#[derive(Debug, Default, Clone, Copy)]
pub struct DayOneUnwiredAdapter;

impl ProbeAdapter for DayOneUnwiredAdapter {
    fn run_row(&self, spec: &MatrixRowSpec) -> ProbeOutcome {
        ProbeOutcome::NotRun {
            reason: spec.day_one_not_run_reason.to_owned(),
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

    /// Computes exact pass/fail/not-run totals dynamically from row statuses.
    #[must_use]
    pub fn summary(&self) -> BoardSummary {
        let mut pass = 0usize;
        let mut fail = 0usize;
        let mut not_run = 0usize;
        for row in &self.rows {
            match row.status {
                RowStatus::Pass { .. } => pass += 1,
                RowStatus::Fail { .. } => fail += 1,
                RowStatus::NotRun { .. } => not_run += 1,
            }
        }
        BoardSummary {
            pass,
            fail,
            not_run,
            total: self.rows.len(),
        }
    }
}

/// Scores a single matrix row strictly fail-closed from observed evidence:
/// 1. `ProbeOutcome::NotRun` stays `RowStatus::NotRun` (never `Pass`).
/// 2. Every required subcase in `spec.required_subcases` must be observed once
///    with no duplicates and no unexpected subcases.
/// 3. Every positive subcase enforces `sent >= 1`, non-empty byte-equal payloads,
///    exact fan-out conservation (`observed_deliveries == sent * expected_recipients`),
///    exact distinct recipient count (catching `M16` 1/2 partial fan-out and
///    duplicate-recipient deliveries), and copy budgets.
/// 4. Every negative refusal subcase enforces `sent >= 1`, zero deliveries,
///    explicit matching refusal cause, optional zero egress bytes / zero copies,
///    and optional intact replay window state.
/// 5. Every required planted fault in `spec.required_faults` must be injected
///    (`injected_events >= 1`) with no duplicates and rejected with zero deliveries,
///    optional zero egress bytes, and explicit matching refusal cause; otherwise
///    it is automatically demoted to `FailReason::FalseGreenDetected`.
#[must_use]
pub fn evaluate_row(spec: MatrixRowSpec, outcome: ProbeOutcome) -> MatrixRowResult {
    let status = match outcome {
        ProbeOutcome::NotRun { reason } => RowStatus::NotRun { reason },
        ProbeOutcome::Executed(ev) => score_evidence(&spec, &ev),
    };
    MatrixRowResult { spec, status }
}

fn score_evidence(spec: &MatrixRowSpec, ev: &ProbeEvidence) -> RowStatus {
    let executed_tools = ev.executed_tools.clone();
    let fail = |reason: FailReason| RowStatus::Fail {
        reason,
        executed_tools: executed_tools.clone(),
    };

    // 1. Validate subcase coverage (no missing, no duplicates, no unexpected IDs).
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

    // 3. Score every required subcase strictly from observed counts, payloads,
    //    recipients, refusal causes, replay snapshots, and copy budgets.
    let mut max_observed_copies: u32 = 0;
    let mut total_observed_deliveries: u32 = 0;
    let mut total_observed_bytes: usize = 0;

    for req in spec.required_subcases {
        let obs = observed_subcases[req.id];
        match score_subcase(*req, obs) {
            Ok((copies, deliveries, bytes)) => {
                max_observed_copies = max_observed_copies.max(copies);
                total_observed_deliveries = total_observed_deliveries.saturating_add(deliveries);
                total_observed_bytes = total_observed_bytes.saturating_add(bytes);
            }
            Err(reason) => return fail(reason),
        }
    }

    RowStatus::Pass {
        verified_subcases: spec.required_subcases.len(),
        max_observed_copies,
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
        Some(observed) if observed == req.expected_refusal_cause => Ok(()),
        Some(observed) => Err(FailReason::FalseGreenDetected {
            fault: check.fault,
            detail: format!(
                "wrong refusal cause observed: expected '{}', observed '{}' ({})",
                req.expected_refusal_cause.as_str(),
                observed.as_str(),
                check.detail
            ),
        }),
        None => Err(FailReason::FalseGreenDetected {
            fault: check.fault,
            detail: format!(
                "no refusal cause observed (expected '{}'; {})",
                req.expected_refusal_cause.as_str(),
                check.detail
            ),
        }),
    }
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
        } => score_positive_subcase(obs, expected_recipients, copy_expectation),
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

    check_copy_expectation(&obs.subcase_id, copy_expectation, obs.observed_copies)?;
    Ok((obs.observed_copies, observed_deliveries, verified_bytes))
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

    if egress_rule == RefusalEgressRule::ZeroEgressBytes {
        if obs.observed_egress_bytes > 0 {
            return Err(FailReason::EgressBytesNotZero {
                subcase_id: obs.subcase_id.clone(),
                observed_bytes: obs.observed_egress_bytes,
            });
        }
        if obs.observed_copies > 0 {
            return Err(FailReason::CopyBudgetExceeded {
                subcase_id: obs.subcase_id.clone(),
                max_allowed: 0,
                observed: obs.observed_copies,
            });
        }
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

    Ok((obs.observed_copies, 0, 0))
}

fn check_copy_expectation(
    subcase_id: &str,
    expectation: CopyExpectation,
    observed_copies: u32,
) -> Result<(), FailReason> {
    match expectation {
        CopyExpectation::ZeroCopy | CopyExpectation::ZeroEgressBytes => {
            if observed_copies > 0 {
                return Err(FailReason::CopyBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    max_allowed: 0,
                    observed: observed_copies,
                });
            }
        }
        CopyExpectation::ExactCopies { expected_copies } => {
            if observed_copies != expected_copies {
                return Err(FailReason::CopyCountMismatch {
                    subcase_id: subcase_id.to_owned(),
                    expected: expected_copies,
                    observed: observed_copies,
                });
            }
        }
        CopyExpectation::MaxCopies { max_copies } => {
            if observed_copies > max_copies {
                return Err(FailReason::CopyBudgetExceeded {
                    subcase_id: subcase_id.to_owned(),
                    max_allowed: max_copies,
                    observed: observed_copies,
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
        DeliveryObservation, FaultCheckEvidence, RefusalCause, ReplayWindowSnapshot, RowCategory,
        STANDING_DISCLOSURES, VerificationTool,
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
            } => {
                let observed_copies = match copy_expectation {
                    CopyExpectation::ZeroCopy => 0,
                    CopyExpectation::ExactCopies { expected_copies } => expected_copies,
                    CopyExpectation::MaxCopies { max_copies } => max_copies,
                    CopyExpectation::ZeroEgressBytes | CopyExpectation::ZeroDelivery => 0,
                };
                let deliveries = (1..=expected_recipients)
                    .map(|idx| DeliveryObservation {
                        recipient_id: format!("sub-{idx}"),
                        observed_payload_bytes: payload.clone(),
                    })
                    .collect();
                SubcaseObservation {
                    subcase_id: spec.id.to_owned(),
                    observed_sent: 1,
                    expected_payload_bytes: payload.clone(),
                    deliveries,
                    observed_copies,
                    observed_egress_bytes: payload.len() * expected_recipients as usize,
                    observed_refusal_cause: None,
                    replay_window: None,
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
                observed_copies: 0,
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
                max_observed_copies: 0,
                total_observed_deliveries: 2,
                verified_fault_hooks: 2,
                ..
            }
        ));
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
        zero_copy_m06.subcases[0].observed_copies = 0;
        let res = evaluate_row(m06.clone(), ProbeOutcome::Executed(zero_copy_m06));
        assert_eq!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::CopyCountMismatch {
                    subcase_id: "safety_streamer_iceoryx2_native_e2e".to_owned(),
                    expected: 1,
                    observed: 0,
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
            ev.subcases[0].observed_copies = 1;
            let res_zc = evaluate_row(spec, ProbeOutcome::Executed(ev));
            assert!(matches!(
                res_zc.status,
                RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: 0,
                        observed: 1,
                        ..
                    },
                    ..
                }
            ));
        }
    }

    #[test]
    fn all_16_rows_pass_when_complete_observed_evidence_is_supplied_and_stay_not_run_on_day_one() {
        let board_day1 = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
        let summary_day1 = board_day1.summary();
        assert_eq!(summary_day1.total, MATRIX_ROW_COUNT);
        assert_eq!(summary_day1.pass, 0);
        assert_eq!(summary_day1.fail, 0);
        assert_eq!(summary_day1.not_run, MATRIX_ROW_COUNT);
        for row in &board_day1.rows {
            assert!(row.status.executed_tools().is_empty());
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
