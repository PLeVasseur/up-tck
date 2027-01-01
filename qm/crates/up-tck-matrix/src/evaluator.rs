// SPDX-License-Identifier: Apache-2.0

//! Zero self-deception matrix scoring engine and break-test unit suite.

use std::collections::BTreeSet;

use crate::catalog::matrix_catalog;
use crate::model::{
    BoardSummary, CopyExpectation, FailReason, FaultInjectionKind, MatrixRowResult, MatrixRowSpec,
    ProbeEvidence, ProbeOutcome, RowStatus,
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

    /// Computes exact pass/fail/not-run totals.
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

/// Scores a single matrix row strictly fail-closed:
/// 1. `ProbeOutcome::NotRun` stays `RowStatus::NotRun` (never `Pass`).
/// 2. Positive check failure produces `FailReason::PositiveCheckFailed`.
/// 3. Duplicate planted-fault records produce `FailReason::DuplicateFaultHookRecord`.
/// 4. Any required planted-fault hook omitted produces `FailReason::MissingFaultHookCoverage`.
/// 5. Any planted-fault check that silently passed (`rejected_fault == false`) is
///    automatically demoted to `FailReason::FalseGreenDetected`.
/// 6. Every executed row must send at least one input frame (`observed_sent >= 1`).
/// 7. Every positive delivery row (`M01..M11`, `M14..M16`) requires `observed_deliveries >= 1`,
///    `observed_sent == observed_deliveries`, and `observed_egress_bytes > 0` (`AST-03`).
/// 8. Copy-count, exact-copy, zero-copy, zero-egress-bytes, and zero-delivery invariants
///    are strictly enforced.
#[must_use]
pub fn evaluate_row(spec: MatrixRowSpec, outcome: ProbeOutcome) -> MatrixRowResult {
    let status = match outcome {
        ProbeOutcome::NotRun { reason } => RowStatus::NotRun { reason },
        ProbeOutcome::Executed(ev) => score_evidence(&spec, &ev),
    };
    MatrixRowResult { spec, status }
}

fn score_evidence(spec: &MatrixRowSpec, ev: &ProbeEvidence) -> RowStatus {
    if !ev.positive_passed {
        return RowStatus::Fail {
            reason: FailReason::PositiveCheckFailed {
                detail: ev.positive_detail.clone(),
            },
        };
    }

    // Verify at least one planted-fault break-test executed, no duplicates exist,
    // and every required fault hook is covered.
    if spec.required_faults.is_empty() || ev.planted_fault_checks.is_empty() {
        return RowStatus::Fail {
            reason: FailReason::MissingFaultHookCoverage {
                missing: spec.required_faults.to_vec(),
            },
        };
    }

    let mut seen_faults: BTreeSet<FaultInjectionKind> = BTreeSet::new();
    for check in &ev.planted_fault_checks {
        if !seen_faults.insert(check.fault) {
            return RowStatus::Fail {
                reason: FailReason::DuplicateFaultHookRecord { fault: check.fault },
            };
        }
    }

    let mut missing: Vec<FaultInjectionKind> = Vec::new();
    for &required in spec.required_faults {
        if !seen_faults.contains(&required) {
            missing.push(required);
        }
    }
    if !missing.is_empty() {
        return RowStatus::Fail {
            reason: FailReason::MissingFaultHookCoverage { missing },
        };
    }

    // Zero self-deception rule: any planted-fault check that silently passed
    // instead of rejecting is automatically demoted to FalseGreenDetected.
    for check in &ev.planted_fault_checks {
        if !check.rejected_fault {
            return RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: check.fault,
                    detail: check.detail.clone(),
                },
            };
        }
    }

    // Positive delivery conservation and negative refusal invariants (AST-03).
    if spec.copy_expectation.requires_positive_delivery() {
        if ev.observed_deliveries == 0 {
            return RowStatus::Fail {
                reason: FailReason::ZeroDeliveriesOnPositiveRow,
            };
        }
        if ev.observed_sent == 0 || ev.observed_sent != ev.observed_deliveries {
            return RowStatus::Fail {
                reason: FailReason::DeliveryCountMismatch {
                    sent: ev.observed_sent,
                    delivered: ev.observed_deliveries,
                },
            };
        }
        if ev.observed_egress_bytes == 0 {
            return RowStatus::Fail {
                reason: FailReason::ZeroBytesOnPositiveRow,
            };
        }
    } else if ev.observed_sent == 0 {
        return RowStatus::Fail {
            reason: FailReason::ZeroSentAttempted,
        };
    }

    // Copy budget and refusal invariants.
    match spec.copy_expectation {
        CopyExpectation::ZeroCopy => {
            if ev.observed_copies > 0 {
                return RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: 0,
                        observed: ev.observed_copies,
                    },
                };
            }
        }
        CopyExpectation::ExactCopies { expected_copies } => {
            if ev.observed_copies != expected_copies {
                return RowStatus::Fail {
                    reason: FailReason::CopyCountMismatch {
                        expected: expected_copies,
                        observed: ev.observed_copies,
                    },
                };
            }
        }
        CopyExpectation::MaxCopies { max_copies } => {
            if ev.observed_copies > max_copies {
                return RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: max_copies,
                        observed: ev.observed_copies,
                    },
                };
            }
        }
        CopyExpectation::ZeroEgressBytes => {
            if ev.observed_egress_bytes > 0 {
                return RowStatus::Fail {
                    reason: FailReason::EgressBytesNotZero {
                        observed_bytes: ev.observed_egress_bytes,
                    },
                };
            }
            if ev.observed_deliveries > 0 {
                return RowStatus::Fail {
                    reason: FailReason::UnexpectedDelivery {
                        delivered_count: ev.observed_deliveries,
                    },
                };
            }
            if ev.observed_copies > 0 {
                return RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: 0,
                        observed: ev.observed_copies,
                    },
                };
            }
        }
        CopyExpectation::ZeroDelivery => {
            if ev.observed_deliveries > 0 {
                return RowStatus::Fail {
                    reason: FailReason::UnexpectedDelivery {
                        delivered_count: ev.observed_deliveries,
                    },
                };
            }
        }
    }

    RowStatus::Pass {
        observed_copies: ev.observed_copies,
        observed_deliveries: ev.observed_deliveries,
        observed_bytes: ev.observed_egress_bytes,
        verified_fault_hooks: ev.planted_fault_checks.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::MATRIX_ROW_COUNT;
    use crate::model::{FaultCheckEvidence, STANDING_DISCLOSURES, VerificationTool};

    fn row_by_id(id: &str) -> MatrixRowSpec {
        matrix_catalog()
            .into_iter()
            .find(|r| r.id == id)
            .expect("row id must exist in catalog")
    }

    fn passing_evidence_for(spec: &MatrixRowSpec) -> ProbeEvidence {
        let (observed_copies, observed_egress_bytes, observed_deliveries) =
            match spec.copy_expectation {
                CopyExpectation::ZeroCopy => (0, 64, 1),
                CopyExpectation::ExactCopies { expected_copies } => (expected_copies, 64, 1),
                CopyExpectation::MaxCopies { max_copies } => (max_copies, 64, 1),
                CopyExpectation::ZeroEgressBytes | CopyExpectation::ZeroDelivery => (0, 0, 0),
            };
        ProbeEvidence {
            positive_passed: true,
            positive_detail: "positive probe verified".to_owned(),
            planted_fault_checks: spec
                .required_faults
                .iter()
                .map(|&fault| FaultCheckEvidence {
                    fault,
                    rejected_fault: true,
                    detail: "injected fault rejected as required".to_owned(),
                })
                .collect(),
            observed_copies,
            observed_egress_bytes,
            observed_sent: 1,
            observed_deliveries,
        }
    }

    #[test]
    fn break_test_m02_with_zero_deliveries_fails_and_verified_delivery_passes() {
        // AST-03 regression test: M02 with 0 deliveries, 0 bytes, 0 copies + 2 fault rejections
        // MUST FAIL, never PASS.
        let m02 = row_by_id("M02");
        let zero_delivery_ev = ProbeEvidence {
            positive_passed: true,
            positive_detail: "vacuous positive flag without delivery".to_owned(),
            planted_fault_checks: m02
                .required_faults
                .iter()
                .map(|&fault| FaultCheckEvidence {
                    fault,
                    rejected_fault: true,
                    detail: "injected fault rejected".to_owned(),
                })
                .collect(),
            observed_copies: 0,
            observed_egress_bytes: 0,
            observed_sent: 0,
            observed_deliveries: 0,
        };
        let failed = evaluate_row(m02.clone(), ProbeOutcome::Executed(zero_delivery_ev));
        assert_eq!(
            failed.status,
            RowStatus::Fail {
                reason: FailReason::ZeroDeliveriesOnPositiveRow,
            }
        );

        // M02 with >= 1 verified delivery (sent == delivered), non-zero bytes, 0 copies,
        // and all required fault rejections MUST PASS.
        let valid_ev = passing_evidence_for(&m02);
        let passed = evaluate_row(m02, ProbeOutcome::Executed(valid_ev));
        assert_eq!(
            passed.status,
            RowStatus::Pass {
                observed_copies: 0,
                observed_deliveries: 1,
                observed_bytes: 64,
                verified_fault_hooks: 2,
            }
        );
    }

    #[test]
    fn break_test_all_positive_rows_require_nonzero_deliveries_matched_sent_and_nonzero_bytes() {
        let positive_ids = [
            "M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10", "M11", "M14",
            "M15", "M16",
        ];
        for id in positive_ids {
            let spec = row_by_id(id);
            assert!(
                spec.copy_expectation.requires_positive_delivery(),
                "{id} must require positive delivery"
            );

            // Zero deliveries must fail.
            let mut zero_deliv = passing_evidence_for(&spec);
            zero_deliv.observed_deliveries = 0;
            let res = evaluate_row(spec.clone(), ProbeOutcome::Executed(zero_deliv));
            assert_eq!(
                res.status,
                RowStatus::Fail {
                    reason: FailReason::ZeroDeliveriesOnPositiveRow,
                },
                "{id} must fail when observed_deliveries == 0"
            );

            // Mismatched sent != delivered must fail.
            let mut mismatch = passing_evidence_for(&spec);
            mismatch.observed_sent = 2;
            mismatch.observed_deliveries = 1;
            let res = evaluate_row(spec.clone(), ProbeOutcome::Executed(mismatch));
            assert_eq!(
                res.status,
                RowStatus::Fail {
                    reason: FailReason::DeliveryCountMismatch {
                        sent: 2,
                        delivered: 1,
                    },
                },
                "{id} must fail when observed_sent != observed_deliveries"
            );

            // Zero bytes on positive row must fail.
            let mut zero_bytes = passing_evidence_for(&spec);
            zero_bytes.observed_egress_bytes = 0;
            let res = evaluate_row(spec.clone(), ProbeOutcome::Executed(zero_bytes));
            assert_eq!(
                res.status,
                RowStatus::Fail {
                    reason: FailReason::ZeroBytesOnPositiveRow,
                },
                "{id} must fail when observed_egress_bytes == 0"
            );

            // Valid evidence passes.
            let valid = passing_evidence_for(&spec);
            let res = evaluate_row(spec, ProbeOutcome::Executed(valid));
            assert!(
                matches!(res.status, RowStatus::Pass { .. }),
                "{id} should pass with valid positive delivery + fault rejections"
            );
        }
    }

    #[test]
    fn break_test_m06_with_zero_copies_and_duplicate_faults_fail() {
        // AST-03 line 57: M06 requires 1 opaque copy (iceoryx2 0.11 no adopt); 0 copies must fail.
        let m06 = row_by_id("M06");
        let mut zero_copy_m06 = passing_evidence_for(&m06);
        zero_copy_m06.observed_copies = 0;
        let res = evaluate_row(m06.clone(), ProbeOutcome::Executed(zero_copy_m06));
        assert_eq!(
            res.status,
            RowStatus::Fail {
                reason: FailReason::CopyCountMismatch {
                    expected: 1,
                    observed: 0,
                },
            }
        );

        // Duplicate fault records must fail.
        let mut dup_fault = passing_evidence_for(&m06);
        dup_fault
            .planted_fault_checks
            .push(dup_fault.planted_fault_checks[0].clone());
        let dup_res = evaluate_row(m06, ProbeOutcome::Executed(dup_fault));
        assert_eq!(
            dup_res.status,
            RowStatus::Fail {
                reason: FailReason::DuplicateFaultHookRecord {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                },
            }
        );
    }

    #[test]
    fn break_test_planted_fault_that_passes_is_demoted_to_false_green() {
        let spec = row_by_id("M08");
        let mut ev = passing_evidence_for(&spec);
        ev.planted_fault_checks[0].rejected_fault = false;
        ev.planted_fault_checks[0].detail =
            "bit flip silently reached receiver without DATA_LOSS".to_owned();

        let result = evaluate_row(spec, ProbeOutcome::Executed(ev));
        assert_eq!(
            result.status,
            RowStatus::Fail {
                reason: FailReason::FalseGreenDetected {
                    fault: FaultInjectionKind::BitFlip,
                    detail: "bit flip silently reached receiver without DATA_LOSS".to_owned(),
                },
            }
        );
    }

    #[test]
    fn break_test_zero_copy_row_with_nonzero_copies_fails() {
        for zero_copy_id in ["M01", "M02", "M04", "M16"] {
            let spec = row_by_id(zero_copy_id);
            let mut ev = passing_evidence_for(&spec);
            ev.observed_copies = 1;

            let result = evaluate_row(spec, ProbeOutcome::Executed(ev));
            assert_eq!(
                result.status,
                RowStatus::Fail {
                    reason: FailReason::CopyBudgetExceeded {
                        max_allowed: 0,
                        observed: 1,
                    },
                },
                "zero-copy row {zero_copy_id} must fail when observed_copies > 0"
            );
        }
    }

    #[test]
    fn break_test_unexecuted_adapter_stays_not_run_and_never_passes() {
        let board = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
        let summary = board.summary();
        assert_eq!(summary.total, MATRIX_ROW_COUNT);
        assert_eq!(summary.pass, 0);
        assert_eq!(summary.fail, 0);
        assert_eq!(summary.not_run, MATRIX_ROW_COUNT);
        for row in &board.rows {
            assert!(
                matches!(row.status, RowStatus::NotRun { .. }),
                "row {} must stay NotRun on Day 1",
                row.spec.id
            );
        }
    }

    #[test]
    fn break_test_missing_fault_hook_and_refusal_violations_fail() {
        // Missing required fault hook on M09 (requires Replay + WrongDataId).
        let m09 = row_by_id("M09");
        let mut m09_ev = passing_evidence_for(&m09);
        m09_ev
            .planted_fault_checks
            .retain(|c| c.fault != FaultInjectionKind::WrongDataId);
        let m09_res = evaluate_row(m09, ProbeOutcome::Executed(m09_ev));
        assert_eq!(
            m09_res.status,
            RowStatus::Fail {
                reason: FailReason::MissingFaultHookCoverage {
                    missing: vec![FaultInjectionKind::WrongDataId],
                },
            }
        );

        // Native -> Net refusal row M12 with 0 attempted sends must fail.
        let m12 = row_by_id("M12");
        let mut m12_zero_sent = passing_evidence_for(&m12);
        m12_zero_sent.observed_sent = 0;
        let m12_zero_res = evaluate_row(m12.clone(), ProbeOutcome::Executed(m12_zero_sent));
        assert_eq!(
            m12_zero_res.status,
            RowStatus::Fail {
                reason: FailReason::ZeroSentAttempted,
            }
        );

        // Native -> Net refusal row M12 leaking bytes must fail.
        let mut m12_ev = passing_evidence_for(&m12);
        m12_ev.observed_egress_bytes = 64;
        let m12_res = evaluate_row(m12, ProbeOutcome::Executed(m12_ev));
        assert_eq!(
            m12_res.status,
            RowStatus::Fail {
                reason: FailReason::EgressBytesNotZero { observed_bytes: 64 },
            }
        );

        // Invalid E2E row M13 delivering a message must fail.
        let m13 = row_by_id("M13");
        let mut m13_ev = passing_evidence_for(&m13);
        m13_ev.observed_deliveries = 1;
        let m13_res = evaluate_row(m13, ProbeOutcome::Executed(m13_ev));
        assert_eq!(
            m13_res.status,
            RowStatus::Fail {
                reason: FailReason::UnexpectedDelivery { delivered_count: 1 },
            }
        );
    }

    #[test]
    fn catalog_covers_exact_m01_through_m16_accurate_tools_and_disclosures() {
        let rows = matrix_catalog();
        assert_eq!(rows.len(), 16);
        for (idx, row) in rows.iter().enumerate() {
            let expected_id = format!("M{:02}", idx + 1);
            assert_eq!(row.id, expected_id);
            assert!(
                !row.required_faults.is_empty(),
                "every row must require at least one planted-fault hook"
            );
            assert!(
                !row.verification_tools.is_empty(),
                "every row must declare verification tool tags"
            );
            assert!(
                row.verification_tools.contains(&VerificationTool::TwoProc),
                "{} must declare 2-Proc live multi-process verification",
                row.id
            );
            for tool in row.verification_tools {
                assert_ne!(
                    tool.as_str(),
                    "Oracle",
                    "bogus Oracle tag must not appear on {}",
                    row.id
                );
            }
        }
        assert!(
            row_by_id("M11")
                .verification_tools
                .contains(&VerificationTool::StaticVectors)
        );
        assert!(
            row_by_id("M09")
                .verification_tools
                .contains(&VerificationTool::Stateright)
        );
        assert!(
            row_by_id("M16")
                .verification_tools
                .contains(&VerificationTool::ElfQemu)
        );
        assert!(STANDING_DISCLOSURES.contains("PRODUCTION = NO-GO"));
        assert!(STANDING_DISCLOSURES.contains("SILICON_QUALIFICATION = NO-GO"));
        assert!(STANDING_DISCLOSURES.contains("ASIL-B = NO-GO"));
        assert!(STANDING_DISCLOSURES.contains("QEMU_EMULATED_ONLY"));
        assert!(STANDING_DISCLOSURES.contains("PRODUCT_QUALIFICATION_PASS = false"));
    }
}
