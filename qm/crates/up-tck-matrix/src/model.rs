// SPDX-License-Identifier: Apache-2.0

//! Data model for the `M01..M16` compatibility matrix, fault-injection hooks,
//! verification tool tags, and zero self-deception row statuses.

use std::fmt;

/// All five standing project disclosures, rendered verbatim on every board.
pub const STANDING_DISCLOSURES: &str = "`PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`";

/// Individual standing disclosure tokens for structured JSON output.
pub const STANDING_DISCLOSURE_ITEMS: [&str; 5] = [
    "PRODUCTION = NO-GO",
    "SILICON_QUALIFICATION = NO-GO",
    "ASIL-B = NO-GO",
    "QEMU_EMULATED_ONLY",
    "PRODUCT_QUALIFICATION_PASS = false",
];

/// High-level matrix group matching `MAT-12` and `MAT-13`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RowCategory {
    /// Direct `no_std` safety SHM app-to-app paths (`iceoryx2`, `LoLa`).
    DirectSafetyShm,
    /// Safety `no_std` Streamer (`iceoryx2 <-> iceoryx2`, `iceoryx2 <-> LoLa`).
    SafetyStreamer,
    /// Cross-domain Black-Channel (`iceoryx2`/`LoLa` <-> QM Streamer <-> `zenoh`/`mqtt5`).
    CrossDomainBlackChannel,
    /// QM cross-network routing (`zenoh <-> QM Streamer <-> mqtt5`) plus foreign peers.
    QmCrossNet,
    /// Negative refusal probes and L2 RPC / L3 `uSubscription` companion probes.
    RefusalAndCompanion,
}

impl RowCategory {
    /// Stable human-readable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectSafetyShm => "direct-safety-shm",
            Self::SafetyStreamer => "safety-streamer",
            Self::CrossDomainBlackChannel => "cross-domain-black-channel",
            Self::QmCrossNet => "qm-cross-net",
            Self::RefusalAndCompanion => "refusal-and-companion",
        }
    }
}

/// Verification tool backing a matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationTool {
    /// Lean 4 single attested `up-spec-oracle` DRT.
    Oracle,
    /// Stateright bounded protocol model checking.
    Stateright,
    /// Miri borrow and provenance checking.
    Miri,
    /// Loom concurrency interleaving verification.
    Loom,
    /// Kani bounded model checking.
    Kani,
    /// Charon/Aeneas Speed-2 functional verification.
    Aeneas,
    /// 5-ISA bare-metal ELF static scan and QEMU emulation.
    ElfQemu,
}

impl VerificationTool {
    /// Display tag matching the capability board vocabulary.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oracle => "Oracle",
            Self::Stateright => "Stateright",
            Self::Miri => "Miri",
            Self::Loom => "Loom",
            Self::Kani => "Kani",
            Self::Aeneas => "Aeneas",
            Self::ElfQemu => "ELF/QEMU",
        }
    }
}

/// Explicit copy-count or negative-refusal budget enforced by the evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyExpectation {
    /// Strictly zero payload copies permitted (`observed_copies == 0`).
    ZeroCopy,
    /// At most `max_copies` copies permitted (e.g. 1-write bounded slot or 1 opaque SHM copy).
    MaxCopies { max_copies: u32 },
    /// Negative refusal: zero egress bytes and zero copies permitted.
    ZeroEgressBytes,
    /// Negative refusal: zero deliveries permitted.
    ZeroDelivery,
}

impl CopyExpectation {
    /// Short rule label for structured output.
    #[must_use]
    pub const fn rule_kind(self) -> &'static str {
        match self {
            Self::ZeroCopy => "zero_copy",
            Self::MaxCopies { .. } => "max_copies",
            Self::ZeroEgressBytes => "zero_egress_bytes",
            Self::ZeroDelivery => "zero_delivery",
        }
    }
}

/// Typed planted-fault injection hooks required to prevent self-deception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultInjectionKind {
    /// Truncate native extent or mismatch ABI fingerprint/alignment.
    ExtentOrAbiMismatch,
    /// Flip 1 payload or forwarded byte bit inside SHM or Black-Channel transit.
    BitFlip,
    /// Replay duplicate or sequence-0 frame.
    Replay,
    /// Fail serializer after slot reservation to prove abort scrub and sequence advance.
    CodecAbortAfterReserve,
    /// Omit required metadata or supply empty source hint on LoLa.
    MissingMetadataOrSourceHint,
    /// Inject nonzero XCDR2 padding byte or invalid boolean value.
    NonzeroXcdr2Padding,
    /// Mutate shared source memory mid-copy (`SourceAccess` single-read check).
    MidCopySourceMutation,
    /// Substitute wrong E2E Data-ID across Black-Channel or streamer boundary.
    WrongDataId,
    /// Age message past `created + TTL` inside broker/transit without restarting TTL.
    ExpiredTtl,
    /// Inject packed legacy `ue_id` (65538) skew or foreign peer byte divergence.
    PackedUeIdOrPeerDiff,
    /// Disable `checkNative` leg guard so native payload attempts to leak to net.
    DisableNativeLegGuard,
    /// Bypass E2E CRC/Data-ID check or mutate route post-activation / classic on ASIL.
    BypassE2eOrPostActivationRouteMutation,
    /// Corrupt L2 RPC echo tag or cancel mid-fanout without surfacing `Exposure`.
    BadRpcEchoOrMidFanoutCancel,
    /// Supply wildcard source on Streamer setup or stale expired subscription.
    WildcardSourceOrStaleSub,
    /// Drop partial multi-PID fan-out send or skip abort scrub.
    PartialFanoutDropOrSkipAbortScrub,
}

impl FaultInjectionKind {
    /// Stable identifier for board reports and JSON serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExtentOrAbiMismatch => "extent_or_abi_mismatch",
            Self::BitFlip => "bit_flip",
            Self::Replay => "replay",
            Self::CodecAbortAfterReserve => "codec_abort_after_reserve",
            Self::MissingMetadataOrSourceHint => "missing_metadata_or_source_hint",
            Self::NonzeroXcdr2Padding => "nonzero_xcdr2_padding",
            Self::MidCopySourceMutation => "mid_copy_source_mutation",
            Self::WrongDataId => "wrong_data_id",
            Self::ExpiredTtl => "expired_ttl",
            Self::PackedUeIdOrPeerDiff => "packed_ue_id_or_peer_diff",
            Self::DisableNativeLegGuard => "disable_native_leg_guard",
            Self::BypassE2eOrPostActivationRouteMutation => {
                "bypass_e2e_or_post_activation_route_mutation"
            }
            Self::BadRpcEchoOrMidFanoutCancel => "bad_rpc_echo_or_mid_fanout_cancel",
            Self::WildcardSourceOrStaleSub => "wildcard_source_or_stale_sub",
            Self::PartialFanoutDropOrSkipAbortScrub => "partial_fanout_drop_or_skip_abort_scrub",
        }
    }
}

/// Static specification of one matrix row (`M01..M16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRowSpec {
    /// Row identifier (`M01`..`M16`).
    pub id: &'static str,
    /// Matrix category.
    pub category: RowCategory,
    /// Ingress -> Streamer -> Egress path description.
    pub path: &'static str,
    /// Wire format and safety/QM mode.
    pub wire_and_safety_mode: &'static str,
    /// Enforced copy or refusal budget.
    pub copy_expectation: CopyExpectation,
    /// Human-readable zero-copy / copy assertion from `MAT-12`.
    pub copy_assertion_summary: &'static str,
    /// Typed planted-fault hooks that MUST all be injected and rejected before `Pass`.
    pub required_faults: &'static [FaultInjectionKind],
    /// Human-readable planted-fault break-test expectation from `MAT-12`.
    pub planted_fault_summary: &'static str,
    /// Verification tools backing this row.
    pub verification_tools: &'static [VerificationTool],
    /// Honest Day-1 reason this row cannot run yet.
    pub day_one_not_run_reason: &'static str,
}

/// Evidence for a single planted-fault injection check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultCheckEvidence {
    /// Which fault hook was injected.
    pub fault: FaultInjectionKind,
    /// Must be `true` (the system under test rejected/failed the faulted run).
    /// `false` means the fault silently passed and triggers `FalseGreenDetected`.
    pub rejected_fault: bool,
    /// Diagnostic detail captured during the break-test.
    pub detail: String,
}

/// Evidence reported by an executed probe for a matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEvidence {
    /// Whether the positive path check succeeded.
    pub positive_passed: bool,
    /// Positive check diagnostic detail.
    pub positive_detail: String,
    /// Planted-fault break-test observations (must cover `spec.required_faults`).
    pub planted_fault_checks: Vec<FaultCheckEvidence>,
    /// Observed payload copy count across the asserted hop/leg.
    pub observed_copies: u32,
    /// Observed bytes sent on an egress leg (used by negative refusal rows like `M12`).
    pub observed_egress_bytes: usize,
    /// Observed message deliveries (used by negative drop rows like `M13`).
    pub observed_deliveries: u32,
}

/// Raw outcome returned by a `ProbeAdapter` before zero self-deception scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probe did not execute (e.g. backend crate not wired yet). Never becomes `Pass`.
    NotRun { reason: String },
    /// Probe executed and produced concrete positive, fault-break, and copy evidence.
    Executed(ProbeEvidence),
}

/// Concrete reason a row was scored `Fail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    /// Positive execution check failed.
    PositiveCheckFailed { detail: String },
    /// Planted-fault break-test silently passed instead of failing (automatic demotion).
    FalseGreenDetected {
        fault: FaultInjectionKind,
        detail: String,
    },
    /// Observed copy count exceeded the row's copy/zero-copy budget.
    CopyBudgetExceeded { max_allowed: u32, observed: u32 },
    /// One or more required planted-fault hooks were omitted from probe evidence.
    MissingFaultHookCoverage { missing: Vec<FaultInjectionKind> },
    /// Negative refusal row leaked nonzero egress bytes.
    EgressBytesNotZero { observed_bytes: usize },
    /// Negative drop row delivered one or more messages.
    UnexpectedDelivery { delivered_count: u32 },
}

impl fmt::Display for FailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PositiveCheckFailed { detail } => write!(f, "positive check failed: {detail}"),
            Self::FalseGreenDetected { fault, detail } => write!(
                f,
                "FalseGreenDetected: planted fault '{}' was not rejected ({detail})",
                fault.as_str()
            ),
            Self::CopyBudgetExceeded {
                max_allowed,
                observed,
            } => write!(
                f,
                "copy budget exceeded: observed {observed} copies, max allowed {max_allowed}"
            ),
            Self::MissingFaultHookCoverage { missing } => {
                let names: Vec<&str> = missing.iter().map(|m| m.as_str()).collect();
                write!(
                    f,
                    "missing required planted-fault hooks: {}",
                    names.join(", ")
                )
            }
            Self::EgressBytesNotZero { observed_bytes } => write!(
                f,
                "refusal violated: observed {observed_bytes} egress bytes (expected 0)"
            ),
            Self::UnexpectedDelivery { delivered_count } => write!(
                f,
                "negative drop violated: observed {delivered_count} deliveries (expected 0)"
            ),
        }
    }
}

/// Final scored status of a matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowStatus {
    /// Positive check, all required planted-fault break-tests, and copy/refusal budgets passed.
    Pass {
        observed_copies: u32,
        verified_fault_hooks: usize,
    },
    /// Probe failed or was automatically demoted due to `FalseGreenDetected` or budget violation.
    Fail { reason: FailReason },
    /// Probe did not execute.
    NotRun { reason: String },
}

impl RowStatus {
    /// Short uppercase status badge.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Pass { .. } => "PASS",
            Self::Fail { .. } => "FAIL",
            Self::NotRun { .. } => "NOT_RUN",
        }
    }
}

/// Scored evaluation record for a single matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRowResult {
    /// Static row specification.
    pub spec: MatrixRowSpec,
    /// Scored status.
    pub status: RowStatus,
}

/// Aggregate pass/fail/not-run summary across all matrix rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardSummary {
    /// Rows with `RowStatus::Pass`.
    pub pass: usize,
    /// Rows with `RowStatus::Fail`.
    pub fail: usize,
    /// Rows with `RowStatus::NotRun`.
    pub not_run: usize,
    /// Total rows in the matrix (16 for `M01..M16`).
    pub total: usize,
}
