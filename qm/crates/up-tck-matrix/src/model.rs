// SPDX-License-Identifier: Apache-2.0

//! Data model for the `M01..M16` compatibility matrix, per-subcase observed
//! evidence, typed planted-fault hooks, planned vs executed tool tracking, and
//! zero self-deception row statuses.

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

/// Verification tool planned or executed for a matrix row (`ORC-07` / `ORC-10` accurate mapping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerificationTool {
    /// Static offline wire and protocol golden vectors (spec-exported and upstream/OASIS).
    StaticVectors,
    /// Stateright bounded model checking for distributed, replay, retry, and subscription protocols.
    Stateright,
    /// Miri borrow and provenance checking.
    Miri,
    /// Loom concurrency interleaving verification.
    Loom,
    /// Kani bounded model checking.
    Kani,
    /// Charon/Aeneas Speed-2 functional verification of frozen leaf safety kernels.
    Aeneas,
    /// 5-ISA bare-metal ELF static scan and QEMU emulation.
    ElfQemu,
    /// Independent multi-process (`2-Proc`) live execution across OS PID boundaries.
    TwoProc,
}

impl VerificationTool {
    /// Display tag matching the capability board vocabulary.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaticVectors => "StaticVectors",
            Self::Stateright => "Stateright",
            Self::Miri => "Miri",
            Self::Loom => "Loom",
            Self::Kani => "Kani",
            Self::Aeneas => "Aeneas",
            Self::ElfQemu => "ELF-QEMU",
            Self::TwoProc => "2-Proc",
        }
    }
}

/// Explicit copy-count or negative-refusal budget enforced by the evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyExpectation {
    /// Positive delivery row: strictly zero payload copies permitted (`observed_copies == 0`).
    ZeroCopy,
    /// Positive delivery row: exact copy count required (e.g. `M06` 1 opaque copy on `iceoryx2 0.11`).
    ExactCopies { expected_copies: u32 },
    /// Positive delivery row: at most `max_copies` copies permitted.
    MaxCopies { max_copies: u32 },
    /// Negative refusal row: zero egress bytes, zero deliveries, and zero copies permitted.
    ZeroEgressBytes,
    /// Negative refusal row: zero deliveries permitted.
    ZeroDelivery,
}

impl CopyExpectation {
    /// Short rule label for structured output.
    #[must_use]
    pub const fn rule_kind(self) -> &'static str {
        match self {
            Self::ZeroCopy => "zero_copy",
            Self::ExactCopies { .. } => "exact_copies",
            Self::MaxCopies { .. } => "max_copies",
            Self::ZeroEgressBytes => "zero_egress_bytes",
            Self::ZeroDelivery => "zero_delivery",
        }
    }

    /// Returns `true` when this expectation belongs to a positive delivery path.
    #[must_use]
    pub const fn requires_positive_delivery(self) -> bool {
        matches!(
            self,
            Self::ZeroCopy | Self::ExactCopies { .. } | Self::MaxCopies { .. }
        )
    }
}

/// Explicit refusal/error cause observed on negative subcases and planted-fault runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusalCause {
    /// Truncated native extent or mismatched ABI fingerprint/alignment.
    ExtentOrAbiMismatch,
    /// E2E CRC-64 or payload integrity failure (`DATA_LOSS`).
    InvalidE2eIntegrity,
    /// Duplicate or sequence-0 replay violation (`ALREADY_EXISTS`).
    ReplayViolation,
    /// Wrong E2E Data-ID across a Black-Channel or Streamer boundary.
    WrongDataId,
    /// Codec abort after slot reservation with volatile scrub and sequence advance.
    CodecAbortScrubbed,
    /// Missing required metadata on LoLa.
    MissingMetadata,
    /// Empty source hint on LoLa.
    EmptySourceHint,
    /// Nonzero XCDR2 padding byte rejected fail-closed.
    NonzeroXcdr2Padding,
    /// Invalid XCDR2 boolean value rejected fail-closed.
    InvalidXcdr2Bool,
    /// Shared source memory mutation detected without rereading source bytes.
    SourceMutationDetected,
    /// Frame aged past `created + TTL` dropped without TTL restart.
    ExpiredTtl,
    /// Legacy packed `ue_id` (65538) skew detected.
    PackedUeIdSkew,
    /// Foreign peer wire byte divergence detected.
    ForeignPeerByteDiff,
    /// Native payload refused on a byte/network leg (`Cause.native`, zero egress).
    NativeToNetDisallowed,
    /// Classic/QM setup or post-activation route mutation refused on an ASIL boundary.
    AsilSetupOrRouteMisuse,
    /// L2 RPC echo tag mismatch detected.
    BadRpcEchoTag,
    /// Mid-fanout L2 RPC cancellation surfaced explicit `Exposure`.
    MidFanoutCancelExposed,
    /// Wildcard source rejected during Streamer setup.
    WildcardSourceDisallowed,
    /// Stale or expired L3 subscription rejected.
    StaleSubscription,
    /// Partial multi-PID fan-out drop caught by custody verifier.
    PartialFanoutDropDetected,
    /// Missing abort scrub caught by custody verifier.
    MissingAbortScrubDetected,
}

impl RefusalCause {
    /// Stable identifier for structured reports and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExtentOrAbiMismatch => "extent_or_abi_mismatch",
            Self::InvalidE2eIntegrity => "invalid_e2e_integrity",
            Self::ReplayViolation => "replay_violation",
            Self::WrongDataId => "wrong_data_id",
            Self::CodecAbortScrubbed => "codec_abort_scrubbed",
            Self::MissingMetadata => "missing_metadata",
            Self::EmptySourceHint => "empty_source_hint",
            Self::NonzeroXcdr2Padding => "nonzero_xcdr2_padding",
            Self::InvalidXcdr2Bool => "invalid_xcdr2_bool",
            Self::SourceMutationDetected => "source_mutation_detected",
            Self::ExpiredTtl => "expired_ttl",
            Self::PackedUeIdSkew => "packed_ue_id_skew",
            Self::ForeignPeerByteDiff => "foreign_peer_byte_diff",
            Self::NativeToNetDisallowed => "native_to_net_disallowed",
            Self::AsilSetupOrRouteMisuse => "asil_setup_or_route_misuse",
            Self::BadRpcEchoTag => "bad_rpc_echo_tag",
            Self::MidFanoutCancelExposed => "mid_fanout_cancel_exposed",
            Self::WildcardSourceDisallowed => "wildcard_source_disallowed",
            Self::StaleSubscription => "stale_subscription",
            Self::PartialFanoutDropDetected => "partial_fanout_drop_detected",
            Self::MissingAbortScrubDetected => "missing_abort_scrub_detected",
        }
    }
}

/// Typed planted-fault injection hooks required to prevent self-deception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultInjectionKind {
    /// Truncate native extent or mismatch ABI fingerprint/alignment.
    ExtentOrAbiMismatch,
    /// Flip 1 payload or forwarded byte bit inside SHM or Black-Channel transit.
    BitFlip,
    /// Replay duplicate or sequence-0 frame.
    Replay,
    /// Fail serializer after slot reservation to prove abort scrub and sequence advance.
    CodecAbortAfterReserve,
    /// Omit required metadata on LoLa.
    MissingMetadata,
    /// Supply empty source hint on LoLa.
    EmptySourceHint,
    /// Inject nonzero XCDR2 padding byte.
    NonzeroXcdr2Padding,
    /// Inject invalid XCDR2 boolean value.
    InvalidXcdr2Bool,
    /// Mutate shared source memory mid-copy (`SourceAccess` single-read check).
    MidCopySourceMutation,
    /// Substitute wrong E2E Data-ID across Black-Channel or streamer boundary.
    WrongDataId,
    /// Age message past `created + TTL` inside broker/transit without restarting TTL.
    ExpiredTtl,
    /// Inject packed legacy `ue_id` (65538) skew.
    PackedUeIdSkew,
    /// Inject foreign Python/C++ peer wire byte divergence.
    ForeignPeerByteDiff,
    /// Disable `checkNative` leg guard so native payload attempts to leak to net.
    DisableNativeLegGuard,
    /// Bypass E2E CRC/Data-ID verification guard.
    BypassE2eGuard,
    /// Attempt post-activation route mutation or classic setup on ASIL boundary.
    PostActivationRouteMutation,
    /// Corrupt L2 RPC echo tag.
    BadRpcEchoTag,
    /// Cancel mid-fanout without surfacing `Exposure`.
    MidFanoutCancelUnexposed,
    /// Supply wildcard source on Streamer setup.
    WildcardSourceOnStreamerSetup,
    /// Deliver through stale/expired L3 subscription.
    StaleSubscriptionDelivery,
    /// Drop one subscriber during multi-PID fan-out.
    PartialFanoutDrop,
    /// Skip volatile abort scrub after failed reservation.
    SkipAbortScrub,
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
            Self::MissingMetadata => "missing_metadata",
            Self::EmptySourceHint => "empty_source_hint",
            Self::NonzeroXcdr2Padding => "nonzero_xcdr2_padding",
            Self::InvalidXcdr2Bool => "invalid_xcdr2_bool",
            Self::MidCopySourceMutation => "mid_copy_source_mutation",
            Self::WrongDataId => "wrong_data_id",
            Self::ExpiredTtl => "expired_ttl",
            Self::PackedUeIdSkew => "packed_ue_id_skew",
            Self::ForeignPeerByteDiff => "foreign_peer_byte_diff",
            Self::DisableNativeLegGuard => "disable_native_leg_guard",
            Self::BypassE2eGuard => "bypass_e2e_guard",
            Self::PostActivationRouteMutation => "post_activation_route_mutation",
            Self::BadRpcEchoTag => "bad_rpc_echo_tag",
            Self::MidFanoutCancelUnexposed => "mid_fanout_cancel_unexposed",
            Self::WildcardSourceOnStreamerSetup => "wildcard_source_on_streamer_setup",
            Self::StaleSubscriptionDelivery => "stale_subscription_delivery",
            Self::PartialFanoutDrop => "partial_fanout_drop",
            Self::SkipAbortScrub => "skip_abort_scrub",
        }
    }
}

/// Egress byte enforcement rule for a planted-fault break-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultEgressRule {
    /// Faulted run must emit strictly 0 egress bytes and 0 deliveries.
    MustBeZeroEgress,
    /// Faulted run may traverse an untrusted hop, but must deliver 0 messages.
    MustBeZeroDelivery,
}

/// Declarative requirement for a single planted-fault break-test on a matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredFaultSpec {
    /// Typed fault hook injected during the break-test.
    pub fault: FaultInjectionKind,
    /// Explicit refusal or verifier rejection cause required to be observed.
    pub expected_refusal_cause: RefusalCause,
    /// Zero-egress vs zero-delivery invariant during the faulted run.
    pub egress_rule: FaultEgressRule,
}

/// Egress-byte requirement on a negative refusal subcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalEgressRule {
    /// Refusal must emit strictly 0 egress bytes and 0 copies.
    ZeroEgressBytes,
    /// Refusal must deliver 0 messages to receivers.
    ZeroDeliveryOnly,
}

/// Replay-window state requirement on a negative refusal subcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayWindowRule {
    /// Subcase does not require a replay-window state snapshot.
    NotRequired,
    /// Subcase must provide a before/after replay-window snapshot proving no mutation.
    MustRemainIntact,
}

/// Required behavior for a single named subcase within a matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubcaseKind {
    /// Positive delivery subcase requiring exact recipient count, byte-for-byte
    /// payload equality against the transmitted reference bytes, and copy budget.
    PositiveDelivery {
        /// Number of distinct independent subscribers expected per sent frame.
        expected_recipients: u32,
        /// Copy budget enforced on this subcase.
        copy_expectation: CopyExpectation,
    },
    /// Negative refusal subcase requiring explicit refusal cause, zero deliveries,
    /// optional zero egress bytes, and optional unchanged replay window state.
    NegativeRefusal {
        /// Expected refusal cause.
        expected_cause: RefusalCause,
        /// Whether zero egress bytes and zero copies must be observed.
        egress_rule: RefusalEgressRule,
        /// Whether replay window state must be observed intact before/after.
        replay_rule: ReplayWindowRule,
    },
}

/// Static specification of one required subcase inside a matrix row so combined
/// rows (`M03`, `M04`, `M05`, `M07`, `M11`, `M12`, `M13`, `M14`, `M15`) cannot
/// pass by exercising only one mode or route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubcaseSpec {
    /// Unique subcase identifier within the row.
    pub id: &'static str,
    /// Expected delivery or refusal semantics.
    pub kind: SubcaseKind,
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
    /// Primary copy or refusal budget rendered on the board.
    pub copy_expectation: CopyExpectation,
    /// Human-readable zero-copy / copy assertion from `MAT-12`.
    pub copy_assertion_summary: &'static str,
    /// Required distinct subcases that must ALL be observed before `Pass`.
    pub required_subcases: &'static [SubcaseSpec],
    /// Required planted-fault checks that must ALL be observed before `Pass`.
    pub required_faults: &'static [RequiredFaultSpec],
    /// Human-readable planted-fault break-test expectation from `MAT-12`.
    pub planted_fault_summary: &'static str,
    /// Planned verification tools intended for this row (never reported as executed evidence).
    pub planned_tools: &'static [VerificationTool],
    /// Honest Day-1 reason this row cannot run yet.
    pub day_one_not_run_reason: &'static str,
}

/// One receiver-side delivery observation for a positive subcase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryObservation {
    /// Distinct receiver or subscriber identifier (must be non-empty).
    pub recipient_id: String,
    /// Exact payload bytes observed at the receiver.
    pub observed_payload_bytes: Vec<u8>,
}

/// Before/after replay-window snapshot proving an invalid frame did not advance
/// or corrupt replay state (`M13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindowSnapshot {
    /// High-water sequence number before the rejected input.
    pub before_high_water: u64,
    /// High-water sequence number after the rejected input.
    pub after_high_water: u64,
    /// Replay window bitmap before the rejected input.
    pub before_bitmap: u64,
    /// Replay window bitmap after the rejected input.
    pub after_bitmap: u64,
}

/// Raw observed evidence for one named subcase (no self-reported pass boolean).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubcaseObservation {
    /// Subcase identifier matching [`SubcaseSpec::id`].
    pub subcase_id: String,
    /// Number of input frames sent (`>= 1`).
    pub observed_sent: u32,
    /// Reference payload bytes sent on positive subcases (compared byte-for-byte against deliveries).
    pub expected_payload_bytes: Vec<u8>,
    /// Concrete receiver-side deliveries observed.
    pub deliveries: Vec<DeliveryObservation>,
    /// Observed payload copy count across the asserted hop/leg.
    pub observed_copies: u32,
    /// Raw egress bytes observed on the protected leg (enforced `== 0` on zero-egress refusals).
    pub observed_egress_bytes: usize,
    /// Explicit refusal cause observed on negative refusal subcases.
    pub observed_refusal_cause: Option<RefusalCause>,
    /// Before/after replay window snapshot when required by the subcase.
    pub replay_window: Option<ReplayWindowSnapshot>,
}

/// Raw observed evidence for a single planted-fault injection check.
///
/// Contains zero self-reported pass/fail booleans; the evaluator derives
/// acceptance or `FalseGreenDetected` directly from observed injection counts,
/// delivery/egress counts, and explicit refusal causes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultCheckEvidence {
    /// Which fault hook was injected.
    pub fault: FaultInjectionKind,
    /// Number of faulted events/frames injected (`>= 1`).
    pub injected_events: u32,
    /// Messages erroneously delivered during the faulted run (must be `0`).
    pub observed_deliveries: u32,
    /// Raw egress bytes observed on the protected leg during the faulted run.
    pub observed_egress_bytes: usize,
    /// Explicit refusal or verifier rejection cause actually observed.
    pub observed_refusal_cause: Option<RefusalCause>,
    /// Diagnostic detail captured during the break-test.
    pub detail: String,
}

/// Raw observed evidence reported by an executed probe for a matrix row.
///
/// Contains zero self-reported pass/fail booleans (`positive_passed` and
/// `rejected_fault` are intentionally absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeEvidence {
    /// Observed per-subcase evidence covering every entry in `spec.required_subcases`.
    pub subcases: Vec<SubcaseObservation>,
    /// Observed planted-fault break-test evidence covering every entry in `spec.required_faults`.
    pub planted_fault_checks: Vec<FaultCheckEvidence>,
    /// Verification tools that actually executed during this probe run.
    pub executed_tools: Vec<VerificationTool>,
}

/// Raw outcome returned by a `ProbeAdapter` before zero self-deception scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probe did not execute (e.g. backend crate not wired yet). Never becomes `Pass`.
    NotRun { reason: String },
    /// Probe executed and produced concrete observed evidence.
    Executed(ProbeEvidence),
}

/// Concrete reason a row was scored `Fail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    /// Duplicate subcase record submitted for the same subcase ID.
    DuplicateSubcaseRecord { subcase_id: String },
    /// Unrecognized subcase ID submitted that is not in the row specification.
    UnexpectedSubcaseRecord { subcase_id: String },
    /// One or more required subcases were omitted from probe evidence.
    MissingSubcaseCoverage { missing: Vec<String> },
    /// Executed subcase sent zero input frames.
    ZeroSentAttempted { subcase_id: String },
    /// Positive delivery subcase observed zero deliveries.
    ZeroDeliveriesOnPositiveRow { subcase_id: String },
    /// Delivery observation had an empty recipient identifier.
    EmptyRecipientId { subcase_id: String },
    /// Same recipient received more deliveries than sent frames (duplicate delivery).
    DuplicateRecipientDelivery {
        subcase_id: String,
        recipient_id: String,
        expected_per_recipient: u32,
        observed_for_recipient: u32,
    },
    /// Multi-subscriber fan-out row delivered to fewer distinct recipients or total deliveries than required.
    IncompleteFanout {
        subcase_id: String,
        expected_recipients: u32,
        observed_distinct_recipients: usize,
        expected_deliveries: u32,
        observed_deliveries: u32,
    },
    /// Positive delivery subcase did not satisfy `observed_deliveries == observed_sent * expected_recipients`.
    DeliveryCountMismatch {
        subcase_id: String,
        sent: u32,
        expected_deliveries: u32,
        delivered: u32,
    },
    /// Positive delivery subcase had empty expected or observed payload bytes.
    ZeroBytesOnPositiveRow { subcase_id: String },
    /// Receiver observed payload bytes that did not match the transmitted reference bytes.
    PayloadMismatch {
        subcase_id: String,
        recipient_id: String,
        expected_len: usize,
        observed_len: usize,
    },
    /// Negative refusal subcase did not record any refusal cause.
    MissingRefusalCause {
        subcase_id: String,
        expected_cause: RefusalCause,
    },
    /// Negative refusal subcase recorded a different refusal cause than required.
    RefusalCauseMismatch {
        subcase_id: String,
        expected_cause: RefusalCause,
        observed_cause: RefusalCause,
    },
    /// Negative refusal subcase omitted replay window snapshot or mutated replay state.
    ReplayStateMutatedOrUnobserved { subcase_id: String },
    /// Probe reported duplicate planted-fault records for the same fault hook.
    DuplicateFaultHookRecord { fault: FaultInjectionKind },
    /// Probe reported an unexpected fault hook not declared on this row.
    UnexpectedFaultHookRecord { fault: FaultInjectionKind },
    /// Planted-fault break-test was not rejected with the required observed refusal/zero-delivery evidence.
    FalseGreenDetected {
        fault: FaultInjectionKind,
        detail: String,
    },
    /// Observed copy count exceeded the subcase's copy/zero-copy budget.
    CopyBudgetExceeded {
        subcase_id: String,
        max_allowed: u32,
        observed: u32,
    },
    /// Observed copy count did not match an exact-copy requirement (e.g. `M06` with 0 copies).
    CopyCountMismatch {
        subcase_id: String,
        expected: u32,
        observed: u32,
    },
    /// One or more required planted-fault hooks were omitted from probe evidence.
    MissingFaultHookCoverage { missing: Vec<FaultInjectionKind> },
    /// Negative refusal subcase leaked nonzero egress bytes.
    EgressBytesNotZero {
        subcase_id: String,
        observed_bytes: usize,
    },
    /// Negative drop/refusal subcase delivered one or more messages.
    UnexpectedDelivery {
        subcase_id: String,
        delivered_count: u32,
    },
}

impl fmt::Display for FailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateSubcaseRecord { subcase_id } => {
                write!(f, "duplicate subcase record for '{subcase_id}'")
            }
            Self::UnexpectedSubcaseRecord { subcase_id } => {
                write!(f, "unexpected subcase record '{subcase_id}'")
            }
            Self::MissingSubcaseCoverage { missing } => {
                write!(f, "missing required subcases: {}", missing.join(", "))
            }
            Self::ZeroSentAttempted { subcase_id } => write!(
                f,
                "subcase '{subcase_id}' sent 0 frames: observed_sent must be >= 1"
            ),
            Self::ZeroDeliveriesOnPositiveRow { subcase_id } => write!(
                f,
                "positive subcase '{subcase_id}' observed 0 deliveries (expected >= 1 verified delivery)"
            ),
            Self::EmptyRecipientId { subcase_id } => {
                write!(f, "subcase '{subcase_id}' reported an empty recipient_id")
            }
            Self::DuplicateRecipientDelivery {
                subcase_id,
                recipient_id,
                expected_per_recipient,
                observed_for_recipient,
            } => write!(
                f,
                "subcase '{subcase_id}' delivered {observed_for_recipient} times to duplicate recipient '{recipient_id}' (expected {expected_per_recipient})"
            ),
            Self::IncompleteFanout {
                subcase_id,
                expected_recipients,
                observed_distinct_recipients,
                expected_deliveries,
                observed_deliveries,
            } => write!(
                f,
                "incomplete fan-out in '{subcase_id}': observed {observed_distinct_recipients}/{expected_recipients} distinct recipients and {observed_deliveries}/{expected_deliveries} deliveries"
            ),
            Self::DeliveryCountMismatch {
                subcase_id,
                sent,
                expected_deliveries,
                delivered,
            } => write!(
                f,
                "delivery conservation mismatch in '{subcase_id}': sent={sent}, expected_deliveries={expected_deliveries}, delivered={delivered}"
            ),
            Self::ZeroBytesOnPositiveRow { subcase_id } => write!(
                f,
                "positive subcase '{subcase_id}' observed 0 payload bytes (expected > 0 bytes)"
            ),
            Self::PayloadMismatch {
                subcase_id,
                recipient_id,
                expected_len,
                observed_len,
            } => write!(
                f,
                "payload mismatch in '{subcase_id}' for recipient '{recipient_id}': expected {expected_len} exact bytes, observed {observed_len} bytes"
            ),
            Self::MissingRefusalCause {
                subcase_id,
                expected_cause,
            } => write!(
                f,
                "negative subcase '{subcase_id}' missing observed refusal cause (expected '{}')",
                expected_cause.as_str()
            ),
            Self::RefusalCauseMismatch {
                subcase_id,
                expected_cause,
                observed_cause,
            } => write!(
                f,
                "negative subcase '{subcase_id}' refusal cause mismatch: expected '{}', observed '{}'",
                expected_cause.as_str(),
                observed_cause.as_str()
            ),
            Self::ReplayStateMutatedOrUnobserved { subcase_id } => write!(
                f,
                "negative subcase '{subcase_id}' failed replay-window integrity check (missing or mutated replay state)"
            ),
            Self::DuplicateFaultHookRecord { fault } => write!(
                f,
                "duplicate planted-fault record for hook '{}'",
                fault.as_str()
            ),
            Self::UnexpectedFaultHookRecord { fault } => write!(
                f,
                "unexpected planted-fault record for hook '{}'",
                fault.as_str()
            ),
            Self::FalseGreenDetected { fault, detail } => write!(
                f,
                "FalseGreenDetected: planted fault '{}' was not rejected ({detail})",
                fault.as_str()
            ),
            Self::CopyBudgetExceeded {
                subcase_id,
                max_allowed,
                observed,
            } => write!(
                f,
                "copy budget exceeded in '{subcase_id}': observed {observed} copies, max allowed {max_allowed}"
            ),
            Self::CopyCountMismatch {
                subcase_id,
                expected,
                observed,
            } => write!(
                f,
                "copy count mismatch in '{subcase_id}': observed {observed} copies, expected exactly {expected}"
            ),
            Self::MissingFaultHookCoverage { missing } => {
                let names: Vec<&str> = missing.iter().map(|m| m.as_str()).collect();
                write!(
                    f,
                    "missing required planted-fault hooks: {}",
                    names.join(", ")
                )
            }
            Self::EgressBytesNotZero {
                subcase_id,
                observed_bytes,
            } => write!(
                f,
                "refusal violated in '{subcase_id}': observed {observed_bytes} egress bytes (expected 0)"
            ),
            Self::UnexpectedDelivery {
                subcase_id,
                delivered_count,
            } => write!(
                f,
                "negative drop violated in '{subcase_id}': observed {delivered_count} deliveries (expected 0)"
            ),
        }
    }
}

/// Final scored status of a matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowStatus {
    /// All required subcases, delivery/fan-out conservation, payload equality,
    /// refusal causes, replay invariants, planted-fault break-tests, and copy
    /// budgets passed.
    Pass {
        verified_subcases: usize,
        max_observed_copies: u32,
        total_observed_deliveries: u32,
        total_observed_bytes: usize,
        verified_fault_hooks: usize,
        executed_tools: Vec<VerificationTool>,
    },
    /// Probe failed or was automatically demoted due to `FalseGreenDetected` or budget violation.
    Fail {
        reason: FailReason,
        executed_tools: Vec<VerificationTool>,
    },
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

    /// Tools that actually executed for this row (empty for `NotRun`).
    #[must_use]
    pub fn executed_tools(&self) -> &[VerificationTool] {
        match self {
            Self::Pass { executed_tools, .. } | Self::Fail { executed_tools, .. } => executed_tools,
            Self::NotRun { .. } => &[],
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
