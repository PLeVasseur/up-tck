// SPDX-License-Identifier: Apache-2.0

//! Data model for the `M01..M16` compatibility matrix, shipping SDK capability
//! conformance, per-subcase observed evidence and API-level / `GlobalAlloc`
//! instrumentation, typed planted-fault hooks (including post-abort SHM slot
//! readback and trait-path refusal), planned vs executed tool tracking, split
//! `Compatibility` / `Capability Conformance` / `Verification` statuses, and
//! fail-closed scoring.

use std::fmt;

use serde::{Deserialize, Serialize};
use up_core::frame::LoanAccessClass;
use up_wire_e2e::{FrameKind, ReplayRefusal};

use crate::instrumentation::PointerIdentityObservation;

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

/// High-level compatibility matrix row category.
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

/// Verification tool planned or executed for a matrix row.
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
    /// Charon/Aeneas functional verification of frozen leaf safety kernels.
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

/// Explicit per-hop API-level pass and allocator expectation enforced by the
/// evaluator from real wrapper and `GlobalAlloc` instrumentation.
///
/// Measures API-level passes (`Tx::slot_mut`, `Rx::payload`,
/// `Rx::copy_payload_into`), pointer identity on `Held` loans, and Rust
/// `GlobalAlloc` calls — never hardware `memcpy` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiPassExpectation {
    /// Positive delivery row: `Held` zero-copy read borrow (`rx_copy_payload_into_calls == 0`,
    /// `rx_payload_borrow_calls == expected_deliveries`, verified `Held` pointer identity,
    /// `0` hot-window allocs).
    ZeroCopyHeld,
    /// Positive delivery row: single serialized write into bounded `Tx` slot (`tx_slot_mut_calls == 1`),
    /// `Held` zero-copy read borrow (`rx_copy_payload_into_calls == 0`, `rx_payload_borrow_calls == 1`,
    /// verified `Held` pointer identity, `0` hot-window allocs).
    SingleWriteBoundedSlot,
    /// Positive delivery 2-hop safety streamer row: hop 0 (`SourceAccess` ingress)
    /// executes exactly `expected_copy_out_calls` `Rx::copy_payload_into` with `0`
    /// `Rx::payload` borrows, and hop 1 (`Held` egress) executes `0`
    /// `Rx::copy_payload_into` with verified `Held` pointer identity (`0` hot allocs).
    SourceAccessToHeld { expected_copy_out_calls: u32 },
    /// Positive delivery row: at most `max_copy_out_calls` API-level copy-out passes per hop
    /// (with verified pointer identity whenever `Rx::payload` is borrowed on a `Held` hop).
    MaxCopyOut { max_copy_out_calls: u32 },
    /// Negative refusal row: zero egress bytes, zero deliveries, and zero API-level copy-out passes.
    ZeroEgressBytes,
    /// Negative refusal row: zero deliveries permitted.
    ZeroDelivery,
}

impl ApiPassExpectation {
    /// Short rule label for structured output.
    #[must_use]
    pub const fn rule_kind(self) -> &'static str {
        match self {
            Self::ZeroCopyHeld => "zero_copy_held_ptr_identity",
            Self::SingleWriteBoundedSlot => "single_write_bounded_slot_held",
            Self::SourceAccessToHeld { .. } => "source_access_copy_out_to_held",
            Self::MaxCopyOut { .. } => "max_api_copy_out",
            Self::ZeroEgressBytes => "zero_egress_bytes",
            Self::ZeroDelivery => "zero_delivery",
        }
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
    /// Shipping SDK trait path refused while inherent port methods remained callable.
    TraitPathRefused,
    /// Missing required metadata on LoLa.
    MissingMetadata,
    /// Empty source hint on LoLa.
    EmptySourceHint,
    /// Nonzero XCDR2 padding byte rejected fail-closed.
    NonzeroXcdr2Padding,
    /// Invalid XCDR2 boolean value rejected fail-closed.
    InvalidXcdr2Bool,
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
    /// Mutated Zenoh key expression or key-vs-attributes mismatch rejected fail-closed.
    KeyMismatch,
    /// Raw metadata carrying unknown/unmapped wire fields rejected by exact round-trip check.
    MetadataRejected,
    /// SHM ingress release failure/withholding stopped fail-closed before Classic exposure.
    IngressReleaseWithheld,
    /// Send cancelled prior to Classic exposure (`Exposure::NotExposed` -> `Cancelled`, slot recovered).
    CancelledBeforeExposure,
    /// Send cancelled after Classic exposure (`Exposure::Uncertain` -> `AckLost`/`Unknown`, zero retry, slot recovered).
    UncertainAfterExposure,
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
            Self::TraitPathRefused => "trait_path_refused",
            Self::MissingMetadata => "missing_metadata",
            Self::EmptySourceHint => "empty_source_hint",
            Self::NonzeroXcdr2Padding => "nonzero_xcdr2_padding",
            Self::InvalidXcdr2Bool => "invalid_xcdr2_bool",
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
            Self::KeyMismatch => "key_mismatch",
            Self::MetadataRejected => "metadata_rejected",
            Self::IngressReleaseWithheld => "ingress_release_withheld",
            Self::CancelledBeforeExposure => "cancelled_before_exposure",
            Self::UncertainAfterExposure => "uncertain_after_exposure",
        }
    }
}

/// Typed planted-fault injection hooks required by the matrix evaluator.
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
    /// Refuse SDK trait data-plane call while inherent methods on the port still succeed.
    TraitPathRefusal,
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
    /// Mutate Zenoh key expression relative to encoded `UAttributes` on Black Channel.
    KeyMutation,
    /// Inject unknown Protobuf field into raw SHM metadata bytes across QM streamer boundary.
    UnknownMetadata,
    /// Fail/withhold SHM ingress lease release before Classic dispatch.
    WithheldRelease,
    /// Cancel SHM-to-Classic send before Classic exposure (`Exposure::NotExposed`).
    CancelBeforeExposure,
    /// Cancel SHM-to-Classic send after Classic exposure (`Exposure::Uncertain`).
    CancelAfterExposure,
    /// Attempt forced Classic fallback on a binding declaring a native loan representation.
    ForcedClassicFallbackOnLoan,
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
            Self::TraitPathRefusal => "trait_path_refusal",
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
            Self::KeyMutation => "key_mutation",
            Self::UnknownMetadata => "unknown_metadata",
            Self::WithheldRelease => "withheld_release",
            Self::CancelBeforeExposure => "cancel_before_exposure",
            Self::CancelAfterExposure => "cancel_after_exposure",
            Self::ForcedClassicFallbackOnLoan => "forced_classic_fallback_on_loan",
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
    /// Refusal must emit strictly 0 egress bytes and 0 API copy-out passes.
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

/// Catalog-mandated payload protection mode for a positive delivery subcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubcaseProtection {
    /// Unprotected plain payload (`NoEnvelope`, 0 bytes envelope overhead, no E2E Data-ID).
    Plain,
    /// E2E Profile 1 Topic protected payload (`FrameKind::Topic` header, private-use encoding, derived Data-ID).
    E2eProfile1,
}

impl SubcaseProtection {
    /// Stable snake-case label matching declarative scenario JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::E2eProfile1 => "e2e_profile1",
        }
    }

    /// Exact wire framing overhead in bytes added by the envelope for this protection mode.
    #[must_use]
    pub const fn envelope_overhead_bytes(self) -> usize {
        match self {
            Self::Plain => 0,
            Self::E2eProfile1 => FrameKind::Topic.header_size(),
        }
    }
}

/// Exact shipping `up_core::{Tx, Rx}` trait operation where a data-plane path
/// failed or refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraitOp {
    /// `Tx::reserve`.
    Reserve,
    /// `Tx::slot_mut`.
    SlotMut,
    /// `Tx::commit`.
    Commit,
    /// `Tx::abort`.
    Abort,
    /// `Rx::prepare_rx`.
    PrepareRx,
    /// `Rx::drain_profile` (pre-poll).
    DrainProfile,
    /// `Rx::drain_mark` (pre-poll).
    DrainMark,
    /// `Rx::poll`.
    Poll,
    /// `Rx::meta` (post-poll).
    Meta,
    /// `Rx::metadata_bytes` (post-poll).
    MetadataBytes,
    /// `Rx::lease_evidence` (post-poll).
    LeaseEvidence,
    /// `Rx::payload` (post-poll).
    Payload,
    /// `Rx::copy_payload_into` (post-poll).
    CopyPayloadInto,
    /// `Rx::release` (post-poll).
    Release,
    /// `Rx::retire_rx` (post-poll).
    RetireRx,
}

impl TraitOp {
    /// Stable diagnostic label for the trait operation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reserve => "Tx::reserve",
            Self::SlotMut => "Tx::slot_mut",
            Self::Commit => "Tx::commit",
            Self::Abort => "Tx::abort",
            Self::PrepareRx => "Rx::prepare_rx",
            Self::DrainProfile => "Rx::drain_profile",
            Self::DrainMark => "Rx::drain_mark",
            Self::Poll => "Rx::poll",
            Self::Meta => "Rx::meta",
            Self::MetadataBytes => "Rx::metadata_bytes",
            Self::LeaseEvidence => "Rx::lease_evidence",
            Self::Payload => "Rx::payload",
            Self::CopyPayloadInto => "Rx::copy_payload_into",
            Self::Release => "Rx::release",
            Self::RetireRx => "Rx::retire_rx",
        }
    }
}

/// Typed outcome observed on the generic `up_core::Rx` hot path during
/// `FaultInjectionKind::TraitPathRefusal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraitRefusalOutcome {
    /// Armed `Rx::poll` returned `Err(status)` directly.
    PollReturnedError,
    /// `Rx::poll` returned `Ok(None)` (empty poll, not an injected poll refusal).
    PollReturnedEmpty,
    /// An `Rx` trait call failed before `Rx::poll` was invoked.
    PrePollError,
    /// An `Rx` trait call failed or returned empty data after `Rx::poll` succeeded.
    PostPollError,
    /// The receive path unexpectedly succeeded and delivered a frame.
    UnexpectedDelivery,
}

impl TraitRefusalOutcome {
    /// Stable diagnostic label for the refusal outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PollReturnedError => "poll_returned_error",
            Self::PollReturnedEmpty => "poll_returned_empty",
            Self::PrePollError => "pre_poll_error",
            Self::PostPollError => "post_poll_error",
            Self::UnexpectedDelivery => "unexpected_delivery",
        }
    }
}

/// Required behavior for a single named subcase within a matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubcaseKind {
    /// Positive delivery subcase requiring exact recipient count, catalog-bound
    /// protection mode and wire encoding/Data-ID, byte-for-byte payload
    /// equality against the transmitted reference bytes, real per-hop
    /// trait-path and API-level/allocator instrumentation, and optional
    /// Black-Channel frame equality.
    PositiveDelivery {
        /// Catalog-mandated payload protection mode (`Plain` vs `E2eProfile1`).
        protection: SubcaseProtection,
        /// Exact catalog-mandated wire encoding ID when fixed by the row wire contract.
        expected_encoding_id: Option<u16>,
        /// Exact outer SHM wire frame length when fixed by a native layout (including
        /// any interior padding excluded from covered-span payload bytes), or `None`
        /// when wire length equals `expected_payload_bytes.len() + envelope_overhead_bytes()`.
        expected_wire_extent: Option<usize>,
        /// Number of distinct independent subscribers expected per sent frame.
        expected_recipients: u32,
        /// Per-hop API-level pass and pointer-identity expectation enforced on this subcase.
        api_pass_expectation: ApiPassExpectation,
        /// Exact number of transport/SHM hops that must be instrumented in `hop_instrumentation`.
        required_hops: usize,
        /// Whether Black-Channel boundary frame equality (`first_shm_egress_bytes == last_shm_ingress_bytes`) is required.
        require_black_channel_frame_match: bool,
    },
    /// Negative refusal subcase requiring explicit refusal cause, zero deliveries,
    /// optional zero egress bytes, and optional unchanged replay window state.
    NegativeRefusal {
        /// Expected refusal cause.
        expected_cause: RefusalCause,
        /// Whether zero egress bytes and zero API copy-out passes must be observed.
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
    /// Primary API-level pass or refusal budget rendered on the board.
    pub api_pass_expectation: ApiPassExpectation,
    /// Human-readable API-level pass / allocation assertion for the matrix board.
    pub api_pass_summary: &'static str,
    /// Required distinct subcases that must ALL be observed before `Pass`.
    pub required_subcases: &'static [SubcaseSpec],
    /// Required planted-fault checks that must ALL be observed before `Pass`.
    pub required_faults: &'static [RequiredFaultSpec],
    /// Human-readable planted-fault break-test expectation for the matrix board.
    pub planted_fault_summary: &'static str,
    /// Planned verification tools intended for this row (never reported as executed evidence).
    pub planned_tools: &'static [VerificationTool],
    /// Reason this row is reported as `NOT_RUN` when unwired.
    pub unwired_not_run_reason: &'static str,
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
/// or corrupt replay state (`M02`, `M13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Observed shipping SDK trait-path execution, Rust `GlobalAlloc` counts, and
/// API-level pass counts recorded on one transport/SHM hop.
///
/// Replaces probe-declared copy counts with direct wrapper and allocator
/// instrumentation. All counts reflect API-level trait calls and Rust global
/// allocator invocations, never raw hardware `memcpy` measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopInstrumentation {
    /// Non-empty unique hop identifier within the subcase.
    pub hop_id: String,
    /// Configured `TransportOrigin` of the sender port (must be non-zero).
    pub sender_origin: u32,
    /// Configured `TransportOrigin` of the receiver port (must be non-zero and distinct).
    pub receiver_origin: u32,
    /// Observed successful `up_core::Tx::prepare_tx` calls.
    pub tx_prepare_calls: u32,
    /// Observed successful `up_core::Tx::reserve` calls.
    pub tx_reserve_calls: u32,
    /// Observed successful `up_core::Tx::slot_mut` calls.
    pub tx_slot_mut_calls: u32,
    /// Observed successful `up_core::Tx::commit` calls.
    pub tx_commit_calls: u32,
    /// Observed successful `up_core::Tx::abort` calls.
    pub tx_abort_calls: u32,
    /// Observed successful `up_core::Rx::prepare_rx` calls.
    pub rx_prepare_calls: u32,
    /// Observed `up_core::Rx::poll` calls returning `Ok(Some(RxLease))`.
    pub rx_poll_hits: u32,
    /// Observed successful `up_core::Rx::payload` zero-copy borrow calls.
    pub rx_payload_borrow_calls: u32,
    /// Observed successful `up_core::Rx::copy_payload_into` API copy-out calls.
    pub rx_copy_payload_into_calls: u32,
    /// Observed successful `up_core::Rx::lease_evidence` calls returning `LoanAccessClass::Held`.
    pub rx_held_evidence_calls: u32,
    /// Observed successful `up_core::Rx::lease_evidence` calls returning `LoanAccessClass::SourceAccess`.
    pub rx_source_access_evidence_calls: u32,
    /// Observed successful `up_core::Rx::release` calls.
    pub rx_release_calls: u32,
    /// Rust `GlobalAlloc` calls observed strictly inside the connected `Tx` hot window.
    pub tx_hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls observed strictly inside the connected `Rx` hot window.
    pub rx_hot_alloc_calls: usize,
    /// Cold connection-warmup `GlobalAlloc` calls on the sender (reported, not asserted).
    pub tx_cold_alloc_calls: usize,
    /// Cold connection-warmup `GlobalAlloc` calls on the receiver (reported, not asserted).
    pub rx_cold_alloc_calls: usize,
    /// Raw pointer-identity observation on `Held` loans (`Rx::payload` vs `Rx::lease_evidence`).
    pub held_pointer_identity: Option<PointerIdentityObservation>,
}

/// Observed protected frame bytes and outer `UAttributes` metadata captured at
/// the first SHM egress and the last SHM ingress across a cross-domain
/// Black-Channel path (`M08..M10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackChannelFrameEvidence {
    /// Observed protected frame bytes leaving the first safety SHM leg.
    pub first_shm_egress_bytes: Vec<u8>,
    /// Observed protected frame bytes entering the last safety SHM leg.
    pub last_shm_ingress_bytes: Vec<u8>,
    /// Observed outer `UAttributes` metadata bytes leaving the first safety SHM leg.
    pub first_outer_metadata_bytes: Vec<u8>,
    /// Observed outer `UAttributes` metadata bytes entering the last safety SHM leg.
    pub last_outer_metadata_bytes: Vec<u8>,
}

/// Observed post-abort SHM slot readback and sender counter progression for
/// `FaultInjectionKind::CodecAbortAfterReserve` (`M03`, aligned with `v0` SHM
/// sender-local counter on Plain and E2E counter on Protected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortScrubEvidence {
    /// Observed bytes read back from the aborted slot (must be non-empty and all zero).
    pub slot_bytes_readback: Vec<u8>,
    /// Sender counter observed immediately before the aborted send attempt.
    pub sender_counter_before: u64,
    /// Sender counter observed immediately after abort (must equal `sender_counter_before + 1`).
    pub sender_counter_after: u64,
}

/// Observed evidence for `FaultInjectionKind::TraitPathRefusal`, proving that
/// inherent readiness probes on the live shipping transport succeeded while the
/// armed `up_core::Rx::poll` call returned the injected non-OK status with zero
/// deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraitPathRefusalEvidence {
    /// Count of successful inherent readiness checks (`update_connections` /
    /// `has_samples`) confirming the live shipping port had a real frame ready (`>= 1`).
    pub inherent_ready_probes: u32,
    /// Exact `up_core::Rx` trait operation that returned the error.
    pub failed_op: TraitOp,
    /// Typed outcome distinguishing an armed `Rx::poll` error from empty poll,
    /// pre-poll error, post-poll error, or unexpected delivery.
    pub outcome: TraitRefusalOutcome,
    /// Number of `Rx::poll` calls actually invoked (`>= 1` required).
    pub poll_calls: u32,
    /// Number of `Rx::poll` calls returning `Ok(Some(_))` (must be `0`).
    pub poll_hits: u32,
    /// Configured non-OK raw `UStatusCode` injected on `Rx::poll` (`!= 0`).
    pub expected_refusal_status_code: i32,
    /// Non-OK raw `UStatusCode` actually returned by the failing call (`!= 0`).
    pub refused_status_code: i32,
    /// Ingress [`LoanAccessClass`] requested at `Rx::prepare_rx` (checked when
    /// `Rx::poll` refuses before any lease is yielded).
    pub requested_ingress_access_class: Option<LoanAccessClass>,
}

/// Observed pre-fault E2E Profile 1 wire frame and outer `UAttributes`
/// metadata proving that the baseline frame entering a Black-Channel fault
/// check was genuinely E2E-verifiable before the single intended fault took
/// effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreFaultE2eFrameEvidence {
    /// Expected E2E Profile 1 `DataId` derived from the configured Publish route.
    pub expected_data_id: u32,
    /// Expected 48-bit E2E Profile 1 sender sequence counter (`>= 1`).
    pub expected_sender_counter: u64,
    /// Expected plaintext inner payload bytes sealed inside the pre-fault frame.
    pub expected_payload_bytes: Vec<u8>,
    /// Pre-fault E2E Profile 1 Topic wire frame bytes (`header + payload`).
    pub frame_bytes: Vec<u8>,
    /// Pre-fault outer `UAttributes` metadata bytes committed by the sender.
    pub outer_metadata_bytes: Vec<u8>,
}

/// Observed Zenoh key-vs-attributes discrepancy evidence for
/// `FaultInjectionKind::KeyMutation` (`M08`), proving the metadata bytes decode
/// cleanly, equal their canonical re-encoding, and match all non-key fields
/// (including actual wire QoS priority verified independently of the sender's
/// self-report by a differential key-only witness receiver) while differing
/// strictly in the Zenoh key expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMutationEvidence {
    /// Zenoh key expression actually published on the wire.
    pub published_key_expr: String,
    /// Canonical Zenoh key expression derived from the decoded `UAttributes`.
    pub expected_key_expr: String,
    /// Priority published on the outer Zenoh frame.
    pub published_priority: i32,
    /// Serialized `UAttributes` metadata bytes observed on the wire.
    pub published_metadata_bytes: Vec<u8>,
    /// Count of malformed samples dropped by the receiving Zenoh transport (`>= 1`).
    pub malformed_dropped: u64,
    /// Wire Zenoh QoS priority independently corroborated by the key-only
    /// differential witness receiver (`Some(priority)` only when the same wire
    /// sample passed all non-key Zenoh admission checks, including
    /// `sample.priority() == raw_priority_to_zenoh(attrs.priority())`).
    pub observed_wire_priority: Option<i32>,
    /// Deliveries observed by the key-only differential witness (`1` required).
    pub key_only_witness_delivered: u64,
    /// Malformed drops observed by the key-only differential witness (`0` required).
    pub key_only_witness_malformed_dropped: u64,
}

/// Observed before/after wire frame evidence for `FaultInjectionKind::BitFlip`
/// across a transit hop, proving that the pre-flip frame passes
/// `E2eProfile1::verify_serialized` matching the expected `DataId`, sender
/// sequence counter, and plaintext payload bytes, and that the post-flip frame
/// has identical length, differs by an exact 1-bit XOR at a CRC-covered
/// payload offset, carries unchanged canonical outer metadata, and fails
/// `E2eProfile1::verify_serialized` with `E2eError::Corrupt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitFlipEvidence {
    /// Expected E2E Profile 1 `DataId` derived from the configured Publish route.
    pub expected_data_id: u32,
    /// Expected 48-bit E2E Profile 1 sender sequence counter (`>= 1`).
    pub expected_sender_counter: u64,
    /// Expected plaintext inner payload bytes sealed inside the pre-flip frame.
    pub expected_payload_bytes: Vec<u8>,
    /// Source wire frame bytes committed before transit corruption.
    pub source_frame_bytes: Vec<u8>,
    /// Corrupted wire frame bytes observed after transit corruption.
    pub corrupted_frame_bytes: Vec<u8>,
    /// Expected byte offset of the single flipped bit (within CRC-covered payload).
    pub expected_flip_offset: usize,
    /// Source outer `UAttributes` metadata bytes before transit.
    pub source_outer_metadata_bytes: Vec<u8>,
    /// Outer `UAttributes` metadata bytes observed after transit.
    pub observed_outer_metadata_bytes: Vec<u8>,
}

/// Observed settlement and slot-recovery evidence for `CancelBeforeExposure`
/// and `CancelAfterExposure` fault checks (`M08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelRecoveryEvidence {
    /// Observed post-cancel `SendFuture` exposure witness (`false` =
    /// `Exposure::NotExposed`, `true` = `Exposure::Uncertain`).
    pub uncertain_exposure: bool,
    /// Number of Classic send attempts executed for the cancelled frame (`1`, zero retry).
    pub cancelled_frame_attempts: u32,
    /// Number of inner transport handoffs executed for the cancelled frame
    /// (`0` for `CancelBeforeExposure`, `1` for `CancelAfterExposure`).
    pub cancelled_frame_handoffs: u32,
    /// Number of cancelled-frame observations on the final safety receiver
    /// (`0` for `CancelBeforeExposure`, `1` for `CancelAfterExposure`).
    pub first_frame_receiver_observations: u32,
    /// Honest aggregate kernel `ForwardError::Failed` loss count (`1`).
    /// (`UStreamerKernel::losses` groups all `Failed { .. }` statuses into one bucket.)
    pub aggregate_failed_loss_count: u64,
    /// Whether kernel slots (`occupied`, `awaiting_release`, `has_internal_fault`)
    /// were all cleanly zero after cancellation and follow-up delivery.
    pub kernel_slots_clean: bool,
    /// Number of subsequent follow-up frames delivered cleanly end-to-end (`1`).
    pub followup_deliveries: u32,
    /// Observed frame-1 Black-Channel wire bytes and outer `UAttributes`
    /// metadata (required `Some(...)` matching `pre_fault_e2e` when frame 1 is
    /// expected on the wire in `CancelAfterExposure`; required `None` for
    /// `CancelBeforeExposure`).
    pub first_frame_evidence: Option<BlackChannelFrameEvidence>,
}

/// Observed before/after `/dev/shm` source-frame evidence for
/// `FaultInjectionKind::MidCopySourceMutation` (`M06`), proving that the
/// committed source frame passed `E2eProfile1::verify_spans` against the
/// expected `DataId`, sender counter, and covered payload spans before
/// mutation, that the post-mutation source bytes differ by an exact 1-bit XOR
/// at the intended covered offset and match the receiver-observed frame, and
/// that the post-mutation bytes fail `E2eProfile1::verify_spans` with
/// `E2eError::Corrupt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MidCopySourceMutationEvidence {
    /// Expected E2E Profile 1 `DataId` derived from the configured Publish route.
    pub expected_data_id: u32,
    /// Expected 48-bit E2E Profile 1 sender sequence counter (`>= 1`).
    pub expected_sender_counter: u64,
    /// Expected concatenated covered-span payload bytes (`NATIVE_COVERED_BYTES_LEN`).
    pub expected_covered_payload_bytes: Vec<u8>,
    /// Pre-mutation committed source wire frame bytes (`NATIVE_PROTECTED_OUTER_LEN`).
    pub pre_mutation_frame_bytes: Vec<u8>,
    /// Post-mutation source wire frame bytes read back from `/dev/shm` after mutation.
    pub post_mutation_frame_bytes: Vec<u8>,
    /// Wire frame bytes observed at the final receiver (`== post_mutation_frame_bytes`).
    pub observed_receiver_frame_bytes: Vec<u8>,
    /// Expected byte offset of the single flipped bit (`NATIVE_COVERED_FLIP_WIRE_OFFSET`).
    pub expected_flip_offset: usize,
    /// Committed canonical outer `UAttributes` metadata bytes before mutation.
    pub source_outer_metadata_bytes: Vec<u8>,
    /// Outer `UAttributes` metadata bytes observed at the final receiver.
    pub observed_outer_metadata_bytes: Vec<u8>,
}

/// Observed per-frame delivery, per-hop API-level / `GlobalAlloc` /
/// pointer-identity instrumentation, and optional Black-Channel wire and outer
/// `UAttributes` metadata evidence for one transmitted frame inside a
/// multi-frame positive subcase (`M09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameObservation {
    /// Reference plaintext payload bytes transmitted for this frame.
    pub expected_payload_bytes: Vec<u8>,
    /// Concrete receiver-side deliveries observed for this frame.
    pub deliveries: Vec<DeliveryObservation>,
    /// Observed per-hop instrumentation strictly for this frame (`required_hops` entries).
    pub hop_instrumentation: Vec<HopInstrumentation>,
    /// Observed Black-Channel egress/ingress frame and outer metadata bytes for this frame.
    pub black_channel_frames: Option<BlackChannelFrameEvidence>,
}

/// Point-in-time snapshot of a receiver `ReplayWindow`'s join floor,
/// high-water mark, and 64-bit arrival mask (`M09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayWindowState {
    /// Counter at which this epoch was joined (`ReplayWindow::floor()`).
    pub floor: u64,
    /// Highest delivered counter in this epoch (`ReplayWindow::high()`).
    pub high_water: u64,
    /// 64-bit arrival mask (`ReplayWindow::seen_mask()`).
    pub seen_mask: u64,
}

/// Specific `up_wire_e2e::ReplayRefusal` cause observed when the persistent
/// safety receiver's `ReplayWindow` refuses a frame (`M09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedReplayRefusal {
    /// Counter strictly below the epoch join floor.
    BelowFloor,
    /// Counter at least 64 positions behind the high-water mark.
    OutOfWindow,
    /// Counter already marked as seen in the window.
    Duplicate,
    /// Unseen in-window topic counter marked without delivery.
    LateTopic,
    /// Ineligible or incomplete restart run.
    Stale,
    /// Strict retirement refusal.
    Retired,
    /// Strict older-incarnation refusal.
    Older,
    /// Sender slot lock contended.
    Contended,
}

impl ObservedReplayRefusal {
    /// Converts a shipping `up_wire_e2e::ReplayRefusal` without collapsing variants.
    #[must_use]
    pub const fn from_replay_refusal(refusal: ReplayRefusal) -> Self {
        match refusal {
            ReplayRefusal::BelowFloor => Self::BelowFloor,
            ReplayRefusal::OutOfWindow => Self::OutOfWindow,
            ReplayRefusal::Duplicate => Self::Duplicate,
            ReplayRefusal::LateTopic => Self::LateTopic,
            ReplayRefusal::Stale => Self::Stale,
            ReplayRefusal::Retired => Self::Retired,
            ReplayRefusal::Older => Self::Older,
            ReplayRefusal::Contended => Self::Contended,
        }
    }

    /// Stable diagnostic tag for the observed replay refusal cause.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BelowFloor => "below_floor",
            Self::OutOfWindow => "out_of_window",
            Self::Duplicate => "duplicate",
            Self::LateTopic => "late_topic",
            Self::Stale => "stale",
            Self::Retired => "retired",
            Self::Older => "older",
            Self::Contended => "contended",
        }
    }
}

/// Observed end-to-end wire bytes, canonical outer `UAttributes` metadata,
/// freshness timestamps, and per-hop instrumentation for one transmitted frame
/// inside a cross-restart Black-Channel fault exchange (`M09` seed, injected
/// fault frame, or valid recovery follow-up).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultFrameExchangeEvidence {
    /// Expected 48-bit E2E Profile 1 sender sequence counter (`>= 1`).
    pub expected_sender_counter: u64,
    /// Expected plaintext inner payload bytes sealed inside the frame.
    pub expected_payload_bytes: Vec<u8>,
    /// Wire bytes and canonical outer metadata observed at first SHM egress and last SHM ingress.
    pub black_channel_frames: BlackChannelFrameEvidence,
    /// UUIDv7 creation timestamp (ms) of the frame.
    pub frame_created_ms: u64,
    /// TTL (ms) declared on the frame.
    pub frame_ttl_ms: u32,
    /// Wall-clock timestamp (ms) when the persistent safety receiver judged the frame.
    pub receiver_judged_at_ms: u64,
    /// Per-hop instrumentation strictly for this single frame (`required_hops` entries).
    pub hop_instrumentation: Vec<HopInstrumentation>,
}

/// Observed QM streamer worker restart and persistent safety-receiver replay
/// window progression evidence across a Black-Channel restart (`M09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmRestartEvidence {
    /// Persistent safety-receiver OS PID that stays live across QM restart.
    pub persistent_receiver_pid: u32,
    /// Persistent safety-sender OS PID that stays live across QM restart.
    pub persistent_sender_pid: u32,
    /// Pre-restart `qm-streamer-ingress` worker OS PID.
    pub pre_restart_ingress_pid: u32,
    /// Pre-restart `qm-streamer-egress` worker OS PID.
    pub pre_restart_egress_pid: u32,
    /// Replacement post-restart `qm-streamer-ingress` worker OS PID (`!= pre_restart_ingress_pid`).
    pub post_restart_ingress_pid: u32,
    /// Replacement post-restart `qm-streamer-egress` worker OS PID (`!= pre_restart_egress_pid`).
    pub post_restart_egress_pid: u32,
    /// Whether both pre-restart QM streamer workers retired and exited with status 0 before replacement spawn.
    pub pre_restart_workers_exited_cleanly: bool,
    /// Persistent receiver `ReplayWindow::floor()` after pre-restart admission.
    pub pre_restart_window_floor: u64,
    /// Persistent receiver `ReplayWindow::high()` after pre-restart admission.
    pub pre_restart_window_high: u64,
    /// Persistent receiver `ReplayWindow::seen_mask()` after pre-restart admission.
    pub pre_restart_window_bitmap: u64,
    /// Persistent receiver `ReplayWindow::floor()` after post-restart judgment (must equal `pre_restart_window_floor`).
    pub post_restart_window_floor: u64,
    /// Persistent receiver `ReplayWindow::high()` after post-restart judgment.
    pub post_restart_window_high: u64,
    /// Persistent receiver `ReplayWindow::seen_mask()` after post-restart judgment.
    pub post_restart_window_bitmap: u64,
}

/// Observed post-restart `Replay` fault evidence across a restarted QM
/// Black-Channel chain (`M09`), proving the pre-restart seed frame, replayed
/// frame, and valid follow-up frame all preserved wire bytes, canonical outer
/// metadata, per-frame per-hop copy/alloc/custody budgets, and exact
/// `ReplayWindow` continuity (`floor`, `high_water`, `seen_mask`) across
/// distinct restarted QM worker PIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRestartEvidence {
    /// Verified QM restart PID and persistent seed/post-refusal window evidence.
    pub qm_restart: QmRestartEvidence,
    /// Complete pre-restart seed frame observed at both endpoints with per-hop instrumentation.
    pub seed_frame: FaultFrameExchangeEvidence,
    /// Persistent receiver `ReplayWindow` state immediately before judging the replayed frame.
    pub pre_judgment_window: ReplayWindowState,
    /// Specific `ReplayRefusal` returned by the persistent receiver (must be `Duplicate`).
    pub observed_replay_refusal: ObservedReplayRefusal,
    /// Complete post-restart replayed frame observed at both endpoints with per-hop instrumentation.
    pub replay_frame: FaultFrameExchangeEvidence,
    /// Whether a subsequent valid follow-up frame advanced the seeded replay window after replay refusal.
    pub followup_valid_admitted: bool,
    /// Complete post-restart valid follow-up frame observed at both endpoints with per-hop instrumentation.
    pub followup_frame: FaultFrameExchangeEvidence,
    /// Persistent receiver `ReplayWindow` state immediately after admitting the valid follow-up frame.
    pub followup_after_window: ReplayWindowState,
}

/// Observed `WrongDataId` fault evidence (`M09`), proving a frame validly sealed
/// under an unexpected `DataId` (with exact expected incarnation, valid
/// CRC-64/XZ, valid extent, advancing counter, unexpired TTL, and canonical
/// outer `UAttributes` naming the legitimate route) was refused solely as
/// `WrongDataId` with zero deliveries, per-frame per-hop copy/alloc/custody
/// compliance, and an unchanged seeded replay window, followed by clean
/// admission of a valid frame at the same sequence counter preserving the
/// original join floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrongDataIdEvidence {
    /// Verified QM restart PID and persistent seed/post-refusal window evidence when executed across QM restart.
    pub qm_restart: Option<QmRestartEvidence>,
    /// Legitimate E2E Profile 1 `DataId` derived from the configured Publish route.
    pub expected_data_id: u32,
    /// Distinct wrong E2E Profile 1 `DataId` used to seal the faulted frame (`!= expected_data_id`).
    pub wrong_data_id: u32,
    /// Complete pre-restart seed frame observed at both endpoints with per-hop instrumentation.
    pub seed_frame: FaultFrameExchangeEvidence,
    /// Persistent receiver `ReplayWindow` state immediately before judging the wrong-Data-ID frame.
    pub pre_judgment_window: ReplayWindowState,
    /// Complete post-restart wrong-Data-ID frame observed at both endpoints with per-hop instrumentation.
    pub wrong_id_frame: FaultFrameExchangeEvidence,
    /// Whether a subsequent valid follow-up frame carrying `expected_data_id` at the same counter was admitted.
    pub followup_valid_admitted: bool,
    /// Complete post-restart valid follow-up frame observed at both endpoints with per-hop instrumentation.
    pub followup_frame: FaultFrameExchangeEvidence,
    /// Persistent receiver `ReplayWindow` state immediately after admitting the valid follow-up frame.
    pub followup_after_window: ReplayWindowState,
}

/// Raw observed evidence and API-level / `GlobalAlloc` instrumentation for one
/// named subcase (no self-reported pass boolean).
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
    /// Observed trait-path, API-level pass, pointer-identity, and allocator
    /// instrumentation per transport/SHM hop (used on single-frame subcases).
    pub hop_instrumentation: Vec<HopInstrumentation>,
    /// Per-frame observed deliveries, per-hop instrumentation, and Black-Channel
    /// frame evidence required whenever `observed_sent > 1` so copy-out budgets
    /// and custody counts are scored strictly per frame and per hop.
    pub frame_observations: Vec<FrameObservation>,
    /// Observed QM worker restart and persistent replay-window progression evidence (`M09`).
    pub qm_restart: Option<QmRestartEvidence>,
    /// Raw egress bytes observed on the protected leg (enforced `== 0` on zero-egress refusals).
    pub observed_egress_bytes: usize,
    /// Observed wire `payloadEncodingId` admitted at the receiver on positive subcases.
    pub observed_encoding_id: Option<u16>,
    /// Expected E2E Profile 1 `DataId` derived from the configured route (`Some` for E2E, `None` for plain).
    pub expected_data_id: Option<u32>,
    /// Observed E2E Profile 1 `DataId` admitted at the receiver (`Some` for E2E, `None` for plain).
    pub observed_data_id: Option<u32>,
    /// Explicit refusal cause observed on negative refusal subcases.
    pub observed_refusal_cause: Option<RefusalCause>,
    /// Before/after replay window snapshot when required by the subcase.
    pub replay_window: Option<ReplayWindowSnapshot>,
    /// Observed Black-Channel egress/ingress frames when required (`M08..M10`).
    pub black_channel_frames: Option<BlackChannelFrameEvidence>,
}

/// Raw observed evidence for a single planted-fault injection check.
///
/// Contains zero self-reported pass/fail booleans; the evaluator derives
/// acceptance or `FalseGreenDetected` directly from observed injection counts,
/// delivery/egress counts, explicit refusal causes, post-abort slot readback,
/// and trait-path refusal evidence.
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
    /// Required for `FaultInjectionKind::CodecAbortAfterReserve`: post-abort
    /// slot byte readback and sender counter progression.
    pub abort_scrub: Option<AbortScrubEvidence>,
    /// Required for `FaultInjectionKind::TraitPathRefusal`: proof that inherent
    /// port readiness worked while the SDK trait call refused.
    pub trait_path_refusal: Option<TraitPathRefusalEvidence>,
    /// Required for `FaultInjectionKind::Replay` (and `M09` `WrongDataId`):
    /// before/after replay-window snapshot proving the rejected frame did not
    /// mutate replay state.
    pub replay_window: Option<ReplayWindowSnapshot>,
    /// Required for `M09` cross-restart `FaultInjectionKind::Replay`: verified
    /// QM restart PIDs, unexpired TTL proof, wire/metadata preservation, and
    /// post-refusal follow-up proof.
    pub replay_restart: Option<ReplayRestartEvidence>,
    /// Required for `M09` `FaultInjectionKind::WrongDataId`: validly sealed
    /// wrong-Data-ID frame verification, unexpired TTL proof, unchanged seeded
    /// replay window, and follow-up admission proof.
    pub wrong_data_id: Option<WrongDataIdEvidence>,
    /// Required for `FaultInjectionKind::CancelBeforeExposure` and
    /// `FaultInjectionKind::CancelAfterExposure`: settlement and slot-recovery evidence.
    pub cancel_recovery: Option<CancelRecoveryEvidence>,
    /// Required for `FaultInjectionKind::KeyMutation`: exact published vs expected
    /// Zenoh key expression and decodable consistent metadata evidence.
    pub key_mutation: Option<KeyMutationEvidence>,
    /// Required for Black-Channel `FaultInjectionKind::BitFlip`: exact pre-flip
    /// E2E Profile 1 verification, post-flip length/1-bit XOR/CRC-failure
    /// verification, and unchanged canonical outer metadata evidence.
    pub bit_flip: Option<BitFlipEvidence>,
    /// Required for non-`BitFlip` Black-Channel faults (`M08`, `M09` `Replay`):
    /// pre-fault E2E Profile 1 frame and outer metadata evidence proving the
    /// baseline frame was valid before the single intended fault took effect.
    pub pre_fault_e2e: Option<PreFaultE2eFrameEvidence>,
    /// Required for `FaultInjectionKind::MidCopySourceMutation` (`M06`): pre-
    /// and post-mutation `/dev/shm` source-frame verification evidence.
    pub mid_copy_source_mutation: Option<MidCopySourceMutationEvidence>,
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

/// Raw outcome returned by a `ProbeAdapter` before fail-closed scoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probe did not execute (e.g. backend crate not wired yet). Never becomes `Pass`.
    NotRun { reason: String },
    /// Declarative scenario failed schema or catalog contract validation before execution.
    InvalidScenario { detail: String },
    /// Probe executed and produced concrete observed evidence.
    Executed(ProbeEvidence),
}

/// Concrete reason a row was scored `Fail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    /// Declarative scenario failed schema or catalog contract validation before execution.
    InvalidScenario { detail: String },
    /// Observed wire encoding or E2E Data-ID violated the catalog protection contract.
    ProtectionContractMismatch { subcase_id: String, detail: String },
    /// Probe reported an empty `executed_tools` list on an executed row.
    EmptyExecutedTools,
    /// Probe reported the same verification tool more than once in `executed_tools`.
    DuplicateExecutedTool { tool: VerificationTool },
    /// Probe reported a verification tool not listed in `spec.planned_tools`.
    UnexpectedExecutedTool { tool: VerificationTool },
    /// Probe omitted a mandatory verification tool (such as `TwoProc`) planned for this row.
    MissingRequiredTool { tool: VerificationTool },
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
    /// Positive delivery subcase reported contradictory non-empty refusal evidence.
    UnexpectedRefusalOnPositiveRow {
        subcase_id: String,
        observed_cause: RefusalCause,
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
    /// Probe did not instrument the exact number of transport/SHM hops required by the subcase.
    HopInstrumentationCountMismatch {
        subcase_id: String,
        expected_hops: usize,
        observed_hops: usize,
    },
    /// Probe reported an empty or whitespace-only hop identifier.
    EmptyHopId { subcase_id: String },
    /// Probe reported the same `hop_id` more than once within one subcase.
    DuplicateHopId { subcase_id: String, hop_id: String },
    /// Sender and receiver `TransportOrigin` values were zero or not pairwise distinct.
    DuplicateOrInvalidOrigin {
        subcase_id: String,
        hop_id: String,
        sender_origin: u32,
        receiver_origin: u32,
    },
    /// Hop did not prove end-to-end execution through the shipping `up_core::{Tx, Rx}` trait path.
    UnverifiedTraitPath {
        subcase_id: String,
        hop_id: String,
        detail: String,
    },
    /// Connected steady-state `Tx` or `Rx` hot window performed one or more Rust `GlobalAlloc` calls.
    HotWindowAllocationDetected {
        subcase_id: String,
        hop_id: String,
        tx_hot_alloc_calls: usize,
        rx_hot_alloc_calls: usize,
    },
    /// `Held` receive loan failed pointer-identity check against `LeaseEvidence.payload_base`.
    HeldPointerIdentityMismatch {
        subcase_id: String,
        hop_id: String,
        detail: String,
    },
    /// Observed runtime `LeaseEvidence::access_class` disagreed with the hop's expected loan class.
    LoanAccessClassMismatch {
        subcase_id: String,
        hop_id: String,
        detail: String,
    },
    /// Measured API-level pass count exceeded the subcase's budget.
    ApiPassBudgetExceeded {
        subcase_id: String,
        hop_id: String,
        detail: String,
    },
    /// Measured API-level pass count did not match an exact requirement.
    ApiPassCountMismatch {
        subcase_id: String,
        hop_id: String,
        detail: String,
    },
    /// Cross-domain Black-Channel subcase omitted frame bytes, supplied empty bytes,
    /// or observed divergence between first SHM egress and last SHM ingress frames.
    BlackChannelFrameMissingOrMismatch { subcase_id: String, detail: String },
    /// One or more required planted-fault hooks were omitted from probe evidence.
    MissingFaultHookCoverage { missing: Vec<FaultInjectionKind> },
    /// Negative refusal subcase leaked nonzero egress bytes.
    EgressBytesNotZero {
        subcase_id: String,
        observed_bytes: usize,
    },
    /// Multi-frame subcase omitted per-frame observations or reported a frame count
    /// disagreeing with `observed_sent`.
    PerFrameObservationMismatch {
        subcase_id: String,
        expected_frames: u32,
        observed_frames: usize,
    },
    /// QM worker restart subcase violated distinct pre/post worker PIDs, clean
    /// pre-restart worker exit, persistent safety receiver identity, or replay-window
    /// survival across restart (`M09`).
    QmRestartInvariantViolated { subcase_id: String, detail: String },
    /// Negative drop/refusal subcase delivered one or more messages.
    UnexpectedDelivery {
        subcase_id: String,
        delivered_count: u32,
    },
}

impl FailReason {
    /// Returns `true` when this failure marks a rejected or malformed
    /// `executed_tools` list (empty, duplicate, unexpected, or missing a
    /// required tool), so invalid tool lists are never credited as coverage.
    #[must_use]
    pub const fn is_invalid_executed_tools(&self) -> bool {
        matches!(
            self,
            Self::InvalidScenario { .. }
                | Self::EmptyExecutedTools
                | Self::DuplicateExecutedTool { .. }
                | Self::UnexpectedExecutedTool { .. }
                | Self::MissingRequiredTool { .. }
        )
    }
}

impl fmt::Display for FailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScenario { detail } => {
                write!(f, "invalid scenario contract: {detail}")
            }
            Self::ProtectionContractMismatch { subcase_id, detail } => write!(
                f,
                "protection contract mismatch in '{subcase_id}': {detail}"
            ),
            Self::EmptyExecutedTools => {
                write!(f, "executed_tools must be non-empty on an executed row")
            }
            Self::DuplicateExecutedTool { tool } => write!(
                f,
                "duplicate verification tool '{}' in executed_tools",
                tool.as_str()
            ),
            Self::UnexpectedExecutedTool { tool } => write!(
                f,
                "unexpected verification tool '{}' not listed in planned_tools",
                tool.as_str()
            ),
            Self::MissingRequiredTool { tool } => write!(
                f,
                "missing required verification tool '{}' in executed_tools",
                tool.as_str()
            ),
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
            Self::UnexpectedRefusalOnPositiveRow {
                subcase_id,
                observed_cause,
            } => write!(
                f,
                "positive subcase '{subcase_id}' reported contradictory refusal cause '{}'",
                observed_cause.as_str()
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
            Self::HopInstrumentationCountMismatch {
                subcase_id,
                expected_hops,
                observed_hops,
            } => write!(
                f,
                "instrumented hop count mismatch in '{subcase_id}': expected {expected_hops} hop(s), observed {observed_hops}"
            ),
            Self::EmptyHopId { subcase_id } => {
                write!(f, "subcase '{subcase_id}' reported an empty hop_id")
            }
            Self::DuplicateHopId { subcase_id, hop_id } => {
                write!(f, "duplicate hop_id '{hop_id}' in '{subcase_id}'")
            }
            Self::DuplicateOrInvalidOrigin {
                subcase_id,
                hop_id,
                sender_origin,
                receiver_origin,
            } => write!(
                f,
                "invalid or duplicate TransportOrigin in '{subcase_id}' hop '{hop_id}': sender_origin={sender_origin}, receiver_origin={receiver_origin}"
            ),
            Self::UnverifiedTraitPath {
                subcase_id,
                hop_id,
                detail,
            } => write!(
                f,
                "unverified shipping SDK trait path in '{subcase_id}' hop '{hop_id}': {detail}"
            ),
            Self::HotWindowAllocationDetected {
                subcase_id,
                hop_id,
                tx_hot_alloc_calls,
                rx_hot_alloc_calls,
            } => write!(
                f,
                "hot-window Rust GlobalAlloc calls detected in '{subcase_id}' hop '{hop_id}': tx_hot_alloc_calls={tx_hot_alloc_calls}, rx_hot_alloc_calls={rx_hot_alloc_calls} (expected 0)"
            ),
            Self::HeldPointerIdentityMismatch {
                subcase_id,
                hop_id,
                detail,
            } => write!(
                f,
                "Held pointer identity check failed in '{subcase_id}' hop '{hop_id}': {detail}"
            ),
            Self::LoanAccessClassMismatch {
                subcase_id,
                hop_id,
                detail,
            } => write!(
                f,
                "LoanAccessClass check failed in '{subcase_id}' hop '{hop_id}': {detail}"
            ),
            Self::ApiPassBudgetExceeded {
                subcase_id,
                hop_id,
                detail,
            } => write!(
                f,
                "API-level pass budget exceeded in '{subcase_id}' hop '{hop_id}': {detail}"
            ),
            Self::ApiPassCountMismatch {
                subcase_id,
                hop_id,
                detail,
            } => write!(
                f,
                "API-level pass count mismatch in '{subcase_id}' hop '{hop_id}': {detail}"
            ),
            Self::BlackChannelFrameMissingOrMismatch { subcase_id, detail } => write!(
                f,
                "Black-Channel frame check failed in '{subcase_id}': {detail}"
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
            Self::PerFrameObservationMismatch {
                subcase_id,
                expected_frames,
                observed_frames,
            } => write!(
                f,
                "per-frame observation count mismatch in '{subcase_id}': expected {expected_frames} frame record(s), observed {observed_frames}"
            ),
            Self::QmRestartInvariantViolated { subcase_id, detail } => write!(
                f,
                "QM restart invariant violated in '{subcase_id}': {detail}"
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

/// Evaluator-derived verification coverage status computed strictly from
/// `executed_tools` vs `spec.planned_tools` (separate from compatibility
/// [`RowStatus`] and [`CapabilityConformanceStatus`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationStatus {
    /// Every tool in `spec.planned_tools` is present in `executed_tools`.
    Complete,
    /// `executed_tools` is non-empty and missing one or more `spec.planned_tools`.
    Partial,
    /// `executed_tools` is empty or failed tool-list validation (always used on
    /// `RowStatus::NotRun`; also on `RowStatus::Fail` when no valid tools ran).
    NotRun,
}

impl VerificationStatus {
    /// Short uppercase verification status badge.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
            Self::NotRun => "NOT_RUN",
        }
    }
}

/// Conformance status for one advertised SDK capability row, rendered
/// separately from matrix compatibility and verification coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityConformanceStatus {
    /// Shipping implementor compiles in the trait spine and passed live execution.
    Pass,
    /// Shipping implementor failed live execution.
    Fail,
    /// Shipping implementor compiles in the trait spine, but no live scenario ran.
    NotRun,
    /// Zero shipping middleware implementors exist for this capability.
    NotImplemented,
}

impl CapabilityConformanceStatus {
    /// Stable uppercase status badge.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotRun => "NOT_RUN",
            Self::NotImplemented => "NOT_IMPLEMENTED",
        }
    }
}

/// One row in the separated Capability Conformance table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityConformanceRow {
    /// Capability row identifier (`C01..C08`).
    pub id: &'static str,
    /// Human-readable capability name.
    pub capability: &'static str,
    /// Shipping SDK trait contract.
    pub contract: &'static str,
    /// Concrete shipping implementors bound in the trait spine (or `"none"`).
    pub implementors: &'static str,
    /// Conformance status (`PASS` / `FAIL` / `NOT_RUN` / `NOT_IMPLEMENTED`).
    pub status: CapabilityConformanceStatus,
    /// Honest plain-prose detail.
    pub detail: String,
}

/// Aggregate capability conformance totals across all capability rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilitySummary {
    /// Capabilities passing compile-time trait spine and live execution.
    pub pass: usize,
    /// Capabilities failing live execution.
    pub fail: usize,
    /// Capabilities with shipping implementors whose live scenario did not run.
    pub not_run: usize,
    /// Capabilities with zero shipping middleware implementors (`NOT_IMPLEMENTED`).
    pub not_implemented: usize,
    /// Total advertised capability rows.
    pub total: usize,
}

/// Final scored compatibility status of a matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowStatus {
    /// All required executed-tool guards, subcases, delivery/fan-out
    /// conservation, payload equality, refusal causes, replay invariants,
    /// Black-Channel frame checks, planted-fault break-tests (including
    /// post-abort slot scrub readback and trait-path refusal), and real
    /// per-hop API-level / `GlobalAlloc` / pointer-identity instrumentation passed.
    Pass {
        verified_subcases: usize,
        max_hot_alloc_calls: usize,
        total_tx_slot_writes: u32,
        total_rx_payload_borrows: u32,
        total_rx_copy_out_calls: u32,
        held_pointer_identities_verified: usize,
        total_observed_deliveries: u32,
        total_observed_bytes: usize,
        verified_fault_hooks: usize,
        executed_tools: Vec<VerificationTool>,
    },
    /// Probe failed or was automatically demoted due to `FalseGreenDetected`,
    /// tool-list violation, unverified trait path, hot-window allocation,
    /// pointer-identity mismatch, or API-pass budget violation.
    Fail {
        reason: FailReason,
        executed_tools: Vec<VerificationTool>,
    },
    /// Probe did not execute.
    NotRun { reason: String },
}

impl RowStatus {
    /// Short uppercase compatibility status badge.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Pass { .. } => "PASS",
            Self::Fail { .. } => "FAIL",
            Self::NotRun { .. } => "NOT_RUN",
        }
    }

    /// Validated tools that actually executed for this row (empty for `NotRun`
    /// and for rows whose `executed_tools` failed validation).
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
    /// Scored compatibility status (`PASS` / `FAIL` / `NOT_RUN`).
    pub status: RowStatus,
    /// Evaluator-derived verification coverage status (`COMPLETE` / `PARTIAL` / `NOT_RUN`).
    pub verification: VerificationStatus,
    /// Exact planned tools not present in `executed_tools`, in canonical `spec.planned_tools` order.
    pub unrun_planned_tools: Vec<VerificationTool>,
}

/// Aggregate compatibility, capability conformance, and verification totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardSummary {
    /// Rows with compatibility `RowStatus::Pass`.
    pub pass: usize,
    /// Rows with compatibility `RowStatus::Fail`.
    pub fail: usize,
    /// Rows with compatibility `RowStatus::NotRun`.
    pub not_run: usize,
    /// Total rows in the matrix (16 for `M01..M16`).
    pub total: usize,
    /// Capability conformance summary totals.
    pub capabilities: CapabilitySummary,
    /// Rows with `VerificationStatus::Complete`.
    pub verification_complete: usize,
    /// Rows with `VerificationStatus::Partial`.
    pub verification_partial: usize,
    /// Rows with `VerificationStatus::NotRun`.
    pub verification_not_run: usize,
}
