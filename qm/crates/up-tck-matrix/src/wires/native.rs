// SPDX-License-Identifier: Apache-2.0

//! Agreed-layout native wire (`up-wire-native`) and Profile 1 multi-span E2E
//! (`up-wire-e2e`) setup, sealing, and zero-copy in-place admission helpers
//! shared by `M01`, `M02`, and `M06` safety endpoints.

use std::fmt;

use up_core::attributes::EncodingClass;
use up_core::frame::{LeaseEvidence, LoanAccessClass};
use up_core::time::EpochMs;
use up_core::{EncodingId, UAttributesRef, UMessageType, UUID, UUri};
use up_wire_e2e::{
    DataId, E2eError, E2eProfile1, FrameKind, OriginKind, ReplayRoute, ReplayWindow, SequenceStamp,
};
use up_wire_native::{
    AccessEvidence, AccessPath, ArrivalFrame, BorrowError, DeadlineBound, DeclarationCheck,
    EncodingEvidence, ExtentCeiling, FieldSpan, LayoutAgreement, LayoutEvidence, NativeLayout,
    NativeLease, NativeProfile, NativeWire, PayloadPresence, PeerCompatibility, RegistryState,
    ReturnStatus, ReturnTiming, ScreenCheck, SharingMode, WaitPolicy, WireSetup, WriterEvidence,
    WriterRequirement,
};

use crate::wires::e2e::{ProtectedRouteConfig, derive_publish_data_id};

/// Contract-defined encoding identifier (`0`, `EncodingId::CONTRACT`) used for
/// unprotected Native Plain routes (`M01`), matching `up-wire-native` Plain
/// setup (`RegistryState::Unselected`).
pub const NATIVE_PLAIN_ENCODING: EncodingId = EncodingId::CONTRACT;

/// Deployment-assigned private-use encoding identifier (`0xF001`, within
/// `0xF000..=0xFFFE`, `EncodingClass::PrivateUse`) for Native + E2E Profile 1
/// routes (`M02`, `M06`), distinct from plain contract (`0`), plain Protobuf
/// (`2`), and serialized Protobuf E2E (`0xF102`).
pub const NATIVE_E2E_PROFILE1_ENCODING: EncodingId = EncodingId(0xF001);

/// Agreed ABI size in bytes of the native value (`32` bytes, `8`-byte aligned).
pub const NATIVE_VALUE_SIZE: usize = 32;

/// Agreed ABI alignment in bytes of the native value (`8` bytes).
pub const NATIVE_VALUE_ALIGN: usize = 8;

/// Outer wire extent of a Protected Native Topic frame (`32`-byte Profile 1
/// Topic header + `0`-byte alignment gap + `32`-byte native value = `64` bytes).
pub const NATIVE_PROTECTED_OUTER_LEN: usize = FrameKind::Topic.header_size() + NATIVE_VALUE_SIZE;

/// Truncated plain native extent injected by `M01`'s `ExtentOrAbiMismatch` fault.
pub const NATIVE_TRUNCATED_PLAIN_LEN: usize = 24;

/// Agreed writer ABI descriptor fingerprint for the native test layout.
pub const NATIVE_WRITER_FINGERPRINT: u64 = 0x5550_4E41_5449_5645;

/// Agreed writer peer generation for the native test layout.
pub const NATIVE_WRITER_GENERATION: u64 = 1;

/// Released maximally merged value-relative [`FieldSpan`]s covering meaningful
/// fields across adjacent and gapped offsets while excluding two interior
/// padding gaps (`10..12` and `17..24`):
///
/// - Span 0: `0..10` (`u64` + `u16` adjacent fields merged, 10 bytes)
/// - Padding gap A: `10..12` (2 unverified padding bytes)
/// - Span 1: `12..17` (`u32` + `u8` adjacent fields merged, 5 bytes)
/// - Padding gap B: `17..24` (7 unverified padding bytes)
/// - Span 2: `24..32` (`u64` gapped field, 8 bytes)
pub const NATIVE_COVERED_SPANS: [FieldSpan; 3] = [
    FieldSpan {
        offset: 0,
        size: 10,
    },
    FieldSpan {
        offset: 12,
        size: 5,
    },
    FieldSpan {
        offset: 24,
        size: 8,
    },
];

/// Total count of covered meaningful bytes across [`NATIVE_COVERED_SPANS`]
/// (`10 + 5 + 8 = 23` bytes; excludes all `9` interior padding bytes).
pub const NATIVE_COVERED_BYTES_LEN: usize = 23;

/// Value-relative offset of interior padding gap A (`10..12`), excluded from CRC.
pub const NATIVE_PADDING_OFFSET_A: usize = 10;

/// Value-relative offset inside interior padding gap B (`17..24`), excluded from CRC.
pub const NATIVE_PADDING_OFFSET_B: usize = 18;

/// Value-relative offset inside the final covered span (Span 2, `24..32`)
/// targeted by `M02` bit-flip and `M06` mid-copy source mutation faults.
pub const NATIVE_COVERED_FLIP_VALUE_OFFSET: usize = 24;

/// Wire-frame offset (`32`-byte Topic header + `NATIVE_COVERED_FLIP_VALUE_OFFSET`)
/// of the covered octet targeted by `M02` and `M06` integrity faults.
pub const NATIVE_COVERED_FLIP_WIRE_OFFSET: usize =
    FrameKind::Topic.header_size() + NATIVE_COVERED_FLIP_VALUE_OFFSET;

const fn offset_is_covered(offset: usize) -> bool {
    let mut i = 0;
    while i < NATIVE_COVERED_SPANS.len() {
        let span = NATIVE_COVERED_SPANS[i];
        let start = span.offset as usize;
        let end = start + (span.size as usize);
        if offset >= start && offset < end {
            return true;
        }
        i += 1;
    }
    false
}

const _: () = {
    assert!(NATIVE_PLAIN_ENCODING.0 == 0);
    assert!(matches!(
        NATIVE_PLAIN_ENCODING.class(),
        EncodingClass::Contract
    ));
    assert!(NATIVE_E2E_PROFILE1_ENCODING.0 != NATIVE_PLAIN_ENCODING.0);
    assert!(matches!(
        NATIVE_E2E_PROFILE1_ENCODING.class(),
        EncodingClass::PrivateUse
    ));
    assert!(NATIVE_VALUE_ALIGN.is_power_of_two());
    assert!(NATIVE_VALUE_SIZE.is_multiple_of(NATIVE_VALUE_ALIGN));
    assert!(NATIVE_PROTECTED_OUTER_LEN == 64);
    assert!(NATIVE_TRUNCATED_PLAIN_LEN < NATIVE_VALUE_SIZE);
    assert!(offset_is_covered(NATIVE_COVERED_FLIP_VALUE_OFFSET));
    assert!(!offset_is_covered(NATIVE_PADDING_OFFSET_A));
    assert!(!offset_is_covered(NATIVE_PADDING_OFFSET_B));
};

/// Default agreed [`WriterRequirement`] for native routes.
pub const fn native_writer_requirement() -> WriterRequirement {
    WriterRequirement {
        fingerprint: NATIVE_WRITER_FINGERPRINT,
        generation: NATIVE_WRITER_GENERATION,
        selector: None,
    }
}

/// Default matching [`WriterEvidence`] for native arrivals.
pub const fn native_writer_evidence() -> WriterEvidence {
    WriterEvidence {
        fingerprint: NATIVE_WRITER_FINGERPRINT,
        generation: NATIVE_WRITER_GENERATION,
        selector: None,
    }
}

/// Default direct one-way trusted access path for safety SHM native routes.
pub const fn native_direct_access() -> AccessEvidence {
    AccessEvidence {
        path: AccessPath::Direct(PeerCompatibility {
            writer_level: Some(3),
            reader_level: 2,
            sharing: SharingMode::OneWay,
            service_level: 0,
        }),
        copy_service: None,
    }
}

/// Builds the agreed [`NativeLayout`] (`32` bytes, `8`-byte aligned).
///
/// # Errors
///
/// Returns an error string if layout construction fails.
pub fn native_value_layout() -> Result<NativeLayout, String> {
    let size = u32::try_from(NATIVE_VALUE_SIZE).map_err(|_| "value size exceeds u32".to_owned())?;
    let align =
        u32::try_from(NATIVE_VALUE_ALIGN).map_err(|_| "value align exceeds u32".to_owned())?;
    NativeLayout::new(size, align).map_err(|err| format!("NativeLayout::new failed: {err}"))
}

/// Builds a validated [`NativeWire`] for a `NativeProfile::Plain` route (`M01`).
///
/// # Errors
///
/// Returns an error string if native route setup fails.
pub fn build_native_plain_wire() -> Result<NativeWire, String> {
    let setup = WireSetup {
        route: NativeProfile::Plain,
        ceiling: ExtentCeiling::V1,
        value_layout: LayoutEvidence {
            value: native_value_layout()?,
            agreement: LayoutAgreement::Matching,
            declaration: DeclarationCheck::Flattened,
            spans: None,
        },
        encoding: EncodingEvidence {
            encoding_id: NATIVE_PLAIN_ENCODING.0,
            registry: RegistryState::Unselected,
        },
        access: native_direct_access(),
        writer: native_writer_requirement(),
        declared_senders: &[],
    };
    NativeWire::setup(&setup).map_err(|err| format!("NativeWire::setup(Plain) failed: {err}"))
}

/// Builds a validated [`NativeWire`] for a protected `NativeProfile::Topic`
/// route (`M02`, `M06`) with multi-span [`NATIVE_COVERED_SPANS`].
///
/// # Errors
///
/// Returns an error string if native route setup fails.
pub fn build_native_protected_wire(declared_senders: &[DataId]) -> Result<NativeWire, String> {
    let setup = WireSetup {
        route: NativeProfile::Topic,
        ceiling: ExtentCeiling::V1,
        value_layout: LayoutEvidence {
            value: native_value_layout()?,
            agreement: LayoutAgreement::Matching,
            declaration: DeclarationCheck::Flattened,
            spans: Some(&NATIVE_COVERED_SPANS),
        },
        encoding: EncodingEvidence {
            encoding_id: NATIVE_E2E_PROFILE1_ENCODING.0,
            registry: RegistryState::Registered(NATIVE_E2E_PROFILE1_ENCODING.0),
        },
        access: native_direct_access(),
        writer: native_writer_requirement(),
        declared_senders,
    };
    NativeWire::setup(&setup).map_err(|err| format!("NativeWire::setup(Topic) failed: {err}"))
}

/// Builds a deterministic 32-byte aligned native value image from `nonce`,
/// populating all three covered spans and filling both interior padding gaps
/// (`10..12`, `17..24`) with distinct non-zero sentinels.
#[must_use]
pub fn build_native_value_bytes(nonce: u64) -> [u8; NATIVE_VALUE_SIZE] {
    let mut value = [0_u8; NATIVE_VALUE_SIZE];
    // Span 0: 0..8 (u64) + 8..10 (u16)
    let ts_field = 0x0190_0000_0000_0000_u64 ^ nonce;
    let sensor_id = u16::try_from((nonce ^ (nonce >> 16)) & 0xFFFF).unwrap_or(0x10AB);
    value[0..8].copy_from_slice(&ts_field.to_le_bytes());
    value[8..10].copy_from_slice(&sensor_id.to_le_bytes());
    // Padding gap A: 10..12 (excluded from Profile 1 CRC)
    value[10..12].copy_from_slice(&[0xAA, 0x55]);
    // Span 1: 12..16 (u32) + 16..17 (u8)
    let status_word =
        u32::try_from((nonce.wrapping_mul(0x9E37_79B9) >> 16) & 0xFFFF_FFFF).unwrap_or(0xA5A5_5A5A);
    let quality = u8::try_from((nonce & 0x7F) | 0x80).unwrap_or(0x81);
    value[12..16].copy_from_slice(&status_word.to_le_bytes());
    value[16] = quality;
    // Padding gap B: 17..24 (excluded from Profile 1 CRC)
    value[17..24].copy_from_slice(&[0xCC, 0x33, 0xCC, 0x33, 0xCC, 0x33, 0xCC]);
    // Span 2: 24..32 (u64)
    let tag_field = nonce.rotate_left(19) ^ 0xCAFE_BABE_DEAD_BEEF;
    value[24..32].copy_from_slice(&tag_field.to_le_bytes());
    value
}

/// Extracts the exact 23 meaningful bytes covered by [`NATIVE_COVERED_SPANS`]
/// from a 32-byte native value (excluding all interior padding bytes).
#[must_use]
pub fn expected_covered_span_bytes(
    value: &[u8; NATIVE_VALUE_SIZE],
) -> [u8; NATIVE_COVERED_BYTES_LEN] {
    let mut covered = [0_u8; NATIVE_COVERED_BYTES_LEN];
    covered[0..10].copy_from_slice(&value[0..10]);
    covered[10..15].copy_from_slice(&value[12..17]);
    covered[15..23].copy_from_slice(&value[24..32]);
    covered
}

/// Builds and seals a 64-byte Native + E2E Profile 1 Topic frame using
/// [`E2eProfile1::protect_origin_spans`] over `wire.covered_spans()`.
///
/// When `mutate_padding_after_seal` is `true`, flips interior padding bytes
/// after sealing to prove padding is excluded from CRC-64/XZ.
/// When `flip_covered_span` is `true`, flips 1 bit inside the final covered
/// span (Span 2, offset `32 + 24 = 56`) while leaving padding untouched.
///
/// # Errors
///
/// Returns an error string if Profile 1 header sealing fails.
pub fn seal_native_protected_frame(
    wire: &NativeWire,
    data_id: DataId,
    stamp: SequenceStamp,
    nonce: u64,
    mutate_padding_after_seal: bool,
    flip_covered_span: bool,
) -> Result<[u8; NATIVE_PROTECTED_OUTER_LEN], String> {
    let value = build_native_value_bytes(nonce);
    let header = E2eProfile1::protect_origin_spans(
        OriginKind::Topic,
        data_id,
        stamp,
        &value,
        wire.covered_spans(),
    )
    .map_err(|err| format!("E2eProfile1::protect_origin_spans failed: {err}"))?;

    let mut frame = [0_u8; NATIVE_PROTECTED_OUTER_LEN];
    frame[..FrameKind::Topic.header_size()].copy_from_slice(header.as_bytes());
    frame[FrameKind::Topic.header_size()..].copy_from_slice(&value);

    if mutate_padding_after_seal {
        frame[FrameKind::Topic.header_size() + NATIVE_PADDING_OFFSET_A] ^= 0xFF;
        frame[FrameKind::Topic.header_size() + NATIVE_PADDING_OFFSET_B] ^= 0xFF;
    }
    if flip_covered_span {
        frame[NATIVE_COVERED_FLIP_WIRE_OFFSET] ^= 0x01;
    }
    Ok(frame)
}

fn build_wait_policy_for_attrs(attrs: &UAttributesRef<'_>, now: EpochMs) -> WaitPolicy {
    if attrs.ttl == 0 {
        return WaitPolicy::Idle;
    }
    let created_ms = attrs.id.map_or(0, |id| id.timestamp_ms());
    let limit = created_ms.saturating_add(u64::from(attrs.ttl));
    let bound = DeadlineBound {
        limit,
        observed: Some(now.as_millis()),
    };
    WaitPolicy::Bounded {
        operation: bound,
        ttl: Some(bound),
    }
}

/// Typed admission failure for in-place zero-copy native admission (`M01`, `M02`, `M06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeAdmissionError {
    /// Decoded outer `UAttributes` failed structural validation.
    InvalidAttributes,
    /// Outer attributes kind, UUID, source, or encoding did not match route contract.
    AttributeMismatch,
    /// Message TTL expired (`now_ms > created_ms + ttl_ms` or `BorrowError::Deadline`).
    ExpiredTtl,
    /// Native extent, alignment, storage address tie, loan class, or writer ABI mismatch.
    ExtentOrAbiMismatch(String),
    /// Derived Publish `DataId` disagreed with declared route `DataId`.
    DataIdMismatch,
    /// Profile 1 multi-span CRC-64/XZ or framing integrity failure (`E2eError::Corrupt` / `DATA_LOSS`).
    InvalidE2eIntegrity(String),
    /// Non-corrupt Profile 1 wire error carrying its canonical status code (`UndeclaredId`, `IdentityMismatch`, etc.).
    E2eWireStatus(up_core::UStatusCode),
    /// Non-wire `BorrowError` returned by `NativeLease::issue_protected`.
    ProtectedBorrowRefused(String),
    /// Post-verify `ProtectedLease` DataId or sequence stamp disagreed with expected envelope.
    VerifiedEnvelopeMismatch,
    /// Post-verify `ProtectedLease` span count disagreed with route covered spans.
    VerifiedSpanCountMismatch { expected: usize, observed: usize },
    /// Replayed or zero sequence counter rejected by `ReplayWindow` or Profile 1.
    ReplayViolation,
    /// Unexpected internal native lease state invariant failure.
    LeaseInvariant(&'static str),
}

impl NativeAdmissionError {
    /// Stable diagnostic tag matching worker report conventions.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::InvalidAttributes => "invalid_attributes",
            Self::AttributeMismatch => "attribute_mismatch",
            Self::ExpiredTtl => "expired_ttl",
            Self::ExtentOrAbiMismatch(_) => "extent_or_abi_mismatch",
            Self::DataIdMismatch => "data_id_mismatch",
            Self::InvalidE2eIntegrity(_) => "invalid_e2e_integrity",
            Self::E2eWireStatus(_) => "e2e_wire_status",
            Self::ProtectedBorrowRefused(_) => "protected_borrow_refused",
            Self::VerifiedEnvelopeMismatch => "verified_envelope_mismatch",
            Self::VerifiedSpanCountMismatch { .. } => "verified_span_count_mismatch",
            Self::ReplayViolation => "replay_violation",
            Self::LeaseInvariant(_) => "lease_invariant",
        }
    }

    /// Worker refusal tag preserving raw status codes for non-`DATA_LOSS`
    /// Profile 1 wire errors (`unexpected_status_<code>`, matching M03).
    #[must_use]
    pub fn refusal_tag(&self) -> String {
        match self {
            Self::E2eWireStatus(code) => format!("unexpected_status_{}", code.raw_code()),
            other => other.tag().to_owned(),
        }
    }
}

impl fmt::Display for NativeAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAttributes => f.write_str("outer UAttributes invalid"),
            Self::AttributeMismatch => f.write_str("outer UAttributes mismatch route contract"),
            Self::ExpiredTtl => f.write_str("message expired past created + TTL"),
            Self::ExtentOrAbiMismatch(msg) => write!(f, "native extent/ABI mismatch: {msg}"),
            Self::DataIdMismatch => f.write_str("derived DataId mismatches route DataId"),
            Self::InvalidE2eIntegrity(msg) => write!(f, "native E2E integrity failed: {msg}"),
            Self::E2eWireStatus(code) => {
                write!(f, "native E2E wire verification refused: {code:?}")
            }
            Self::ProtectedBorrowRefused(msg) => {
                write!(f, "native protected lease borrow refused: {msg}")
            }
            Self::VerifiedEnvelopeMismatch => {
                f.write_str("verified ProtectedLease DataId or stamp mismatch")
            }
            Self::VerifiedSpanCountMismatch { expected, observed } => write!(
                f,
                "verified ProtectedLease span_count mismatch: expected {expected}, observed {observed}"
            ),
            Self::ReplayViolation => f.write_str("native E2E replay violation"),
            Self::LeaseInvariant(msg) => write!(f, "native lease invariant failed: {msg}"),
        }
    }
}

/// Result of in-place zero-copy `M01` Native Plain admission (copied into a
/// stack array strictly BEFORE `NativeLease::release`, never reading
/// `AdmittedArrival::plain_image` after release).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativePlainAdmission {
    /// Verified plain native value bytes captured strictly while the lease was live.
    pub observed_value: [u8; NATIVE_VALUE_SIZE],
    /// Observed loan alignment from `LeaseEvidence`.
    pub payload_align: u32,
    /// Observed storage generation from `LeaseEvidence`.
    pub lease_generation: u64,
}

/// Allocation-free in-place Native Plain (`M01`) admission over a live `Held`
/// SHM `payload_slice` directly from `up_core::Rx::payload`.
///
/// Enforces:
/// - `UAttributes` validation, route identity, contract encoding (`0`), and TTL expiry
/// - Real `LeaseEvidence` (`Held`, non-zero base, alignment `>= 8`, `is_valid()`)
/// - `NativeWire::screen` -> `ScreenedArrival::preflight(payload_slice)` (real extent + address tie)
/// - Capturing value bytes strictly BEFORE `NativeLease::issue_plain` + `NativeLease::release`
///   so `AdmittedArrival::plain_image` is never read after release.
///
/// # Errors
///
/// Returns a typed [`NativeAdmissionError`] without issuing a delivery.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_native_plain_in_place(
    wire: &NativeWire,
    expected_uuid: UUID,
    expected_topic: &UUri,
    attrs: &UAttributesRef<'_>,
    evidence: LeaseEvidence,
    payload_slice: &[u8],
    now: EpochMs,
) -> Result<NativePlainAdmission, NativeAdmissionError> {
    attrs
        .validate(true)
        .map_err(|_| NativeAdmissionError::InvalidAttributes)?;
    if attrs.kind != Some(UMessageType::Publish)
        || attrs.id != Some(expected_uuid)
        || attrs.source != Some(expected_topic)
        || attrs.encoding != Some(NATIVE_PLAIN_ENCODING)
    {
        return Err(NativeAdmissionError::AttributeMismatch);
    }
    if attrs.is_expired_at(now) {
        return Err(NativeAdmissionError::ExpiredTtl);
    }

    let min_align = u32::try_from(NATIVE_VALUE_ALIGN).unwrap_or(8);
    if evidence.access_class != LoanAccessClass::Held
        || evidence.payload_base == 0
        || evidence.payload_align < min_align
        || !evidence.is_valid()
    {
        return Err(NativeAdmissionError::ExtentOrAbiMismatch(
            "invalid Held LeaseEvidence or insufficient payload alignment".to_owned(),
        ));
    }

    let payload_len_u64 = u64::try_from(payload_slice.len()).unwrap_or(u64::MAX);
    let arrival_frame = ArrivalFrame::from_lease_evidence(
        evidence,
        payload_len_u64,
        PayloadPresence::Present,
        NATIVE_PLAIN_ENCODING.0,
        Some(native_writer_evidence()),
    )
    .map_err(|err| NativeAdmissionError::ExtentOrAbiMismatch(err.to_string()))?;

    let wait = build_wait_policy_for_attrs(attrs, now);
    let screened = wire
        .screen(&arrival_frame, &ScreenCheck::plain(wait))
        .map_err(|err| match err {
            BorrowError::Deadline => NativeAdmissionError::ExpiredTtl,
            other => NativeAdmissionError::ExtentOrAbiMismatch(other.to_string()),
        })?;
    let admitted = screened
        .preflight(payload_slice)
        .map_err(|err| NativeAdmissionError::ExtentOrAbiMismatch(err.to_string()))?;

    let mut observed_value = [0_u8; NATIVE_VALUE_SIZE];
    {
        let Some(plain_bytes) = admitted.plain_image() else {
            return Err(NativeAdmissionError::LeaseInvariant(
                "plain route admitted arrival missing plain_image",
            ));
        };
        if plain_bytes.as_ptr().addr() != evidence.payload_base
            || plain_bytes.len() != NATIVE_VALUE_SIZE
        {
            return Err(NativeAdmissionError::ExtentOrAbiMismatch(
                "plain_image address or length disagrees with Held loan".to_owned(),
            ));
        }
        observed_value.copy_from_slice(plain_bytes);
    }

    // Consume `admitted` into `NativeLease` and release immediately;
    // `plain_image` is never retained or read after `NativeLease::release`.
    let native_lease = NativeLease::issue_plain(admitted)
        .map_err(|_| NativeAdmissionError::LeaseInvariant("NativeLease::issue_plain failed"))?;
    if native_lease.owner() != ReturnStatus::Held {
        return Err(NativeAdmissionError::LeaseInvariant(
            "NativeLease owner not Held after issuance",
        ));
    }
    let released = native_lease.release(ReturnTiming::Immediate);
    if released.owner() != ReturnStatus::Returned {
        return Err(NativeAdmissionError::LeaseInvariant(
            "NativeLease owner not Returned after immediate release",
        ));
    }

    Ok(NativePlainAdmission {
        observed_value,
        payload_align: evidence.payload_align,
        lease_generation: evidence.generation,
    })
}

/// Result of in-place zero-copy Native + E2E Profile 1 admission (`M02`, `M06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeProtectedAdmission {
    /// Exact concatenated meaningful bytes across all verified covered spans
    /// (`NATIVE_COVERED_BYTES_LEN = 23`; never exposes interior padding bytes).
    pub observed_covered: [u8; NATIVE_COVERED_BYTES_LEN],
    /// Verified E2E `DataId`.
    pub data_id: DataId,
    /// Verified wire encoding ID (`0xF001`).
    pub encoding: EncodingId,
    /// Verified Profile 1 `SequenceStamp`.
    pub stamp: SequenceStamp,
    /// Number of verified Profile 1 spans (`3`).
    pub span_count: usize,
    /// Observed loan alignment from `LeaseEvidence`.
    pub payload_align: u32,
    /// Observed storage generation from `LeaseEvidence`.
    pub lease_generation: u64,
}

/// Allocation-free in-place Native + E2E Profile 1 (`M02`, `M06`) admission
/// over a live `Held` SHM `payload_slice` directly from `up_core::Rx::payload`.
///
/// Enforces:
/// - `UAttributes` validation, route identity, private-use encoding (`0xF001`), and TTL expiry
/// - Real `LeaseEvidence` (`Held`, non-zero base, alignment `>= 8`, `is_valid()`)
/// - `NativeWire::screen` -> `ScreenedArrival::preflight(payload_slice)` (real extent + address tie)
/// - `admitted.plain_image().is_none()` (no value view before CRC)
/// - `NativeLease::issue_protected` (multi-span CRC-64/XZ over [`NATIVE_COVERED_SPANS`])
/// - Optional `ReplayWindow::judge` check revoking `ProtectedLease` immediately on replay refusal
/// - Borrowing verified slices strictly through `ProtectedLease::span(&self, i)` tied to `&self`
///   and revoking via `ProtectedLease::release(ReturnTiming::Immediate)`.
///
/// # Errors
///
/// Returns a typed [`NativeAdmissionError`] with zero delivered value bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_native_protected_in_place(
    wire: &NativeWire,
    route_cfg: &ProtectedRouteConfig,
    expected_uuid: UUID,
    expected_stamp: SequenceStamp,
    replay_window: Option<&mut ReplayWindow>,
    attrs: &UAttributesRef<'_>,
    evidence: LeaseEvidence,
    payload_slice: &[u8],
    now: EpochMs,
) -> Result<NativeProtectedAdmission, NativeAdmissionError> {
    attrs
        .validate(true)
        .map_err(|_| NativeAdmissionError::InvalidAttributes)?;
    if attrs.kind != Some(UMessageType::Publish)
        || attrs.id != Some(expected_uuid)
        || attrs.source != Some(&route_cfg.declared_source)
        || attrs.encoding != Some(route_cfg.protected_encoding)
    {
        return Err(NativeAdmissionError::AttributeMismatch);
    }
    if attrs.is_expired_at(now) {
        return Err(NativeAdmissionError::ExpiredTtl);
    }
    let Some(source_uri) = attrs.source else {
        return Err(NativeAdmissionError::AttributeMismatch);
    };
    let derived_data_id = derive_publish_data_id(source_uri, route_cfg.route_resource)
        .map_err(|_| NativeAdmissionError::DataIdMismatch)?;
    if derived_data_id != route_cfg.declared_data_id {
        return Err(NativeAdmissionError::DataIdMismatch);
    }

    let min_align = u32::try_from(NATIVE_VALUE_ALIGN).unwrap_or(8);
    if evidence.access_class != LoanAccessClass::Held
        || evidence.payload_base == 0
        || evidence.payload_align < min_align
        || !evidence.is_valid()
    {
        return Err(NativeAdmissionError::ExtentOrAbiMismatch(
            "invalid Held LeaseEvidence or insufficient payload alignment".to_owned(),
        ));
    }

    let payload_len_u64 = u64::try_from(payload_slice.len()).unwrap_or(u64::MAX);
    let arrival_frame = ArrivalFrame::from_lease_evidence(
        evidence,
        payload_len_u64,
        PayloadPresence::Present,
        route_cfg.protected_encoding.0,
        Some(native_writer_evidence()),
    )
    .map_err(|err| NativeAdmissionError::ExtentOrAbiMismatch(err.to_string()))?;

    let wait = build_wait_policy_for_attrs(attrs, now);
    let screened = wire
        .screen(&arrival_frame, &ScreenCheck::ingress(wait, derived_data_id))
        .map_err(|err| match err {
            BorrowError::Deadline => NativeAdmissionError::ExpiredTtl,
            BorrowError::Unprotected => NativeAdmissionError::AttributeMismatch,
            BorrowError::Membership => NativeAdmissionError::DataIdMismatch,
            other => NativeAdmissionError::ExtentOrAbiMismatch(other.to_string()),
        })?;
    let admitted = screened
        .preflight(payload_slice)
        .map_err(|err| NativeAdmissionError::ExtentOrAbiMismatch(err.to_string()))?;

    if admitted.plain_image().is_some() {
        return Err(NativeAdmissionError::LeaseInvariant(
            "protected arrival must never expose plain_image prior to Profile 1 CRC",
        ));
    }

    let protected = NativeLease::issue_protected(admitted).map_err(|err| match err {
        BorrowError::Wire(E2eError::Corrupt) => {
            NativeAdmissionError::InvalidE2eIntegrity(E2eError::Corrupt.to_string())
        }
        BorrowError::Wire(E2eError::CounterOutOfRange) => NativeAdmissionError::ReplayViolation,
        BorrowError::Wire(e2e_err) => NativeAdmissionError::E2eWireStatus(e2e_err.to_status_code()),
        other => NativeAdmissionError::ProtectedBorrowRefused(other.to_string()),
    })?;

    if protected.owner() != ReturnStatus::Held {
        let _ = protected.release(ReturnTiming::Immediate);
        return Err(NativeAdmissionError::LeaseInvariant(
            "ProtectedLease owner not Held after issuance",
        ));
    }
    if protected.data_id() != route_cfg.declared_data_id
        || protected.verified().data_id() != route_cfg.declared_data_id
        || protected.stamp() != expected_stamp
    {
        let _ = protected.release(ReturnTiming::Immediate);
        return Err(NativeAdmissionError::VerifiedEnvelopeMismatch);
    }
    if protected.span_count() != NATIVE_COVERED_SPANS.len() {
        let observed = protected.span_count();
        let _ = protected.release(ReturnTiming::Immediate);
        return Err(NativeAdmissionError::VerifiedSpanCountMismatch {
            expected: NATIVE_COVERED_SPANS.len(),
            observed,
        });
    }

    if let Some(window) = replay_window
        && window
            .judge(ReplayRoute::Topic, protected.stamp().counter)
            .is_err()
    {
        let released = protected.release(ReturnTiming::Immediate);
        debug_assert_eq!(released.owner(), ReturnStatus::Returned);
        return Err(NativeAdmissionError::ReplayViolation);
    }

    let mut observed_covered = [0_u8; NATIVE_COVERED_BYTES_LEN];
    let mut cursor = 0_usize;
    let header_len = FrameKind::Topic.header_size();
    for (idx, field_span) in NATIVE_COVERED_SPANS.iter().enumerate() {
        let Some(slice) = protected.span(idx) else {
            let _ = protected.release(ReturnTiming::Immediate);
            return Err(NativeAdmissionError::LeaseInvariant(
                "missing expected verified span slice",
            ));
        };
        let expected_span_len = usize::try_from(field_span.size).unwrap_or(usize::MAX);
        let expected_span_offset = header_len
            .checked_add(usize::try_from(field_span.offset).unwrap_or(usize::MAX))
            .ok_or(NativeAdmissionError::LeaseInvariant("span offset overflow"))?;
        let expected_addr = evidence
            .payload_base
            .checked_add(expected_span_offset)
            .ok_or(NativeAdmissionError::LeaseInvariant("span addr overflow"))?;
        if slice.len() != expected_span_len || slice.as_ptr().addr() != expected_addr {
            let _ = protected.release(ReturnTiming::Immediate);
            return Err(NativeAdmissionError::ExtentOrAbiMismatch(
                "verified span slice does not point directly into Held SHM loan".to_owned(),
            ));
        }
        let next = cursor
            .checked_add(slice.len())
            .ok_or(NativeAdmissionError::LeaseInvariant("covered len overflow"))?;
        let Some(dst) = observed_covered.get_mut(cursor..next) else {
            let _ = protected.release(ReturnTiming::Immediate);
            return Err(NativeAdmissionError::LeaseInvariant(
                "covered span bytes exceed buffer",
            ));
        };
        dst.copy_from_slice(slice);
        cursor = next;
    }

    let span_count = protected.span_count();
    let stamp = protected.stamp();
    let data_id = protected.data_id();
    let released = protected.release(ReturnTiming::Immediate);
    if released.owner() != ReturnStatus::Returned {
        return Err(NativeAdmissionError::LeaseInvariant(
            "ProtectedLease owner not Returned after immediate release",
        ));
    }

    Ok(NativeProtectedAdmission {
        observed_covered,
        data_id,
        encoding: route_cfg.protected_encoding,
        stamp,
        span_count,
        payload_align: evidence.payload_align,
        lease_generation: evidence.generation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wires::e2e::e2e_stamp_for_nonce;
    use crate::wires::protobuf::{build_publish_attributes, build_topic_uri, uuid_v7_at_ms};

    #[repr(align(8))]
    struct Aligned<const N: usize>([u8; N]);

    fn test_topic() -> UUri {
        build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("topic")
    }

    #[test]
    fn native_plain_in_place_admits_valid_and_rejects_truncated_and_expired() {
        let topic = test_topic();
        let wire = build_native_plain_wire().expect("plain wire");
        let created_ms = 1_798_851_970_454_u64;
        let uuid = uuid_v7_at_ms(created_ms, 0x1111);
        let attrs =
            build_publish_attributes(uuid, &topic, NATIVE_PLAIN_ENCODING, 500).expect("attrs");
        let value = Aligned(build_native_value_bytes(0x1111));
        let ev = LeaseEvidence {
            payload_base: value.0.as_ptr().addr(),
            payload_align: 8,
            extent: 32,
            initialized_len: 32,
            generation: 7,
            access_class: LoanAccessClass::Held,
        };

        // Exact deadline succeeds.
        let ok = admit_native_plain_in_place(
            &wire,
            uuid,
            &topic,
            &attrs.as_attributes_ref(),
            ev,
            &value.0,
            EpochMs::from_millis(created_ms + 500),
        )
        .expect("exact deadline must succeed");
        assert_eq!(ok.observed_value, value.0);
        assert_eq!(ok.lease_generation, 7);
        assert_eq!(ok.payload_align, 8);

        // 1 ms past deadline fails closed as ExpiredTtl.
        assert_eq!(
            admit_native_plain_in_place(
                &wire,
                uuid,
                &topic,
                &attrs.as_attributes_ref(),
                ev,
                &value.0,
                EpochMs::from_millis(created_ms + 501),
            ),
            Err(NativeAdmissionError::ExpiredTtl)
        );

        // Truncated extent (24 bytes instead of 32) fails closed as ExtentOrAbiMismatch.
        let trunc_ev = LeaseEvidence {
            payload_base: value.0.as_ptr().addr(),
            payload_align: 8,
            extent: 24,
            initialized_len: 24,
            generation: 8,
            access_class: LoanAccessClass::Held,
        };
        assert!(matches!(
            admit_native_plain_in_place(
                &wire,
                uuid,
                &topic,
                &attrs.as_attributes_ref(),
                trunc_ev,
                &value.0[..NATIVE_TRUNCATED_PLAIN_LEN],
                EpochMs::from_millis(created_ms),
            ),
            Err(NativeAdmissionError::ExtentOrAbiMismatch(_))
        ));
    }

    #[test]
    fn native_protected_excludes_padding_rejects_covered_bitflip_and_enforces_replay_window() {
        let topic = test_topic();
        let route_cfg =
            ProtectedRouteConfig::for_publish_topic(topic.clone(), NATIVE_E2E_PROFILE1_ENCODING)
                .expect("route cfg");
        let declared = [route_cfg.declared_data_id];
        let wire = build_native_protected_wire(&declared).expect("protected wire");
        let nonce = 0x0044_5566_7788_99AA_u64;
        let created_ms = 1_798_851_970_454_u64;
        let uuid = uuid_v7_at_ms(created_ms, nonce);
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");
        let attrs = build_publish_attributes(uuid, &topic, NATIVE_E2E_PROFILE1_ENCODING, 5_000)
            .expect("attrs");

        // 1. Happy path with padding mutated after seal MUST PASS and return only covered spans.
        let frame = Aligned(
            seal_native_protected_frame(
                &wire,
                route_cfg.declared_data_id,
                stamp,
                nonce,
                true,
                false,
            )
            .expect("seal"),
        );
        let ev = LeaseEvidence {
            payload_base: frame.0.as_ptr().addr(),
            payload_align: 8,
            extent: 64,
            initialized_len: 64,
            generation: 3,
            access_class: LoanAccessClass::Held,
        };
        let ok = admit_native_protected_in_place(
            &wire,
            &route_cfg,
            uuid,
            stamp,
            None,
            &attrs.as_attributes_ref(),
            ev,
            &frame.0,
            EpochMs::from_millis(created_ms),
        )
        .expect("mutated padding must still pass multi-span CRC");
        let expected_covered = expected_covered_span_bytes(&build_native_value_bytes(nonce));
        assert_eq!(ok.observed_covered, expected_covered);
        assert_eq!(ok.span_count, 3);

        // 2. Flipping a covered byte in EACH covered span (Span 0, Span 1, Span 2) with
        //    padding untouched MUST FAIL as InvalidE2eIntegrity.
        for covered_offset in [0_usize, 12, NATIVE_COVERED_FLIP_VALUE_OFFSET] {
            let mut flipped = Aligned(
                seal_native_protected_frame(
                    &wire,
                    route_cfg.declared_data_id,
                    stamp,
                    nonce,
                    false,
                    false,
                )
                .expect("seal clean"),
            );
            flipped.0[FrameKind::Topic.header_size() + covered_offset] ^= 0x01;
            let flipped_ev = LeaseEvidence {
                payload_base: flipped.0.as_ptr().addr(),
                ..ev
            };
            assert!(
                matches!(
                    admit_native_protected_in_place(
                        &wire,
                        &route_cfg,
                        uuid,
                        stamp,
                        None,
                        &attrs.as_attributes_ref(),
                        flipped_ev,
                        &flipped.0,
                        EpochMs::from_millis(created_ms),
                    ),
                    Err(NativeAdmissionError::InvalidE2eIntegrity(_))
                ),
                "covered byte flip at value offset {covered_offset} must fail CRC"
            );
        }

        // 3. Replaying the exact same stamp against an initialized ReplayWindow MUST FAIL
        //    as ReplayViolation while leaving the window unchanged.
        let mut window = ReplayWindow::start(ok.stamp.counter);
        let before_high = window.high().get();
        let before_mask = window.seen_mask();
        assert_eq!(
            admit_native_protected_in_place(
                &wire,
                &route_cfg,
                uuid,
                stamp,
                Some(&mut window),
                &attrs.as_attributes_ref(),
                ev,
                &frame.0,
                EpochMs::from_millis(created_ms),
            ),
            Err(NativeAdmissionError::ReplayViolation)
        );
        assert_eq!(window.high().get(), before_high);
        assert_eq!(window.seen_mask(), before_mask);
    }

    #[test]
    fn native_protected_does_not_classify_non_corrupt_refusals_as_invalid_e2e_integrity() {
        let topic = test_topic();
        let route_cfg =
            ProtectedRouteConfig::for_publish_topic(topic.clone(), NATIVE_E2E_PROFILE1_ENCODING)
                .expect("route cfg");
        let declared = [route_cfg.declared_data_id];
        let wire = build_native_protected_wire(&declared).expect("protected wire");
        let nonce = 0x0044_5566_7788_99BB_u64;
        let created_ms = 1_798_851_970_454_u64;
        let uuid = uuid_v7_at_ms(created_ms, nonce);
        let expected_stamp = e2e_stamp_for_nonce(nonce).expect("expected stamp");
        let other_stamp = e2e_stamp_for_nonce(nonce ^ 1).expect("other stamp");
        let attrs = build_publish_attributes(uuid, &topic, NATIVE_E2E_PROFILE1_ENCODING, 5_000)
            .expect("attrs");

        // 0. Fault injector sanity: flip_covered_span mutates strictly the covered wire offset
        //    and fails with InvalidE2eIntegrity.
        let clean = seal_native_protected_frame(
            &wire,
            route_cfg.declared_data_id,
            expected_stamp,
            nonce,
            false,
            false,
        )
        .expect("seal clean");
        let flipped = Aligned(
            seal_native_protected_frame(
                &wire,
                route_cfg.declared_data_id,
                expected_stamp,
                nonce,
                false,
                true,
            )
            .expect("seal flipped"),
        );
        let diff_offsets: Vec<usize> = clean
            .iter()
            .zip(flipped.0.iter())
            .enumerate()
            .filter_map(|(idx, (a, b))| (a != b).then_some(idx))
            .collect();
        assert_eq!(diff_offsets, vec![NATIVE_COVERED_FLIP_WIRE_OFFSET]);
        let flipped_ev = LeaseEvidence {
            payload_base: flipped.0.as_ptr().addr(),
            payload_align: 8,
            extent: 64,
            initialized_len: 64,
            generation: 1,
            access_class: LoanAccessClass::Held,
        };
        let flip_err = admit_native_protected_in_place(
            &wire,
            &route_cfg,
            uuid,
            expected_stamp,
            None,
            &attrs.as_attributes_ref(),
            flipped_ev,
            &flipped.0,
            EpochMs::from_millis(created_ms),
        )
        .expect_err("covered bitflip must fail");
        assert!(matches!(
            flip_err,
            NativeAdmissionError::InvalidE2eIntegrity(_)
        ));
        assert_eq!(flip_err.refusal_tag(), "invalid_e2e_integrity");

        // 1. CRC-valid frame sealed with another stamp must NOT report InvalidE2eIntegrity.
        let other_stamp_frame = Aligned(
            seal_native_protected_frame(
                &wire,
                route_cfg.declared_data_id,
                other_stamp,
                nonce,
                false,
                false,
            )
            .expect("seal other stamp"),
        );
        let other_stamp_ev = LeaseEvidence {
            payload_base: other_stamp_frame.0.as_ptr().addr(),
            payload_align: 8,
            extent: 64,
            initialized_len: 64,
            generation: 2,
            access_class: LoanAccessClass::Held,
        };
        let stamp_err = admit_native_protected_in_place(
            &wire,
            &route_cfg,
            uuid,
            expected_stamp,
            None,
            &attrs.as_attributes_ref(),
            other_stamp_ev,
            &other_stamp_frame.0,
            EpochMs::from_millis(created_ms),
        )
        .expect_err("other stamp must fail");
        assert_eq!(stamp_err, NativeAdmissionError::VerifiedEnvelopeMismatch);
        assert_ne!(stamp_err.refusal_tag(), "invalid_e2e_integrity");
        assert_eq!(stamp_err.refusal_tag(), "verified_envelope_mismatch");

        // 2. CRC-valid frame from an undeclared DataId must NOT report InvalidE2eIntegrity.
        let undeclared_id = DataId::new(route_cfg.declared_data_id.raw ^ 0x0001_0000);
        assert_ne!(undeclared_id, route_cfg.declared_data_id);
        let undeclared_frame = Aligned(
            seal_native_protected_frame(&wire, undeclared_id, expected_stamp, nonce, false, false)
                .expect("seal undeclared data id"),
        );
        let undeclared_ev = LeaseEvidence {
            payload_base: undeclared_frame.0.as_ptr().addr(),
            payload_align: 8,
            extent: 64,
            initialized_len: 64,
            generation: 3,
            access_class: LoanAccessClass::Held,
        };
        let undeclared_err = admit_native_protected_in_place(
            &wire,
            &route_cfg,
            uuid,
            expected_stamp,
            None,
            &attrs.as_attributes_ref(),
            undeclared_ev,
            &undeclared_frame.0,
            EpochMs::from_millis(created_ms),
        )
        .expect_err("undeclared DataId must fail");
        assert_eq!(
            undeclared_err,
            NativeAdmissionError::E2eWireStatus(up_core::UStatusCode::PERMISSION_DENIED)
        );
        assert_ne!(undeclared_err.refusal_tag(), "invalid_e2e_integrity");
        assert_eq!(
            undeclared_err.refusal_tag(),
            format!(
                "unexpected_status_{}",
                up_core::UStatusCode::PERMISSION_DENIED.raw_code()
            )
        );

        // 3. CRC-valid frame from a declared-but-different DataId must NOT report InvalidE2eIntegrity.
        let two_declared = [route_cfg.declared_data_id, undeclared_id];
        let two_sender_wire =
            build_native_protected_wire(&two_declared).expect("two sender protected wire");
        let id_mismatch_err = admit_native_protected_in_place(
            &two_sender_wire,
            &route_cfg,
            uuid,
            expected_stamp,
            None,
            &attrs.as_attributes_ref(),
            undeclared_ev,
            &undeclared_frame.0,
            EpochMs::from_millis(created_ms),
        )
        .expect_err("declared non-expected DataId must fail");
        assert_eq!(
            id_mismatch_err,
            NativeAdmissionError::E2eWireStatus(up_core::UStatusCode::INVALID_ARGUMENT)
        );
        assert_ne!(id_mismatch_err.refusal_tag(), "invalid_e2e_integrity");
        assert_eq!(
            id_mismatch_err.refusal_tag(),
            format!(
                "unexpected_status_{}",
                up_core::UStatusCode::INVALID_ARGUMENT.raw_code()
            )
        );

        // 4. Two-span wire (omitting Span 2) must return VerifiedSpanCountMismatch, NOT InvalidE2eIntegrity.
        let two_span_setup = WireSetup {
            route: NativeProfile::Topic,
            ceiling: ExtentCeiling::V1,
            value_layout: LayoutEvidence {
                value: native_value_layout().expect("layout"),
                agreement: LayoutAgreement::Matching,
                declaration: DeclarationCheck::Flattened,
                spans: Some(&NATIVE_COVERED_SPANS[..2]),
            },
            encoding: EncodingEvidence {
                encoding_id: NATIVE_E2E_PROFILE1_ENCODING.0,
                registry: RegistryState::Registered(NATIVE_E2E_PROFILE1_ENCODING.0),
            },
            access: native_direct_access(),
            writer: native_writer_requirement(),
            declared_senders: &declared,
        };
        let two_span_wire = NativeWire::setup(&two_span_setup).expect("two-span wire");
        let two_span_frame = Aligned(
            seal_native_protected_frame(
                &two_span_wire,
                route_cfg.declared_data_id,
                expected_stamp,
                nonce,
                false,
                true,
            )
            .expect("seal two-span frame with uncovered span-2 flip"),
        );
        let two_span_ev = LeaseEvidence {
            payload_base: two_span_frame.0.as_ptr().addr(),
            payload_align: 8,
            extent: 64,
            initialized_len: 64,
            generation: 4,
            access_class: LoanAccessClass::Held,
        };
        let span_err = admit_native_protected_in_place(
            &two_span_wire,
            &route_cfg,
            uuid,
            expected_stamp,
            None,
            &attrs.as_attributes_ref(),
            two_span_ev,
            &two_span_frame.0,
            EpochMs::from_millis(created_ms),
        )
        .expect_err("two-span wire must fail span count check");
        assert_eq!(
            span_err,
            NativeAdmissionError::VerifiedSpanCountMismatch {
                expected: NATIVE_COVERED_SPANS.len(),
                observed: 2,
            }
        );
        assert_ne!(span_err.refusal_tag(), "invalid_e2e_integrity");
        assert_eq!(span_err.refusal_tag(), "verified_span_count_mismatch");
    }
}
