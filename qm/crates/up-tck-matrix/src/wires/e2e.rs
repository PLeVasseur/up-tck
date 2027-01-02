// SPDX-License-Identifier: Apache-2.0

//! E2E Profile 1 sealing and fail-closed non-circular protected Publish
//! admission helpers shared by direct and Black-Channel safety endpoints.

use std::fmt;

use up_core::attributes::EncodingClass;
use up_core::time::EpochMs;
use up_core::wire::{WireCodec, decode_framed, encode_framed};
use up_core::{EncodingId, TopicAddress, UAttributes, UMessageType, UStatusCode, UUID, UUri};
use up_wire_e2e::{
    AdmitError, CanonicalEndpoint, DataId, E2eEnvelope, E2eError, E2eProfile1, FrameKind,
    Incarnation, OriginKind, ReplayRefusal, ReplayRoute, ReplayWindow, SequenceCounter,
    SequenceStamp, SlotExpectation, StartMillis,
};
use up_wire_protobuf_core::{OwnedStatus, ProtobufAttributesCodec, ProtobufStatusCodec};

use crate::wires::protobuf::{
    MAX_PAYLOAD_WIRE_LEN, PROTOBUF_ENCODING, build_publish_attributes, build_status_payload,
    encode_attributes_wire,
};

/// Deployment-assigned private-use payload encoding identifier (`0xF102`,
/// within `0xF000..=0xFFFE`, `EncodingClass::PrivateUse`) for serialized
/// Protobuf + E2E Profile 1 frames (`req~wire-e2e-serialized-distinct-encoding-id~1`).
///
/// Strictly distinct from plain [`PROTOBUF_ENCODING`] (`2`) and losslessly
/// represented by `ProtobufAttributesCodec` (`0xF102 < 65536`).
pub const PROTOBUF_E2E_PROFILE1_ENCODING: EncodingId = EncodingId(0xF102);

const _: () = {
    assert!(PROTOBUF_E2E_PROFILE1_ENCODING.0 != PROTOBUF_ENCODING.0);
    assert!(matches!(
        PROTOBUF_E2E_PROFILE1_ENCODING.class(),
        EncodingClass::PrivateUse
    ));
};

const PROBE_E2E_SEQ: u64 = 1;

pub(crate) fn derive_publish_data_id(uri: &UUri, route_resource: u16) -> Result<DataId, String> {
    let endpoint = CanonicalEndpoint {
        authority: uri.authority_bytes(),
        type_id: uri.uentity_type_id(),
        instance_id: uri.uentity_instance_id(),
        major_version: uri.uentity_major_version(),
        resource_id: uri.resource_id(),
    };
    DataId::derive_publish(endpoint, route_resource)
        .map_err(|err| format!("DataId::derive_publish failed: {err:?}"))
}

pub(crate) fn e2e_incarnation_for_nonce(nonce: u64) -> Result<Incarnation, String> {
    let start_ms = 10_000_u64.saturating_add(nonce & 0x00FF_FFFF);
    let entropy = u32::try_from((nonce >> 24) & 0xFFFF_FFFF)
        .map_err(|_| "incarnation entropy conversion failed".to_owned())?;
    let start =
        StartMillis::new(start_ms).map_err(|err| format!("StartMillis::new failed: {err:?}"))?;
    Ok(Incarnation::from_start(start, entropy))
}

pub(crate) fn e2e_stamp_for_nonce_and_counter(
    nonce: u64,
    counter_raw: u64,
) -> Result<SequenceStamp, String> {
    let incarnation = e2e_incarnation_for_nonce(nonce)?;
    let counter = SequenceCounter::new(counter_raw)
        .map_err(|err| format!("SequenceCounter::new failed: {err:?}"))?;
    Ok(SequenceStamp::new(counter, incarnation))
}

pub(crate) fn e2e_stamp_for_nonce(nonce: u64) -> Result<SequenceStamp, String> {
    e2e_stamp_for_nonce_and_counter(nonce, PROBE_E2E_SEQ)
}

/// Independently configured protected Publish route identity bound at setup
/// time; never derived from received untrusted frame metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedRouteConfig {
    pub(crate) expected_kind: UMessageType,
    pub(crate) declared_source: UUri,
    pub(crate) route_resource: u16,
    pub(crate) declared_data_id: DataId,
    pub(crate) protected_encoding: EncodingId,
}

impl ProtectedRouteConfig {
    pub(crate) fn for_publish_topic(
        declared_source: UUri,
        protected_encoding: EncodingId,
    ) -> Result<Self, String> {
        if protected_encoding.0 == PROTOBUF_ENCODING.0
            || !matches!(protected_encoding.class(), EncodingClass::PrivateUse)
        {
            return Err(format!(
                "protected encoding 0x{:04x} must be private-use (0xF000..=0xFFFE) and distinct from plain Protobuf encoding {}",
                protected_encoding.0, PROTOBUF_ENCODING.0
            ));
        }
        let _ = TopicAddress::new(&declared_source)
            .map_err(|err| format!("declared_source is not a valid Publish topic: {err:?}"))?;
        let route_resource = declared_source.resource_id();
        let declared_data_id = derive_publish_data_id(&declared_source, route_resource)?;
        Ok(Self {
            expected_kind: UMessageType::Publish,
            declared_source,
            route_resource,
            declared_data_id,
            protected_encoding,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProtectedAdmissionError {
    MetadataDecode(UStatusCode),
    InvalidAttributes(String),
    WrongMessageKind(Option<UMessageType>),
    UuidMismatch,
    UndeclaredSource,
    UnprotectedEncoding {
        expected: EncodingId,
        observed: Option<EncodingId>,
    },
    ExpiredTtl {
        created_ms: u64,
        ttl_ms: u32,
        now_ms: u64,
    },
    DataIdDerivationMismatch {
        declared: DataId,
        derived: Option<DataId>,
    },
    WrongDataId(E2eError),
    ReplayViolation(ReplayRefusal),
    E2eVerify(UStatusCode),
    VerifiedEnvelopeMismatch,
    InnerPayloadDecode(String),
}

impl ProtectedAdmissionError {
    pub(crate) const fn tag(&self) -> &'static str {
        match self {
            Self::MetadataDecode(_) => "metadata_decode",
            Self::InvalidAttributes(_) => "invalid_attributes",
            Self::WrongMessageKind(_) => "wrong_message_kind",
            Self::UuidMismatch => "uuid_mismatch",
            Self::UndeclaredSource => "undeclared_source",
            Self::UnprotectedEncoding { .. } => "unprotected_encoding",
            Self::ExpiredTtl { .. } => "expired_ttl",
            Self::DataIdDerivationMismatch { .. } => "data_id_mismatch",
            Self::WrongDataId(_) => "wrong_data_id",
            Self::ReplayViolation(ReplayRefusal::BelowFloor) => "replay_below_floor",
            Self::ReplayViolation(ReplayRefusal::OutOfWindow) => "replay_out_of_window",
            Self::ReplayViolation(ReplayRefusal::Duplicate) => "replay_duplicate",
            Self::ReplayViolation(ReplayRefusal::LateTopic) => "replay_late_topic",
            Self::ReplayViolation(ReplayRefusal::Stale) => "replay_stale",
            Self::ReplayViolation(ReplayRefusal::Retired) => "replay_retired",
            Self::ReplayViolation(ReplayRefusal::Older) => "replay_older",
            Self::ReplayViolation(ReplayRefusal::Contended) => "replay_contended",
            Self::E2eVerify(_) => "e2e_verify",
            Self::VerifiedEnvelopeMismatch => "verified_envelope_mismatch",
            Self::InnerPayloadDecode(_) => "inner_payload_decode",
        }
    }
}

impl fmt::Display for ProtectedAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataDecode(code) => {
                write!(f, "ProtobufAttributesCodec decode failed: {code:?}")
            }
            Self::InvalidAttributes(msg) => write!(f, "decoded UAttributes invalid: {msg}"),
            Self::WrongMessageKind(kind) => {
                write!(f, "expected Publish message kind, observed {kind:?}")
            }
            Self::UuidMismatch => write!(f, "decoded UUID did not match expected probe UUID"),
            Self::UndeclaredSource => {
                write!(f, "received source does not match configured route source")
            }
            Self::UnprotectedEncoding { expected, observed } => write!(
                f,
                "unprotected or unexpected encoding selector: expected 0x{:04x}, observed {:?}",
                expected.0, observed
            ),
            Self::ExpiredTtl {
                created_ms,
                ttl_ms,
                now_ms,
            } => write!(
                f,
                "protected message expired: now_ms={now_ms} > created_ms={created_ms} + ttl_ms={ttl_ms}"
            ),
            Self::DataIdDerivationMismatch { declared, derived } => write!(
                f,
                "derived Publish DataId {:?} disagrees with declared route DataId 0x{:08x}",
                derived, declared.raw
            ),
            Self::WrongDataId(err) => {
                write!(f, "E2E Profile 1 wire DataId refused: {err:?}")
            }
            Self::ReplayViolation(refusal) => {
                write!(f, "E2E Profile 1 replay window refused frame: {refusal:?}")
            }
            Self::E2eVerify(code) => write!(f, "E2E Profile 1 verification failed: {code:?}"),
            Self::VerifiedEnvelopeMismatch => {
                write!(f, "verified E2E stamp or DataId mismatch")
            }
            Self::InnerPayloadDecode(msg) => write!(f, "inner Protobuf payload invalid: {msg}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedProtectedFrame {
    pub(crate) data_id: DataId,
    pub(crate) encoding: EncodingId,
    pub(crate) inner_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedProtectedReplayFrame {
    pub(crate) data_id: DataId,
    pub(crate) encoding: EncodingId,
    pub(crate) stamp: SequenceStamp,
    pub(crate) inner_bytes: Vec<u8>,
}

/// Fail-closed protected Publish frame admission enforcing the distinct
/// protected encoding selector strictly before E2E framing or CRC-64/XZ
/// verification, checking TTL expiry (`now_ms > created_ms + ttl_ms`,
/// non-expiring when `ttl == 0`) before admission, and binding the sender
/// allowlist to the pre-configured route.
pub(crate) fn admit_protected_publish_frame_at(
    route: &ProtectedRouteConfig,
    expected_uuid: UUID,
    expected_stamp: SequenceStamp,
    metadata: &[u8],
    payload: &[u8],
    now: EpochMs,
) -> Result<AdmittedProtectedFrame, ProtectedAdmissionError> {
    let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(metadata, &mut decoded_attrs)
        .map_err(ProtectedAdmissionError::MetadataDecode)?;
    let attrs_ref = decoded_attrs.as_attributes_ref();
    attrs_ref
        .validate(true)
        .map_err(|err| ProtectedAdmissionError::InvalidAttributes(format!("{err:?}")))?;

    if attrs_ref.kind != Some(route.expected_kind) {
        return Err(ProtectedAdmissionError::WrongMessageKind(attrs_ref.kind));
    }
    if attrs_ref.id != Some(expected_uuid) {
        return Err(ProtectedAdmissionError::UuidMismatch);
    }
    let Some(source_uri) = attrs_ref.source else {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    };
    if source_uri != &route.declared_source {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    }

    // Refuse unprotected or unexpected encoding selectors strictly before E2E
    // framing / CRC-64/XZ verification.
    if attrs_ref.encoding != Some(route.protected_encoding) {
        return Err(ProtectedAdmissionError::UnprotectedEncoding {
            expected: route.protected_encoding,
            observed: attrs_ref.encoding,
        });
    }

    // Refuse expired messages before admitting or verifying delivery.
    if attrs_ref.is_expired_at(now) {
        let created_ms = attrs_ref.id.map_or(0, |id| id.timestamp_ms());
        return Err(ProtectedAdmissionError::ExpiredTtl {
            created_ms,
            ttl_ms: attrs_ref.ttl,
            now_ms: now.as_millis(),
        });
    }

    let derived_data_id =
        derive_publish_data_id(source_uri, route.route_resource).map_err(|_| {
            ProtectedAdmissionError::DataIdDerivationMismatch {
                declared: route.declared_data_id,
                derived: None,
            }
        })?;
    if derived_data_id != route.declared_data_id {
        return Err(ProtectedAdmissionError::DataIdDerivationMismatch {
            declared: route.declared_data_id,
            derived: Some(derived_data_id),
        });
    }

    let declared = [route.declared_data_id];
    let verified =
        E2eProfile1::verify_serialized(FrameKind::Topic, derived_data_id, &declared, payload)
            .map_err(|err| ProtectedAdmissionError::E2eVerify(err.to_status_code()))?;
    if verified.stamp() != expected_stamp || verified.data_id() != route.declared_data_id {
        return Err(ProtectedAdmissionError::VerifiedEnvelopeMismatch);
    }

    let envelope = E2eEnvelope::origin(
        OriginKind::Topic,
        route.declared_data_id,
        &declared,
        expected_stamp,
    );
    let mut decoded_status = OwnedStatus::<64>::EMPTY;
    decode_framed(
        &ProtobufStatusCodec::<64>,
        &envelope,
        payload,
        &mut decoded_status,
    )
    .map_err(|code| ProtectedAdmissionError::InnerPayloadDecode(format!("{code:?}")))?;
    if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
        return Err(ProtectedAdmissionError::InnerPayloadDecode(
            "decoded OwnedStatus unexpected".to_owned(),
        ));
    }

    Ok(AdmittedProtectedFrame {
        data_id: route.declared_data_id,
        encoding: route.protected_encoding,
        inner_bytes: verified.payload().to_vec(),
    })
}

/// Fail-closed protected Publish admission backed by a persistent
/// [`ReplayWindow`], enforcing encoding and TTL checks strictly before E2E
/// integrity/Data-ID verification and replay judgment so expiry, CRC
/// corruption, wrong Data-ID, and replay remain distinct and never mutate
/// the seeded replay window on refusal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_protected_publish_frame_with_replay_at(
    route: &ProtectedRouteConfig,
    expected_uuid: UUID,
    expected_incarnation: Incarnation,
    window: &mut Option<ReplayWindow>,
    metadata: &[u8],
    payload: &[u8],
    now: EpochMs,
) -> Result<AdmittedProtectedReplayFrame, ProtectedAdmissionError> {
    let mut decoded_attrs = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(metadata, &mut decoded_attrs)
        .map_err(ProtectedAdmissionError::MetadataDecode)?;
    let attrs_ref = decoded_attrs.as_attributes_ref();
    attrs_ref
        .validate(true)
        .map_err(|err| ProtectedAdmissionError::InvalidAttributes(format!("{err:?}")))?;

    if attrs_ref.kind != Some(route.expected_kind) {
        return Err(ProtectedAdmissionError::WrongMessageKind(attrs_ref.kind));
    }
    if attrs_ref.id != Some(expected_uuid) {
        return Err(ProtectedAdmissionError::UuidMismatch);
    }
    let Some(source_uri) = attrs_ref.source else {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    };
    if source_uri != &route.declared_source {
        return Err(ProtectedAdmissionError::UndeclaredSource);
    }
    if attrs_ref.encoding != Some(route.protected_encoding) {
        return Err(ProtectedAdmissionError::UnprotectedEncoding {
            expected: route.protected_encoding,
            observed: attrs_ref.encoding,
        });
    }
    if attrs_ref.is_expired_at(now) {
        let created_ms = attrs_ref.id.map_or(0, |id| id.timestamp_ms());
        return Err(ProtectedAdmissionError::ExpiredTtl {
            created_ms,
            ttl_ms: attrs_ref.ttl,
            now_ms: now.as_millis(),
        });
    }

    let derived_data_id =
        derive_publish_data_id(source_uri, route.route_resource).map_err(|_| {
            ProtectedAdmissionError::DataIdDerivationMismatch {
                declared: route.declared_data_id,
                derived: None,
            }
        })?;
    if derived_data_id != route.declared_data_id {
        return Err(ProtectedAdmissionError::DataIdDerivationMismatch {
            declared: route.declared_data_id,
            derived: Some(derived_data_id),
        });
    }

    let declared = [route.declared_data_id];
    let (verified_stamp, verified_payload) = match window {
        None => {
            let verified = E2eProfile1::verify_serialized(
                FrameKind::Topic,
                derived_data_id,
                &declared,
                payload,
            )
            .map_err(|err| match err {
                E2eError::UndeclaredId | E2eError::IdentityMismatch => {
                    ProtectedAdmissionError::WrongDataId(err)
                }
                other => ProtectedAdmissionError::E2eVerify(other.to_status_code()),
            })?;
            if verified.stamp().incarnation != expected_incarnation
                || verified.data_id() != route.declared_data_id
            {
                return Err(ProtectedAdmissionError::VerifiedEnvelopeMismatch);
            }
            let mut decoded_status = OwnedStatus::<64>::EMPTY;
            ProtobufStatusCodec::<64>
                .decode_into(verified.payload(), &mut decoded_status)
                .map_err(|code| ProtectedAdmissionError::InnerPayloadDecode(format!("{code:?}")))?;
            if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
                return Err(ProtectedAdmissionError::InnerPayloadDecode(
                    "decoded OwnedStatus unexpected".to_owned(),
                ));
            }
            let stamp = verified.stamp();
            let inner = verified.payload().to_vec();
            *window = Some(ReplayWindow::start(stamp.counter));
            (stamp, inner)
        }
        Some(win) => {
            let slot = SlotExpectation {
                route: ReplayRoute::Topic,
                incarnation: expected_incarnation,
                source_id: derived_data_id,
                declared: &declared,
            };
            let admitted = win.admit(slot, payload).map_err(|err| match err {
                AdmitError::Frame(e @ (E2eError::UndeclaredId | E2eError::IdentityMismatch)) => {
                    ProtectedAdmissionError::WrongDataId(e)
                }
                AdmitError::Frame(other) => {
                    ProtectedAdmissionError::E2eVerify(other.to_status_code())
                }
                AdmitError::OtherIncarnation(_) => {
                    ProtectedAdmissionError::VerifiedEnvelopeMismatch
                }
                AdmitError::Replay(refusal) => ProtectedAdmissionError::ReplayViolation(refusal),
            })?;
            let mut decoded_status = OwnedStatus::<64>::EMPTY;
            ProtobufStatusCodec::<64>
                .decode_into(admitted.payload(), &mut decoded_status)
                .map_err(|code| ProtectedAdmissionError::InnerPayloadDecode(format!("{code:?}")))?;
            if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
                return Err(ProtectedAdmissionError::InnerPayloadDecode(
                    "decoded OwnedStatus unexpected".to_owned(),
                ));
            }
            (admitted.verified().stamp(), admitted.payload().to_vec())
        }
    };

    Ok(AdmittedProtectedReplayFrame {
        data_id: route.declared_data_id,
        encoding: route.protected_encoding,
        stamp: verified_stamp,
        inner_bytes: verified_payload,
    })
}

pub(crate) struct SealedE2eWireFrame {
    pub(crate) meta_bytes: Vec<u8>,
    pub(crate) framed_payload: Vec<u8>,
    pub(crate) data_id: DataId,
}

pub(crate) struct SealStatusRequest<'a> {
    pub(crate) source_topic: &'a UUri,
    pub(crate) encoding: EncodingId,
    pub(crate) ttl_ms: u32,
    pub(crate) uuid: UUID,
    pub(crate) nonce: u64,
    pub(crate) status_prefix: &'a str,
}

pub(crate) struct SealStatusWithStampRequest<'a> {
    pub(crate) source_topic: &'a UUri,
    pub(crate) encoding: EncodingId,
    pub(crate) ttl_ms: u32,
    pub(crate) uuid: UUID,
    pub(crate) nonce: u64,
    pub(crate) status_prefix: &'a str,
    pub(crate) stamp: SequenceStamp,
    pub(crate) seal_data_id_override: Option<DataId>,
}

pub(crate) fn seal_protected_status_frame_with_stamp(
    req: &SealStatusWithStampRequest<'_>,
    label: &str,
) -> Result<SealedE2eWireFrame, String> {
    let attrs = build_publish_attributes(req.uuid, req.source_topic, req.encoding, req.ttl_ms)?;
    let meta_bytes = encode_attributes_wire(&attrs)?;
    let route_data_id = derive_publish_data_id(req.source_topic, req.source_topic.resource_id())?;
    let seal_data_id = req.seal_data_id_override.unwrap_or(route_data_id);
    let declared = [seal_data_id];
    let envelope = E2eEnvelope::origin(OriginKind::Topic, seal_data_id, &declared, req.stamp);
    let status = build_status_payload(req.status_prefix, req.nonce)?;

    let mut framed = [0_u8; MAX_PAYLOAD_WIRE_LEN];
    let framed_len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
        .map_err(|code| format!("{label} encode_framed failed: {code:?}"))?;
    let framed_payload = framed
        .get(..framed_len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("{label} framed slice bounds"))?;

    Ok(SealedE2eWireFrame {
        meta_bytes,
        framed_payload,
        data_id: seal_data_id,
    })
}

pub(crate) fn seal_protected_status_frame(
    req: &SealStatusRequest<'_>,
    label: &str,
) -> Result<SealedE2eWireFrame, String> {
    let stamp = e2e_stamp_for_nonce(req.nonce)?;
    seal_protected_status_frame_with_stamp(
        &SealStatusWithStampRequest {
            source_topic: req.source_topic,
            encoding: req.encoding,
            ttl_ms: req.ttl_ms,
            uuid: req.uuid,
            nonce: req.nonce,
            status_prefix: req.status_prefix,
            stamp,
            seal_data_id_override: None,
        },
        label,
    )
}

pub(crate) const fn topic_payload_flip_offset() -> usize {
    FrameKind::Topic.header_size()
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::{ReplyAddress, UAttributesRef};

    use crate::wires::protobuf::{build_topic_uri, fresh_uuid_v7, uuid_v7_at_ms};

    fn default_topic() -> UUri {
        build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("default topic")
    }

    fn default_route() -> ProtectedRouteConfig {
        ProtectedRouteConfig::for_publish_topic(default_topic(), PROTOBUF_E2E_PROFILE1_ENCODING)
            .expect("valid protected route")
    }

    fn seal_frame_with_ttl(
        source: &UUri,
        encoding: EncodingId,
        seal_data_id: DataId,
        uuid: UUID,
        nonce: u64,
        ttl_ms: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let attrs =
            build_publish_attributes(uuid, source, encoding, ttl_ms).expect("publish attrs");
        let meta = encode_attributes_wire(&attrs).expect("encode attrs");
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");
        let declared = [seal_data_id];
        let envelope = E2eEnvelope::origin(OriginKind::Topic, seal_data_id, &declared, stamp);
        let status = build_status_payload("up-tck-unit-e2e", nonce).expect("status");
        let mut framed = [0_u8; MAX_PAYLOAD_WIRE_LEN];
        let len = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut framed)
            .expect("encode_framed");
        (meta, framed[..len].to_vec())
    }

    fn seal_frame(
        source: &UUri,
        encoding: EncodingId,
        seal_data_id: DataId,
        uuid: UUID,
        nonce: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        seal_frame_with_ttl(source, encoding, seal_data_id, uuid, nonce, 5_000)
    }

    #[test]
    fn protected_route_config_enforces_private_use_distinct_encoding_and_codec_roundtrip() {
        let topic = default_topic();
        for rejected in [
            PROTOBUF_ENCODING,
            EncodingId::CONTRACT,
            EncodingId(0xE000),
            EncodingId(0xFFFF),
        ] {
            assert!(
                ProtectedRouteConfig::for_publish_topic(topic.clone(), rejected).is_err(),
                "protected route must reject encoding 0x{:04x}",
                rejected.0
            );
        }

        let route = default_route();
        assert_eq!(route.protected_encoding, PROTOBUF_E2E_PROFILE1_ENCODING);
        assert_ne!(route.protected_encoding, PROTOBUF_ENCODING);
        assert_eq!(route.protected_encoding.class(), EncodingClass::PrivateUse);

        let uuid = fresh_uuid_v7(0x101).expect("fresh uuid");
        let attrs = build_publish_attributes(uuid, &topic, PROTOBUF_E2E_PROFILE1_ENCODING, 5_000)
            .expect("attrs with 0xF102");
        let wire = encode_attributes_wire(&attrs).expect("encode 0xF102 attrs");
        let mut decoded = UAttributes::<0, 0>::EMPTY;
        ProtobufAttributesCodec::<0, 0>::CURRENT
            .decode_into(&wire, &mut decoded)
            .expect("decode 0xF102 attrs");
        assert_eq!(
            decoded.as_attributes_ref().encoding,
            Some(PROTOBUF_E2E_PROFILE1_ENCODING)
        );
    }

    #[test]
    fn retagged_plain_encoding_frame_is_rejected_before_crc_verification() {
        let route = default_route();
        let nonce = 0x0022_3344_u64;
        let uuid = fresh_uuid_v7(nonce).expect("fresh uuid");
        let now = EpochMs::from_millis(uuid.timestamp_ms());
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");

        let (retagged_meta, valid_e2e_payload) = seal_frame(
            &route.declared_source,
            PROTOBUF_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &retagged_meta,
                &valid_e2e_payload,
                now
            ),
            Err(ProtectedAdmissionError::UnprotectedEncoding {
                expected: PROTOBUF_E2E_PROFILE1_ENCODING,
                observed: Some(PROTOBUF_ENCODING),
            })
        );

        let mut corrupt_payload = valid_e2e_payload.clone();
        corrupt_payload[topic_payload_flip_offset()] ^= 0x01;
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &retagged_meta,
                &corrupt_payload,
                now
            ),
            Err(ProtectedAdmissionError::UnprotectedEncoding {
                expected: PROTOBUF_E2E_PROFILE1_ENCODING,
                observed: Some(PROTOBUF_ENCODING),
            })
        );

        let (protected_meta, _) = seal_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &protected_meta,
                &corrupt_payload,
                now
            ),
            Err(ProtectedAdmissionError::E2eVerify(UStatusCode::DATA_LOSS))
        );

        let ok = admit_protected_publish_frame_at(
            &route,
            uuid,
            stamp,
            &protected_meta,
            &valid_e2e_payload,
            now,
        )
        .expect("valid protected frame must be admitted");
        assert_eq!(ok.encoding, PROTOBUF_E2E_PROFILE1_ENCODING);
        assert_eq!(ok.data_id, route.declared_data_id);
        assert!(!ok.inner_bytes.is_empty());
    }

    #[test]
    fn protected_admission_enforces_exact_ttl_deadline_expiry_non_expiring_and_overflow_bounds() {
        let route = default_route();
        let nonce = 0x0088_99AA_u64;
        let created_ms = 1_798_851_970_454_u64;
        let ttl_ms = 500_u32;
        let uuid = uuid_v7_at_ms(created_ms, nonce);
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");

        let (meta, payload) = seal_frame_with_ttl(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
            ttl_ms,
        );
        let deadline_ms = created_ms + u64::from(ttl_ms);

        // Exact deadline (`now_ms == created_ms + ttl_ms`) must be admitted.
        let ok = admit_protected_publish_frame_at(
            &route,
            uuid,
            stamp,
            &meta,
            &payload,
            EpochMs::from_millis(deadline_ms),
        )
        .expect("exact deadline must be admitted");
        assert_eq!(ok.encoding, PROTOBUF_E2E_PROFILE1_ENCODING);
        assert_eq!(ok.data_id, route.declared_data_id);

        // 1 ms past deadline (`now_ms == created_ms + ttl_ms + 1`) must be refused.
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &meta,
                &payload,
                EpochMs::from_millis(deadline_ms + 1),
            ),
            Err(ProtectedAdmissionError::ExpiredTtl {
                created_ms,
                ttl_ms,
                now_ms: deadline_ms + 1,
            })
        );

        // Non-expiring (`ttl == 0`) must be admitted even at `u64::MAX`.
        let (meta_zero, payload_zero) = seal_frame_with_ttl(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
            0,
        );
        assert!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &meta_zero,
                &payload_zero,
                EpochMs::from_millis(u64::MAX),
            )
            .is_ok()
        );

        // Maximum 48-bit UUIDv7 timestamp + `u32::MAX` TTL must not overflow.
        let max_created = EpochMs::MAX_UUID_V7.as_millis();
        let max_uuid = uuid_v7_at_ms(max_created, nonce);
        let (max_meta, max_payload) = seal_frame_with_ttl(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            max_uuid,
            nonce,
            u32::MAX,
        );
        let max_deadline = max_created + u64::from(u32::MAX);
        assert!(
            admit_protected_publish_frame_at(
                &route,
                max_uuid,
                stamp,
                &max_meta,
                &max_payload,
                EpochMs::from_millis(max_deadline),
            )
            .is_ok()
        );
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                max_uuid,
                stamp,
                &max_meta,
                &max_payload,
                EpochMs::from_millis(max_deadline + 1),
            ),
            Err(ProtectedAdmissionError::ExpiredTtl {
                created_ms: max_created,
                ttl_ms: u32::MAX,
                now_ms: max_deadline + 1,
            })
        );
    }

    #[test]
    fn validly_sealed_off_topic_and_different_authority_senders_are_rejected() {
        let route = default_route();
        let nonce = 0x0055_6677_u64;
        let uuid = fresh_uuid_v7(nonce).expect("fresh uuid");
        let now = EpochMs::from_millis(uuid.timestamp_ms());
        let stamp = e2e_stamp_for_nonce(nonce).expect("stamp");

        let other_auth = build_topic_uri(b"veh.offtopic", 0x10AB, 1, 1, 0x8001).expect("other");
        let other_auth_data_id = derive_publish_data_id(&other_auth, 0x8001).expect("other dataid");
        assert_ne!(other_auth_data_id, route.declared_data_id);
        let (other_meta, other_payload) = seal_frame(
            &other_auth,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_auth_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(&route, uuid, stamp, &other_meta, &other_payload, now),
            Err(ProtectedAdmissionError::UndeclaredSource)
        );

        let other_res = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8002).expect("other res");
        let other_res_data_id = derive_publish_data_id(&other_res, 0x8002).expect("other res id");
        let (res_meta, res_payload) = seal_frame(
            &other_res,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_res_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(&route, uuid, stamp, &res_meta, &res_payload, now),
            Err(ProtectedAdmissionError::UndeclaredSource)
        );

        let (spoofed_meta, foreign_payload) = seal_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            other_auth_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(
                &route,
                uuid,
                stamp,
                &spoofed_meta,
                &foreign_payload,
                now
            ),
            Err(ProtectedAdmissionError::E2eVerify(
                UStatusCode::PERMISSION_DENIED
            ))
        );

        let sink_uri = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0).expect("reply sink");
        let notif_view = UAttributesRef::notification(
            uuid,
            TopicAddress::new(&route.declared_source).expect("topic addr"),
            ReplyAddress::new(&sink_uri).expect("reply addr"),
        )
        .expect("notification attrs")
        .with_encoding(PROTOBUF_E2E_PROFILE1_ENCODING);
        let mut notif_owned = UAttributes::<0, 0>::EMPTY;
        notif_owned
            .copy_from_raw_ref(&notif_view)
            .expect("copy notification");
        let notif_meta = encode_attributes_wire(&notif_owned).expect("encode notification");
        let (_, valid_payload) = seal_frame(
            &route.declared_source,
            PROTOBUF_E2E_PROFILE1_ENCODING,
            route.declared_data_id,
            uuid,
            nonce,
        );
        assert_eq!(
            admit_protected_publish_frame_at(&route, uuid, stamp, &notif_meta, &valid_payload, now),
            Err(ProtectedAdmissionError::WrongMessageKind(Some(
                UMessageType::Notification
            )))
        );
    }

    #[test]
    fn replay_window_protected_admission_distinguishes_replay_wrong_data_id_and_expiry() {
        let route = default_route();
        let seed_nonce = 0x0011_2233_4455_6677_u64;
        let inc = e2e_incarnation_for_nonce(seed_nonce).expect("incarnation");
        let created_ms = 1_798_851_970_000_u64;
        let ttl_ms = 5_000_u32;
        let uuid1 = uuid_v7_at_ms(created_ms, seed_nonce);
        let stamp1 = e2e_stamp_for_nonce_and_counter(seed_nonce, 1).expect("stamp1");
        let sealed1 = seal_protected_status_frame_with_stamp(
            &SealStatusWithStampRequest {
                source_topic: &route.declared_source,
                encoding: PROTOBUF_E2E_PROFILE1_ENCODING,
                ttl_ms,
                uuid: uuid1,
                nonce: seed_nonce,
                status_prefix: "up-tck-unit-replay",
                stamp: stamp1,
                seal_data_id_override: None,
            },
            "unit-replay-1",
        )
        .expect("seal1");

        let mut window: Option<ReplayWindow> = None;
        let ok1 = admit_protected_publish_frame_with_replay_at(
            &route,
            uuid1,
            inc,
            &mut window,
            &sealed1.meta_bytes,
            &sealed1.framed_payload,
            EpochMs::from_millis(created_ms + 100),
        )
        .expect("seed frame 1 admitted");
        assert_eq!(ok1.stamp.counter.get(), 1);
        let w = window.as_ref().expect("window seeded");
        assert_eq!(
            (w.floor().get(), w.high().get(), w.seen_mask()),
            (1, 1, u64::MAX)
        );

        // Unexpired duplicate replay of frame 1 is refused as ReplayViolation(Duplicate), window intact.
        let dup = admit_protected_publish_frame_with_replay_at(
            &route,
            uuid1,
            inc,
            &mut window,
            &sealed1.meta_bytes,
            &sealed1.framed_payload,
            EpochMs::from_millis(created_ms + 250),
        );
        assert_eq!(
            dup,
            Err(ProtectedAdmissionError::ReplayViolation(
                ReplayRefusal::Duplicate
            ))
        );
        let w = window.as_ref().expect("window intact after replay");
        assert_eq!(
            (w.floor().get(), w.high().get(), w.seen_mask()),
            (1, 1, u64::MAX)
        );

        // Expired replay of frame 1 is refused as ExpiredTtl strictly before ReplayViolation.
        let exp = admit_protected_publish_frame_with_replay_at(
            &route,
            uuid1,
            inc,
            &mut window,
            &sealed1.meta_bytes,
            &sealed1.framed_payload,
            EpochMs::from_millis(created_ms + u64::from(ttl_ms) + 1),
        );
        assert!(matches!(
            exp,
            Err(ProtectedAdmissionError::ExpiredTtl { .. })
        ));

        // Validly sealed frame under a wrong DataId at counter 2 is refused as WrongDataId, window intact.
        let other_topic = build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8002).expect("other topic");
        let wrong_id = derive_publish_data_id(&other_topic, 0x8002).expect("wrong data id");
        assert_ne!(wrong_id, route.declared_data_id);
        let uuid_wrong = uuid_v7_at_ms(created_ms + 300, seed_nonce ^ 0x22);
        let stamp2 = e2e_stamp_for_nonce_and_counter(seed_nonce, 2).expect("stamp2");
        let sealed_wrong = seal_protected_status_frame_with_stamp(
            &SealStatusWithStampRequest {
                source_topic: &route.declared_source,
                encoding: PROTOBUF_E2E_PROFILE1_ENCODING,
                ttl_ms,
                uuid: uuid_wrong,
                nonce: seed_nonce ^ 0x22,
                status_prefix: "up-tck-unit-wrong-did",
                stamp: stamp2,
                seal_data_id_override: Some(wrong_id),
            },
            "unit-wrong-did",
        )
        .expect("seal wrong");
        let wrong_res = admit_protected_publish_frame_with_replay_at(
            &route,
            uuid_wrong,
            inc,
            &mut window,
            &sealed_wrong.meta_bytes,
            &sealed_wrong.framed_payload,
            EpochMs::from_millis(created_ms + 400),
        );
        assert_eq!(
            wrong_res,
            Err(ProtectedAdmissionError::WrongDataId(E2eError::UndeclaredId))
        );
        let w = window.as_ref().expect("window intact after wrong data id");
        assert_eq!(
            (w.floor().get(), w.high().get(), w.seen_mask()),
            (1, 1, u64::MAX)
        );

        // Subsequent valid frame at the same counter 2 is cleanly admitted, advancing high 1 -> 2 with floor=1.
        let uuid2 = uuid_v7_at_ms(created_ms + 500, seed_nonce ^ 0x33);
        let sealed2 = seal_protected_status_frame_with_stamp(
            &SealStatusWithStampRequest {
                source_topic: &route.declared_source,
                encoding: PROTOBUF_E2E_PROFILE1_ENCODING,
                ttl_ms,
                uuid: uuid2,
                nonce: seed_nonce ^ 0x33,
                status_prefix: "up-tck-unit-followup",
                stamp: stamp2,
                seal_data_id_override: None,
            },
            "unit-followup-2",
        )
        .expect("seal2");
        let ok2 = admit_protected_publish_frame_with_replay_at(
            &route,
            uuid2,
            inc,
            &mut window,
            &sealed2.meta_bytes,
            &sealed2.framed_payload,
            EpochMs::from_millis(created_ms + 600),
        )
        .expect("valid follow-up at counter 2 admitted");
        assert_eq!(ok2.stamp.counter.get(), 2);
        let w = window.as_ref().expect("window advanced");
        assert_eq!((w.floor().get(), w.high().get()), (1, 2));
    }
}
