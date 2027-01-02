// SPDX-License-Identifier: Apache-2.0

//! Protobuf `UAttributes` and `OwnedStatus` wire codec helpers for scenario
//! execution.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use up_core::time::EpochMs;
use up_core::wire::{WireCodec, decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, TopicAddress, UAttributes, UAttributesRef,
    UMessageType, UPriority, UStatusCode, UUID, UUri,
};
use up_wire_protobuf_core::{
    OwnedStatus, ProtobufAttributesCodec, ProtobufStatusCodec, read_tag, skip_field,
};

/// Registry-assigned plain Protobuf payload encoding identifier (`2`,
/// `UPAYLOAD_FORMAT_PROTOBUF`), used strictly for unprotected Protobuf payloads.
pub const PROTOBUF_ENCODING: EncodingId = EncodingId(2);

/// Largest known field number defined in the published `uprotocol.v1.UAttributes`
/// Protobuf schema (`1..=12`: `id`, `type`, `source`, `sink`, `priority`, `ttl`,
/// `permission_level`, `commstatus`, `reqid`, `token`, `traceparent`,
/// `payload_format`/`payload_encoding_id`).
pub(crate) const UATTRIBUTES_MAX_KNOWN_FIELD: u32 = 12;

pub(crate) const MAX_ATTRIBUTES_WIRE_LEN: usize = 128;
pub(crate) const MAX_PAYLOAD_WIRE_LEN: usize = 256;

/// Serializable canonical five-tuple identifying a Publish topic `UUri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopicFields {
    /// Canonical UTF-8 authority name.
    pub authority: String,
    /// uEntity type identifier.
    pub type_id: u16,
    /// uEntity instance identifier.
    pub instance_id: u16,
    /// uEntity major version.
    pub major_version: u8,
    /// Publish topic resource identifier.
    pub resource_id: u16,
}

impl TopicFields {
    /// Converts these fields into a validated `up_core::UUri`.
    pub(crate) fn to_uri(&self) -> Result<UUri, String> {
        build_topic_uri(
            self.authority.as_bytes(),
            self.type_id,
            self.instance_id,
            self.major_version,
            self.resource_id,
        )
    }

    /// Extracts canonical fields from an existing `up_core::UUri`.
    pub(crate) fn from_uri(uri: &UUri) -> Self {
        Self {
            authority: String::from_utf8_lossy(uri.authority_bytes()).into_owned(),
            type_id: uri.uentity_type_id(),
            instance_id: uri.uentity_instance_id(),
            major_version: uri.uentity_major_version(),
            resource_id: uri.resource_id(),
        }
    }
}

/// Returns the current Unix wall-clock timestamp in milliseconds as [`EpochMs`].
pub(crate) fn current_epoch_ms() -> Result<EpochMs, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("system wall clock predates UNIX_EPOCH: {err}"))?
        .as_millis();
    let raw = u64::try_from(millis)
        .map_err(|_| "system wall clock milliseconds exceed u64".to_owned())?;
    Ok(EpochMs::from_millis(raw))
}

/// Builds a valid UUIDv7 carrying the 48-bit Unix millisecond timestamp `ts_ms`.
pub(crate) fn uuid_v7_at_ms(ts_ms: u64, nonce: u64) -> UUID {
    let masked_ms = ts_ms & 0x0000_FFFF_FFFF_FFFF;
    let rand_a = (nonce >> 48) & 0x0FFF;
    let msb = (masked_ms << 16) | 0x7000 | rand_a;
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    UUID::from_words(msb, lsb)
}

pub(crate) fn fresh_uuid_v7(nonce: u64) -> Result<UUID, String> {
    let raw_ms = current_epoch_ms()?.as_millis() & 0x0000_FFFF_FFFF_FFFF;
    if raw_ms == 0 {
        return Err("system wall clock timestamp must be > 0 for UUIDv7".to_owned());
    }
    Ok(uuid_v7_at_ms(raw_ms, nonce))
}

pub(crate) fn build_topic_uri(
    authority: &[u8],
    type_id: u16,
    instance_id: u16,
    major_version: u8,
    resource_id: u16,
) -> Result<UUri, String> {
    let auth = AuthorityName::from_utf8_bytes(authority)
        .map_err(|err| format!("authority invalid: {err:?}"))?;
    UUri::new(
        auth,
        EntityId::from_parts(type_id, instance_id),
        major_version,
        resource_id,
    )
    .map_err(|err| format!("topic UUri invalid: {err:?}"))
}

pub(crate) fn build_publish_attributes(
    uuid: UUID,
    topic: &UUri,
    encoding: EncodingId,
    ttl_ms: u32,
) -> Result<UAttributes<0, 0>, String> {
    let topic_addr =
        TopicAddress::new(topic).map_err(|err| format!("TopicAddress::new failed: {err:?}"))?;
    let view = UAttributesRef::publish(uuid, topic_addr)
        .map_err(|err| format!("UAttributesRef::publish failed: {err:?}"))?
        .with_priority(UPriority::CS1)
        .with_ttl(ttl_ms)
        .with_encoding(encoding);
    view.validate(true)
        .map_err(|err| format!("UAttributesRef::validate failed: {err:?}"))?;
    let mut owned = UAttributes::<0, 0>::EMPTY;
    owned
        .copy_from_raw_ref(&view)
        .map_err(|err| format!("UAttributes::copy_from_raw_ref failed: {err:?}"))?;
    Ok(owned)
}

pub(crate) fn encode_attributes_wire(attrs: &UAttributes<0, 0>) -> Result<Vec<u8>, String> {
    let mut buf = [0_u8; MAX_ATTRIBUTES_WIRE_LEN];
    let len = encode_framed(
        &ProtobufAttributesCodec::<0, 0>::CURRENT,
        &NoEnvelope,
        attrs,
        &mut buf,
    )
    .map_err(|code| format!("encode_framed(ProtobufAttributesCodec) failed: {code:?}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "encoded attributes slice out of bounds".to_owned())
}

pub(crate) fn decode_attributes_wire(
    metadata: &[u8],
    label: &str,
) -> Result<UAttributes<0, 0>, String> {
    let mut decoded = UAttributes::<0, 0>::EMPTY;
    ProtobufAttributesCodec::<0, 0>::CURRENT
        .decode_into(metadata, &mut decoded)
        .map_err(|code| format!("{label} ProtobufAttributesCodec decode failed: {code:?}"))?;
    Ok(decoded)
}

/// Validates that `suffix` is non-empty and consists strictly of one or more
/// well-formed Protobuf fields (parsed via proved `up_wire_protobuf_core`
/// [`read_tag`] and [`skip_field`]) whose field numbers are ALL absent from
/// the `uprotocol.v1.UAttributes` schema (`> 12` and outside the Protobuf
/// reserved field range `19000..=19999`), with zero unconsumed trailing bytes.
pub(crate) fn verify_unknown_uattributes_suffix(suffix: &[u8]) -> Result<usize, String> {
    if suffix.is_empty() {
        return Err("missing trailing unknown Protobuf field bytes".to_owned());
    }
    let mut offset = 0_usize;
    let mut field_count = 0_usize;
    while offset < suffix.len() {
        let rest = &suffix[offset..];
        let Some((tag, key_len)) = read_tag(rest) else {
            return Err(format!(
                "malformed Protobuf tag in unknown-metadata suffix at byte offset {offset}"
            ));
        };
        let field_num = tag.field_number();
        if field_num <= UATTRIBUTES_MAX_KNOWN_FIELD {
            return Err(format!(
                "suffix field #{field_num} at offset {offset} is a known UAttributes schema field (1..={UATTRIBUTES_MAX_KNOWN_FIELD}), not an unknown field"
            ));
        }
        if (19_000..=19_999).contains(&field_num) {
            return Err(format!(
                "suffix field #{field_num} at offset {offset} falls in Protobuf reserved range 19000..=19999"
            ));
        }
        let body = &rest[key_len..];
        let body_len = skip_field(field_num, tag.wire_type(), body).map_err(|err| {
            format!(
                "malformed Protobuf field #{field_num} body (wire_type={}) at offset {offset}: {err}",
                tag.wire_type()
            )
        })?;
        offset = offset
            .checked_add(key_len)
            .and_then(|n| n.checked_add(body_len))
            .ok_or_else(|| "unknown-metadata suffix offset overflow".to_owned())?;
        field_count = field_count.saturating_add(1);
    }
    if field_count == 0 {
        return Err("unknown-metadata suffix contained 0 fields".to_owned());
    }
    Ok(field_count)
}

pub(crate) fn build_status_payload(prefix: &str, nonce: u64) -> Result<OwnedStatus<64>, String> {
    let text = format!("{prefix}-{nonce:016x}");
    OwnedStatus::<64>::with_message(UStatusCode::OK, Some(&text))
        .map_err(|code| format!("OwnedStatus::with_message failed: {code:?}"))
}

pub(crate) fn encode_plain_status_wire(prefix: &str, nonce: u64) -> Result<Vec<u8>, String> {
    let status = build_status_payload(prefix, nonce)?;
    let mut buf = [0_u8; MAX_PAYLOAD_WIRE_LEN];
    let len = encode_framed(&ProtobufStatusCodec::<64>, &NoEnvelope, &status, &mut buf)
        .map_err(|code| format!("encode_framed(ProtobufStatusCodec) failed: {code:?}"))?;
    buf.get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "encoded status slice out of bounds".to_owned())
}

pub(crate) fn decode_and_verify_plain_status(payload: &[u8], label: &str) -> Result<(), String> {
    let mut decoded_status = OwnedStatus::<64>::EMPTY;
    decode_framed(
        &ProtobufStatusCodec::<64>,
        &NoEnvelope,
        payload,
        &mut decoded_status,
    )
    .map_err(|code| format!("{label} ProtobufStatusCodec decode failed: {code:?}"))?;
    if decoded_status.code() != UStatusCode::OK || decoded_status.message().is_none() {
        return Err(format!("{label} decoded OwnedStatus unexpected"));
    }
    Ok(())
}

pub(crate) fn trigger_undersized_attributes_codec_error(
    attrs: &UAttributes<0, 0>,
) -> Result<(), String> {
    let mut undersized = [0_u8; 4];
    if ProtobufAttributesCodec::<0, 0>::CURRENT
        .encode(attrs, &mut undersized)
        .is_ok()
    {
        return Err("expected codec error on undersized buffer during abort fault".to_owned());
    }
    Ok(())
}

/// Expected route and identity parameters for fail-closed plain Publish admission.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PlainRouteExpectation<'a> {
    pub(crate) expected_uuid: UUID,
    pub(crate) expected_topic: &'a UUri,
    pub(crate) expected_encoding: EncodingId,
}

/// Typed refusal reasons on plain Publish admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlainAdmissionError {
    MetadataDecode(String),
    InvalidAttributes(String),
    AttributeMismatch,
    ExpiredTtl {
        created_ms: u64,
        ttl_ms: u32,
        now_ms: u64,
    },
    PayloadDecode(String),
}

impl fmt::Display for PlainAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetadataDecode(msg) => write!(f, "{msg}"),
            Self::InvalidAttributes(msg) => write!(f, "attributes invalid: {msg}"),
            Self::AttributeMismatch => write!(f, "decoded UAttributes mismatch"),
            Self::ExpiredTtl {
                created_ms,
                ttl_ms,
                now_ms,
            } => write!(
                f,
                "message expired: now_ms={now_ms} > created_ms={created_ms} + ttl_ms={ttl_ms}"
            ),
            Self::PayloadDecode(msg) => write!(f, "{msg}"),
        }
    }
}

/// Fail-closed plain Publish admission checking wire `UAttributes`, identity,
/// TTL expiry (`now_ms > created_ms + ttl_ms`, non-expiring when `ttl == 0`),
/// and inner Protobuf payload decoding at an explicit wall-clock instant `now`.
pub(crate) fn admit_plain_publish_frame_at(
    expected: &PlainRouteExpectation<'_>,
    metadata: &[u8],
    payload: &[u8],
    now: EpochMs,
    label: &str,
) -> Result<(), PlainAdmissionError> {
    let decoded =
        decode_attributes_wire(metadata, label).map_err(PlainAdmissionError::MetadataDecode)?;
    let attrs = decoded.as_attributes_ref();
    attrs
        .validate(true)
        .map_err(|err| PlainAdmissionError::InvalidAttributes(format!("{err:?}")))?;
    if attrs.kind != Some(UMessageType::Publish)
        || attrs.id != Some(expected.expected_uuid)
        || attrs.source != Some(expected.expected_topic)
        || attrs.encoding != Some(expected.expected_encoding)
    {
        return Err(PlainAdmissionError::AttributeMismatch);
    }
    if attrs.is_expired_at(now) {
        let created_ms = attrs.id.map_or(0, |id| id.timestamp_ms());
        return Err(PlainAdmissionError::ExpiredTtl {
            created_ms,
            ttl_ms: attrs.ttl,
            now_ms: now.as_millis(),
        });
    }
    decode_and_verify_plain_status(payload, label).map_err(PlainAdmissionError::PayloadDecode)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_topic() -> UUri {
        build_topic_uri(b"veh.tck", 0x10AB, 1, 1, 0x8001).expect("topic")
    }

    #[test]
    fn plain_admission_enforces_exact_ttl_deadline_expiry_non_expiring_and_overflow_bounds() {
        let topic = test_topic();
        let created_ms = 1_798_851_970_454_u64;
        let uuid = uuid_v7_at_ms(created_ms, 0x1234);
        let ttl_ms = 500_u32;
        let attrs =
            build_publish_attributes(uuid, &topic, PROTOBUF_ENCODING, ttl_ms).expect("attrs");
        let meta = encode_attributes_wire(&attrs).expect("meta");
        let payload = encode_plain_status_wire("up-tck-ttl-plain", 0x1234).expect("payload");
        let expect = PlainRouteExpectation {
            expected_uuid: uuid,
            expected_topic: &topic,
            expected_encoding: PROTOBUF_ENCODING,
        };

        // Exact deadline (`now_ms == created_ms + ttl_ms`) must be admitted.
        let deadline_ms = created_ms + u64::from(ttl_ms);
        assert_eq!(
            admit_plain_publish_frame_at(
                &expect,
                &meta,
                &payload,
                EpochMs::from_millis(deadline_ms),
                "unit-plain"
            ),
            Ok(())
        );

        // 1 ms past deadline (`now_ms == created_ms + ttl_ms + 1`) must be refused.
        assert_eq!(
            admit_plain_publish_frame_at(
                &expect,
                &meta,
                &payload,
                EpochMs::from_millis(deadline_ms + 1),
                "unit-plain"
            ),
            Err(PlainAdmissionError::ExpiredTtl {
                created_ms,
                ttl_ms,
                now_ms: deadline_ms + 1,
            })
        );

        // Non-expiring (`ttl == 0`) must never expire even at `u64::MAX`.
        let attrs_zero =
            build_publish_attributes(uuid, &topic, PROTOBUF_ENCODING, 0).expect("attrs ttl=0");
        let meta_zero = encode_attributes_wire(&attrs_zero).expect("meta ttl=0");
        assert_eq!(
            admit_plain_publish_frame_at(
                &expect,
                &meta_zero,
                &payload,
                EpochMs::from_millis(u64::MAX),
                "unit-plain"
            ),
            Ok(())
        );

        // Maximum 48-bit UUIDv7 timestamp + `u32::MAX` TTL must not overflow.
        let max_created = EpochMs::MAX_UUID_V7.as_millis();
        let max_uuid = uuid_v7_at_ms(max_created, 0x5678);
        let max_attrs = build_publish_attributes(max_uuid, &topic, PROTOBUF_ENCODING, u32::MAX)
            .expect("max attrs");
        let max_meta = encode_attributes_wire(&max_attrs).expect("max meta");
        let max_expect = PlainRouteExpectation {
            expected_uuid: max_uuid,
            expected_topic: &topic,
            expected_encoding: PROTOBUF_ENCODING,
        };
        let max_deadline = max_created + u64::from(u32::MAX);
        assert_eq!(
            admit_plain_publish_frame_at(
                &max_expect,
                &max_meta,
                &payload,
                EpochMs::from_millis(max_deadline),
                "unit-plain-max"
            ),
            Ok(())
        );
        assert_eq!(
            admit_plain_publish_frame_at(
                &max_expect,
                &max_meta,
                &payload,
                EpochMs::from_millis(max_deadline + 1),
                "unit-plain-max"
            ),
            Err(PlainAdmissionError::ExpiredTtl {
                created_ms: max_created,
                ttl_ms: u32::MAX,
                now_ms: max_deadline + 1,
            })
        );
    }

    #[test]
    fn verify_unknown_uattributes_suffix_accepts_unknown_and_rejects_known_or_malformed() {
        // Field #99 varint 1 (`[0x98, 0x06, 0x01]`): accepted.
        assert_eq!(
            verify_unknown_uattributes_suffix(&[0x98, 0x06, 0x01]),
            Ok(1)
        );
        // Field #100 length-delimited 2 bytes (`[0xa2, 0x06, 0x02, 0xab, 0xcd]`) + field #13 fixed32: accepted.
        assert_eq!(
            verify_unknown_uattributes_suffix(&[
                0xa2, 0x06, 0x02, 0xab, 0xcd, 0x6d, 0x01, 0x02, 0x03, 0x04
            ]),
            Ok(2)
        );

        // Empty suffix (no trailing unknown field): rejected.
        assert!(verify_unknown_uattributes_suffix(&[]).is_err());

        // Duplicate known TTL field #6 = 5000 (`[0x30, 0x88, 0x27]`): rejected.
        let dup_ttl = verify_unknown_uattributes_suffix(&[0x30, 0x88, 0x27])
            .expect_err("duplicate known TTL field must fail");
        assert!(dup_ttl.contains("#6"), "{dup_ttl}");

        // Every known UAttributes schema field 1..=12 rejected.
        for field_num in 1_u8..=12 {
            let tag = field_num << 3; // wire_type 0 varint
            assert!(
                verify_unknown_uattributes_suffix(&[tag, 0x01]).is_err(),
                "known field #{field_num} must be rejected"
            );
        }

        // Mixed [unknown, known] and [known, unknown] suffixes rejected.
        assert!(verify_unknown_uattributes_suffix(&[0x98, 0x06, 0x01, 0x30, 0x88, 0x27]).is_err());
        assert!(verify_unknown_uattributes_suffix(&[0x30, 0x88, 0x27, 0x98, 0x06, 0x01]).is_err());

        // Protobuf reserved range field #19000 ((19000 << 3) | 0 = 152000 -> [0xc0, 0xa3, 0x09]): rejected.
        assert!(verify_unknown_uattributes_suffix(&[0xc0, 0xa3, 0x09, 0x01]).is_err());

        // Malformed / truncated bodies, reserved wire types, standalone end-group, field 0: rejected.
        for malformed in [
            &[0x98_u8, 0x06][..],          // truncated varint body
            &[0xa2, 0x06, 0x05, 0x01][..], // truncated length-delimited
            &[0x9e, 0x06, 0x01][..],       // reserved wire type 6
            &[0x9f, 0x06, 0x01][..],       // reserved wire type 7
            &[0x9c, 0x06][..],             // standalone end-group (wire type 4)
            &[0x00, 0x01][..],             // invalid field 0
        ] {
            assert!(
                verify_unknown_uattributes_suffix(malformed).is_err(),
                "malformed suffix {malformed:02x?} must be rejected"
            );
        }
    }
}
