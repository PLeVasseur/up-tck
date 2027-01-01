// SPDX-License-Identifier: Apache-2.0

//! Protobuf `UAttributes` and `OwnedStatus` wire codec helpers for scenario
//! execution.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use up_core::wire::{WireCodec, decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, TopicAddress, UAttributes, UAttributesRef,
    UPriority, UStatusCode, UUID, UUri,
};
use up_wire_protobuf_core::{OwnedStatus, ProtobufAttributesCodec, ProtobufStatusCodec};

/// Registry-assigned plain Protobuf payload encoding identifier (`2`,
/// `UPAYLOAD_FORMAT_PROTOBUF`), used strictly for unprotected Protobuf payloads.
pub const PROTOBUF_ENCODING: EncodingId = EncodingId(2);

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

pub(crate) fn fresh_uuid_v7(nonce: u64) -> UUID {
    let raw_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x0190_e4c3_1a2b_u64, |d| {
            u64::try_from(d.as_millis()).unwrap_or(0x0190_e4c3_1a2b_u64) & 0x0000_FFFF_FFFF_FFFF
        });
    let ts_ms = if raw_ms == 0 {
        0x0190_e4c3_1a2b_u64
    } else {
        raw_ms
    };
    let rand_a = (nonce >> 48) & 0x0FFF;
    let msb = (ts_ms << 16) | 0x7000 | rand_a;
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    UUID::from_words(msb, lsb)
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
