// SPDX-License-Identifier: Apache-2.0

//! Mandatory compile-time and round-trip shipping SDK trait-spine verification.
//!
//! Names every advertised shipping SDK trait bound with its real shipping
//! concrete types so removing any trait implementation from an upstream crate
//! fails `cargo check --locked`.

use std::sync::Arc;

use up_core::frame::{AdmissionPath, RouteDirection, RouteSetup, RouteSpec, TransportOrigin};
use up_core::loopback::Loopback;
use up_core::wire::{decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, Rx, TopicAddress, Tx,
    UAttributes as CoreUAttributes, UMessage as CoreUMessage, UStatusCode, UUID, UUri, WireCodec,
    WireEnvelope, WireFormatId,
};
use up_rust::{
    AttributesCodec, AuthToken, TransportHandle, TransportIdentity, UAttributes as QmUAttributes,
    UStatus, UTransport, WireDecoder, WireEncoder,
};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};
use up_transport_zenoh::{ZenohTransport, ZenohTransportConfig};
use up_wire_e2e::{
    CanonicalEndpoint, CoveredFrame, CoveredSpan, DataId, DataIdTuple, E2eEnvelope, E2eError,
    E2eProfile1, FrameKind, Incarnation, OriginKind, ReplayWindow, SequenceCounter, SequenceStamp,
    StartMillis, VerifiedPayload, VerifiedSpans,
};
use up_wire_protobuf::ProtobufAttributesCodec as QmProtobufAttributesCodec;
use up_wire_protobuf_core::{
    OwnedMessage, OwnedStatus, PROTOBUF_WIRE_FORMAT_ID,
    ProtobufAttributesCodec as CoreProtobufAttributesCodec, ProtobufMessageCodec,
    ProtobufStatusCodec, ProtobufUUriCodec, ProtobufUuidCodec,
};

fn assert_core_tx<T: Tx>() {}
fn assert_core_rx<R: Rx>() {}
fn assert_qm_classic_transport<T: UTransport + TransportIdentity + Send + Sync + 'static>() {}
fn assert_qm_attributes_codec<
    C: AttributesCodec
        + WireEncoder<QmUAttributes>
        + WireDecoder<QmUAttributes>
        + Send
        + Sync
        + 'static,
>() {
}
fn assert_core_wire_codec<C: WireCodec<Message = M>, M>() {}
fn assert_core_wire_envelope<E: WireEnvelope>() {}

fn type_check_generic_tx_rx_driver<T: Tx, R: Rx>(
    tx: &mut T,
    rx: &mut R,
    topic: &UUri,
    format: WireFormatId,
) -> Result<(), UStatusCode> {
    let tx_setup = RouteSetup::new(
        AdmissionPath::DirectTrustedSealed,
        RouteDirection::SendOnly,
        1,
        256,
    )?;
    let rx_setup = RouteSetup::new(
        AdmissionPath::DirectTrustedSealed,
        RouteDirection::ReceiveOnly,
        1,
        256,
    )?;
    let tx_route = tx.prepare_tx(RouteSpec::new(topic, None, format), tx_setup)?;
    let rx_route = rx.prepare_rx(RouteSpec::new(topic, None, format), rx_setup)?;
    let mark = rx.drain_mark();
    if let Some(lease) = rx.poll(rx_route, mark)? {
        let _ = rx.lease_evidence(&lease)?;
        let _ = rx.payload(&lease)?;
        let _ = rx.release(lease);
    }
    tx.retire_tx(tx_route)?;
    rx.retire_rx(rx_route)?;
    Ok(())
}

fn type_check_zenoh_handle_and_codec_constructor(
    cfg: ZenohTransportConfig,
) -> Result<TransportHandle, UStatus> {
    let codec: Arc<dyn AttributesCodec> = Arc::new(QmProtobufAttributesCodec::CURRENT);
    let transport = ZenohTransport::open_with_codec(cfg, codec)
        .map_err(|err| UStatus::fail(up_rust::UCode::Internal, err.to_string()))?;
    let shared: Arc<ZenohTransport> = Arc::new(transport);
    let _dyn_transport: Arc<dyn UTransport> = Arc::clone(&shared) as Arc<dyn UTransport>;
    TransportHandle::new(shared.transport_id()).with_classic(shared)
}

type ShippingShmPublisher = Iceoryx2ShmPublisher<4, 128, 0, 0, CoreProtobufAttributesCodec<0, 0>>;
type ShippingShmSubscriber = Iceoryx2ShmSubscriber<4, 128, 0, 0, CoreProtobufAttributesCodec<0, 0>>;
type GenericTxRxDriverFn = fn(
    &mut ShippingShmPublisher,
    &mut ShippingShmSubscriber,
    &UUri,
    WireFormatId,
) -> Result<(), UStatusCode>;

fn assert_type_exists<T>() {}

#[test]
fn shipping_trait_spine_binds_all_advertised_traits_and_single_up_core_identity() {
    // 1. Safety transport binding (`up-transport-iceoryx2`) -> `up_core::{Tx, Rx}`.
    assert_core_tx::<ShippingShmPublisher>();
    assert_core_rx::<ShippingShmSubscriber>();
    assert_core_tx::<Loopback<2, 64, 0, 0>>();
    assert_core_rx::<Loopback<2, 64, 0, 0>>();
    let _: GenericTxRxDriverFn = type_check_generic_tx_rx_driver;

    // 2. QM Classic transport (`up-transport-zenoh`) -> `up_rust::{UTransport, TransportIdentity}`
    //    (where `TransportIdentity: Send + Sync + PortKind`).
    assert_qm_classic_transport::<ZenohTransport>();
    let _ = type_check_zenoh_handle_and_codec_constructor;

    // 3. QM Protobuf attributes codec (`up-wire-protobuf`) -> `up_rust::AttributesCodec`.
    assert_qm_attributes_codec::<QmProtobufAttributesCodec>();

    // 4. Safety Protobuf wire codecs (`up-wire-protobuf-core`) -> `up_core::WireCodec`.
    assert_core_wire_codec::<CoreProtobufAttributesCodec<0, 0>, CoreUAttributes<0, 0>>();
    assert_core_wire_codec::<ProtobufStatusCodec<64>, OwnedStatus<64>>();
    assert_core_wire_codec::<ProtobufUuidCodec, UUID>();
    assert_core_wire_codec::<ProtobufUUriCodec, UUri>();
    assert_core_wire_codec::<ProtobufMessageCodec<0, 0, 64>, OwnedMessage<0, 0, 64>>();

    // 5. E2E Profile 1 (`up-wire-e2e`) -> `up_core::WireEnvelope` and Profile 1 API types.
    assert_core_wire_envelope::<E2eEnvelope<'_>>();
    assert_core_wire_envelope::<NoEnvelope>();
    assert_type_exists::<DataId>();
    assert_type_exists::<DataIdTuple>();
    assert_type_exists::<CanonicalEndpoint<'_>>();
    assert_type_exists::<FrameKind>();
    assert_type_exists::<OriginKind>();
    assert_type_exists::<SequenceCounter>();
    assert_type_exists::<SequenceStamp>();
    assert_type_exists::<Incarnation>();
    assert_type_exists::<StartMillis>();
    assert_type_exists::<CoveredSpan>();
    assert_type_exists::<CoveredFrame<'_>>();
    assert_type_exists::<VerifiedPayload<'_>>();
    assert_type_exists::<VerifiedSpans<'_, '_>>();
    assert_type_exists::<ReplayWindow>();
    assert_type_exists::<E2eError>();

    // 6. Unified `up-core` type identity across all five pinned repositories.
    fn assert_same_core_uri(_: &up_core::UUri, _: &up_rust::UUri, _: &up_transport_zenoh::UUri) {}
    fn assert_same_wire_format_id(_: up_core::WireFormatId, _: up_rust::WireFormatId) {}

    let uri = UUri::new(
        AuthorityName::from_utf8_bytes(b"veh.tck").expect("authority"),
        EntityId::from_parts(0x10AB, 1),
        1,
        0x8001,
    )
    .expect("valid topic URI");
    assert_same_core_uri(&uri, &uri, &uri);
    assert_same_wire_format_id(
        PROTOBUF_WIRE_FORMAT_ID,
        up_wire_protobuf::PROTOBUF_WIRE_FORMAT_ID,
    );
}

#[test]
fn shipping_codecs_and_e2e_profile1_compose_over_core_and_qm_traits() {
    // Exercise `up_wire_protobuf::ProtobufAttributesCodec` via `Arc<dyn up_rust::AttributesCodec>`.
    let qm_codec: Arc<dyn AttributesCodec> = Arc::new(QmProtobufAttributesCodec::CURRENT);
    let id = UUID::from_words(0x0190_e4c3_1a2b_7000, 0x8000_0000_0000_0001);
    let caller: UUri = "/10AB/1/1/0".parse().expect("parse caller");
    let method: UUri = "//veh.tck/20CD/1/1/7".parse().expect("parse method");
    let topic: UUri = "//veh.tck/10AB/1/1/8001".parse().expect("parse topic");
    let token = AuthToken::try_new(b"Bearer spine-token").expect("token");
    let attrs = QmUAttributes::request(id, caller, method, 5_000)
        .expect("request attrs")
        .with_token(token)
        .with_encoding(EncodingId(2));
    let mut qm_wire = Vec::new();
    qm_codec.encode(&attrs, &mut qm_wire).expect("qm encode");
    let decoded = qm_codec.decode(&qm_wire).expect("qm decode");
    assert_eq!(decoded, attrs);

    // Exercise `up_wire_protobuf_core` + `up_wire_e2e::E2eEnvelope` via `up_core::wire`.
    let endpoint = CanonicalEndpoint {
        authority: topic.authority_bytes(),
        type_id: topic.uentity_type_id(),
        instance_id: topic.uentity_instance_id(),
        major_version: topic.uentity_major_version(),
        resource_id: topic.resource_id(),
    };
    let data_id = DataId::derive_publish(endpoint, topic.resource_id()).expect("derive data_id");
    let declared = [data_id];
    let stamp = SequenceStamp::new(
        SequenceCounter::new(1).expect("seq"),
        Incarnation::from_start(StartMillis::new(10_000).expect("start"), 0x1234),
    );
    let envelope = E2eEnvelope::origin(OriginKind::Topic, data_id, &declared, stamp);
    let status =
        OwnedStatus::<64>::with_message(UStatusCode::OK, Some("spine-ok")).expect("status");

    let mut buf = [0_u8; 256];
    let n = encode_framed(&ProtobufStatusCodec::<64>, &envelope, &status, &mut buf)
        .expect("encode_framed e2e");
    let verified = E2eProfile1::verify_serialized(FrameKind::Topic, data_id, &declared, &buf[..n])
        .expect("verify_serialized");
    assert_eq!(verified.data_id(), data_id);
    assert_eq!(verified.stamp(), stamp);

    let mut out_status = OwnedStatus::<64>::EMPTY;
    decode_framed(
        &ProtobufStatusCodec::<64>,
        &envelope,
        &buf[..n],
        &mut out_status,
    )
    .expect("decode_framed e2e");
    assert_eq!(out_status.message(), Some("spine-ok"));

    // Exercise `up_core::{Tx, Rx}` generically on `Loopback`.
    let mut bus = Loopback::<2, 256, 0, 0>::new(TransportOrigin(99));
    let setup = RouteSetup::new(
        AdmissionPath::DirectTrustedSealed,
        RouteDirection::Bidirectional,
        1,
        256,
    )
    .expect("setup");
    let route = bus
        .prepare_tx(RouteSpec::new(&topic, None, PROTOBUF_WIRE_FORMAT_ID), setup)
        .expect("prepare_tx");
    let msg = CoreUMessage::publish(id, TopicAddress::new(&topic).expect("topic addr"))
        .expect("publish msg")
        .with_payload(EncodingId(2), &buf[..n]);
    bus.send(route, &msg, PROTOBUF_WIRE_FORMAT_ID)
        .expect("generic Tx::send");
    let mark = bus.drain_mark();
    let seen = bus
        .recv(route, mark, |rx_msg| {
            Ok(rx_msg.payload().map(<[u8]>::len).unwrap_or(0))
        })
        .expect("generic Rx::recv");
    assert_eq!(seen, Some(n));
}
