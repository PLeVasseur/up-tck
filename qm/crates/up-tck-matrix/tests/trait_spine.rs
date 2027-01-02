// SPDX-License-Identifier: Apache-2.0

//! Mandatory compile-time and round-trip shipping SDK trait-spine verification.
//!
//! Names every advertised shipping SDK trait bound with its real shipping
//! concrete types so removing any trait implementation from an upstream crate
//! fails `cargo check --locked`.

use std::sync::Arc;

use up_core::frame::{
    AdmissionPath, LeaseEvidence, LoanAccessClass, RouteDirection, RouteSetup, RouteSpec,
    TransportOrigin,
};
use up_core::loopback::Loopback;
use up_core::wire::{decode_framed, encode_framed};
use up_core::{
    AuthorityName, EncodingId, EntityId, NoEnvelope, Rx, TopicAddress, Tx,
    UAttributes as CoreUAttributes, UCode, UMessage as CoreUMessage, UStatusCode, UUID, UUri,
    WireCodec, WireEnvelope, WireFormatId,
};
use up_rust::{
    AttributesCodec, AuthToken, TransportHandle, TransportIdentity, UAttributes as QmUAttributes,
    UStatus, UTransport, WireDecoder, WireEncoder,
};
use up_streamer::{
    ClassicInboxListener, ClassicToShmBinding, ClassicToShmDrainError, ClassicToShmDriver,
    ClassicToShmSummary, CoreAttributesCodec, ForwardOneFuture, ShmToClassicBinding,
    ShmToClassicDriver, StreamerConfig, StreamerEngine,
};
use up_streamer_core::{
    CarrierLeg, CoverageChange, DriverError, ForwardDriver, ForwardStep, ForwardingBinding,
    LoanAccess, MetadataEvidence, NativeIdentity, OverflowStrategy, PayloadPolicy, ProtectionClaim,
    QueuePolicy, RetryCodes, RetryPolicy, RouteDescriptor, RouteLimits, RoutePath, StepFault,
    UStreamerKernel, ValidatedStreamerConfig,
};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};
use up_transport_zenoh::{ZenohTransport, ZenohTransportConfig};
use up_wire_e2e::{
    CanonicalEndpoint, CoveredFrame, CoveredSpan, DataId, DataIdTuple, E2eEnvelope, E2eError,
    E2eProfile1, FrameKind, Incarnation, OriginKind, ReplayWindow, SequenceCounter, SequenceStamp,
    StartMillis, VerifiedPayload, VerifiedSpans,
};
use up_wire_native::{
    AccessEvidence, AccessPath, AdmittedArrival, ArrivalFrame, DeclarationCheck, EncodingEvidence,
    ExtentCeiling, FieldSpan, LayoutAgreement, LayoutEvidence, NativeLayout, NativeLease,
    NativeProfile, NativeWire, PayloadPresence, PeerCompatibility, ProtectedLease, RegistryState,
    ReturnStatus, ReturnTiming, ScreenCheck, SharingMode, WaitPolicy, WireSetup, WriterEvidence,
    WriterRequirement,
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
type SafetyStreamerKernel = UStreamerKernel<1, 4, 2, 0, 1>;
type GenericForwardDriverFn = fn(
    &mut SafetyStreamerKernel,
    &mut ShippingShmSubscriber,
    &mut ShippingShmPublisher,
    ForwardingBinding,
) -> Result<ForwardStep, DriverError>;
fn type_check_forward_driver<I: Rx, E: Tx>(
    kernel: &mut SafetyStreamerKernel,
    ingress: &mut I,
    egress: &mut E,
    binding: ForwardingBinding,
) -> Result<ForwardStep, DriverError> {
    let mark = ingress.drain_mark();
    let mut driver = ForwardDriver::new(kernel, ingress, egress);
    driver.forward_one(binding, mark, None)
}

fn type_check_qm_shm_to_classic<'a, I: Rx, E: UTransport + ?Sized, C: AttributesCodec + ?Sized>(
    driver: &'a mut ShmToClassicDriver<'a, E, C, 1, 4, 2, 0, 1>,
    ingress: &mut I,
    binding: &ShmToClassicBinding,
) -> ForwardOneFuture<'a, E, 1, 4, 2, 0, 1> {
    let mark = ingress.drain_mark();
    driver.forward_one(ingress, binding, mark, None)
}

fn type_check_qm_classic_to_shm<E: Tx, C: AttributesCodec + ?Sized>(
    kernel: &mut SafetyStreamerKernel,
    egress: &mut E,
    codec: &C,
    binding: ClassicToShmBinding,
    inbox: &ClassicInboxListener,
) -> Result<ClassicToShmSummary, ClassicToShmDrainError> {
    let mut driver = ClassicToShmDriver::new(kernel, egress);
    driver.drain_inbox(binding, codec, inbox, 1, None)
}

fn classify_step_fault_exhaustive(fault: StepFault) -> &'static str {
    match fault {
        StepFault::IngressPoll(_) => "ingress_poll",
        StepFault::IngressInspect(_) => "ingress_inspect",
        StepFault::IngressInspectAfterAdmission { .. } => "ingress_inspect_after_admission",
        StepFault::IngressRead { .. } => "ingress_read",
        StepFault::Kernel(_) => "kernel",
        StepFault::RouteMismatch { .. } => "route_mismatch",
        StepFault::UnexpectedKernelState => "unexpected_kernel_state",
        StepFault::EgressAbort { .. } => "egress_abort",
        StepFault::ForeignToken { .. } => "foreign_token",
    }
}

fn assert_type_exists<T>() {}

#[test]
fn shipping_trait_spine_binds_all_advertised_traits_and_single_up_core_identity() {
    // 1. Safety transport binding (`up-transport-iceoryx2`) -> `up_core::{Tx, Rx}`.
    assert_core_tx::<ShippingShmPublisher>();
    assert_core_rx::<ShippingShmSubscriber>();
    assert_core_tx::<Loopback<2, 64, 0, 0>>();
    assert_core_rx::<Loopback<2, 64, 0, 0>>();
    let _: GenericTxRxDriverFn = type_check_generic_tx_rx_driver;

    // 2. Safety streamer (`up-streamer-core`) and QM mixed-leg drivers (`up-streamer`)
    //    bound generically over `Iceoryx2ShmSubscriber` / `Iceoryx2ShmPublisher`,
    //    `ZenohTransport` (`Arc<dyn UTransport>`), and `ProtobufAttributesCodec` (`AttributesCodec`).
    let _: GenericForwardDriverFn = type_check_forward_driver;
    let _ = ShmToClassicDriver::<dyn UTransport, dyn AttributesCodec, 1, 4, 2, 0, 1>::new;
    let _ =
        type_check_qm_shm_to_classic::<ShippingShmSubscriber, dyn UTransport, dyn AttributesCodec>;
    let _ = type_check_qm_shm_to_classic::<
        ShippingShmSubscriber,
        ZenohTransport,
        QmProtobufAttributesCodec,
    >;
    let _ = type_check_qm_classic_to_shm::<ShippingShmPublisher, dyn AttributesCodec>;
    let _ = type_check_qm_classic_to_shm::<ShippingShmPublisher, QmProtobufAttributesCodec>;
    assert_type_exists::<ValidatedStreamerConfig<1, 4, 2, 0, 1>>();
    assert_type_exists::<
        ForwardDriver<'_, ShippingShmSubscriber, ShippingShmPublisher, 1, 4, 2, 0, 1>,
    >();
    assert_type_exists::<
        ShmToClassicDriver<'_, ZenohTransport, QmProtobufAttributesCodec, 1, 4, 2, 0, 1>,
    >();
    assert_type_exists::<ClassicToShmDriver<'_, ShippingShmPublisher, 1, 4, 2, 0, 1>>();
    assert_type_exists::<ClassicInboxListener>();
    assert_type_exists::<StreamerEngine>();
    assert_type_exists::<StreamerConfig>();
    assert_qm_attributes_codec::<CoreAttributesCodec<CoreProtobufAttributesCodec<0, 0>, 0, 0>>();
    assert_eq!(
        classify_step_fault_exhaustive(StepFault::IngressInspectAfterAdmission {
            route: 1,
            ordinal: 0,
            attempts: 0,
            status: UStatusCode::DATA_LOSS,
        }),
        "ingress_inspect_after_admission"
    );
    assert_eq!(
        classify_step_fault_exhaustive(StepFault::IngressRead {
            route: 1,
            ordinal: 0,
            attempts: 1,
            status: UStatusCode::DATA_LOSS,
        }),
        "ingress_read"
    );

    // 3. Safety native wire (`up-wire-native`) -> unified with `up-core` and `up-wire-e2e`.
    assert_type_exists::<NativeWire>();
    assert_type_exists::<ArrivalFrame>();
    assert_type_exists::<AdmittedArrival<'_, '_>>();
    assert_type_exists::<NativeLease>();
    assert_type_exists::<ProtectedLease<'_, '_>>();

    // 4. QM Classic transport (`up-transport-zenoh`) -> `up_rust::{UTransport, TransportIdentity}`
    //    (where `TransportIdentity: Send + Sync + PortKind`).
    assert_qm_classic_transport::<ZenohTransport>();
    let _ = type_check_zenoh_handle_and_codec_constructor;

    // 5. QM Protobuf attributes codec (`up-wire-protobuf`) -> `up_rust::AttributesCodec`.
    assert_qm_attributes_codec::<QmProtobufAttributesCodec>();

    // 6. Safety Protobuf wire codecs (`up-wire-protobuf-core`) -> `up_core::WireCodec`.
    assert_core_wire_codec::<CoreProtobufAttributesCodec<0, 0>, CoreUAttributes<0, 0>>();
    assert_core_wire_codec::<ProtobufStatusCodec<64>, OwnedStatus<64>>();
    assert_core_wire_codec::<ProtobufUuidCodec, UUID>();
    assert_core_wire_codec::<ProtobufUUriCodec, UUri>();
    assert_core_wire_codec::<ProtobufMessageCodec<0, 0, 64>, OwnedMessage<0, 0, 64>>();

    // 7. E2E Profile 1 (`up-wire-e2e`) -> `up_core::WireEnvelope` and Profile 1 API types.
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

    // 8. Unified `up-core` and `up-wire-e2e` type identity across all pinned repositories.
    fn assert_same_core_uri(_: &up_core::UUri, _: &up_rust::UUri, _: &up_transport_zenoh::UUri) {}
    fn assert_same_wire_format_id(_: up_core::WireFormatId, _: up_rust::WireFormatId) {}
    fn assert_same_e2e_spans(_: &[CoveredSpan], _: &[CoveredSpan]) {}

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
    assert_same_e2e_spans(&[], &[]);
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

#[test]
fn shipping_native_wire_and_safety_streamer_driver_compose_over_core_traits() {
    #[repr(align(8))]
    struct Aligned<const N: usize>([u8; N]);

    const SENDER: DataId = DataId::new(0xD10B_AA8F);
    const SPANS: [FieldSpan; 2] = [
        FieldSpan {
            offset: 0,
            size: 10,
        },
        FieldSpan {
            offset: 12,
            size: 12,
        },
    ];
    let topic: UUri = "//veh.tck/10AB/1/1/8001".parse().expect("parse topic");
    let setup = WireSetup {
        route: NativeProfile::Topic,
        ceiling: ExtentCeiling::V1,
        value_layout: LayoutEvidence {
            value: NativeLayout::new(24, 8).expect("layout"),
            agreement: LayoutAgreement::Matching,
            declaration: DeclarationCheck::Flattened,
            spans: Some(&SPANS),
        },
        encoding: EncodingEvidence {
            encoding_id: 0xF001,
            registry: RegistryState::Registered(0xF001),
        },
        access: AccessEvidence {
            path: AccessPath::Direct(PeerCompatibility {
                writer_level: Some(3),
                reader_level: 2,
                sharing: SharingMode::OneWay,
                service_level: 0,
            }),
            copy_service: None,
        },
        writer: WriterRequirement {
            fingerprint: 0xABCD,
            generation: 7,
            selector: None,
        },
        declared_senders: &[SENDER],
    };
    let wire = NativeWire::setup(&setup).expect("native wire setup");
    let mut frame_buf = Aligned([0_u8; 56]);
    frame_buf.0[32..42].copy_from_slice(&[0x11; 10]);
    frame_buf.0[42..44].copy_from_slice(&[0xEE; 2]); // interior padding
    frame_buf.0[44..56].copy_from_slice(&[0x22; 12]);
    let stamp = SequenceStamp::new(
        SequenceCounter::new(1).expect("seq"),
        Incarnation::from_start(StartMillis::new(10_000).expect("start"), 0x5678),
    );
    let hdr = E2eProfile1::protect_origin_spans(
        OriginKind::Topic,
        SENDER,
        stamp,
        &frame_buf.0[32..56],
        wire.covered_spans(),
    )
    .expect("protect_origin_spans");
    frame_buf.0[..32].copy_from_slice(hdr.as_bytes());
    // Mutating interior padding must not break multi-span CRC.
    frame_buf.0[42] ^= 0xFF;

    let evidence = LeaseEvidence {
        payload_base: frame_buf.0.as_ptr().addr(),
        payload_align: 8,
        extent: 56,
        initialized_len: 56,
        generation: 1,
        access_class: LoanAccessClass::Held,
    };
    let arrival_frame = ArrivalFrame::from_lease_evidence(
        evidence,
        56,
        PayloadPresence::Present,
        0xF001,
        Some(WriterEvidence {
            fingerprint: 0xABCD,
            generation: 7,
            selector: None,
        }),
    )
    .expect("arrival frame");
    let admitted = wire
        .screen(
            &arrival_frame,
            &ScreenCheck::ingress(WaitPolicy::Idle, SENDER),
        )
        .expect("screen")
        .preflight(&frame_buf.0)
        .expect("preflight");
    assert!(admitted.plain_image().is_none());
    let protected = NativeLease::issue_protected(admitted).expect("issue_protected");
    assert_eq!(protected.owner(), ReturnStatus::Held);
    assert_eq!(protected.span_count(), 2);
    assert_eq!(protected.span(0), Some(&[0x11; 10][..]));
    assert_eq!(protected.span(1), Some(&[0x22; 12][..]));
    assert_eq!(protected.verified().data_id(), SENDER);
    let released = protected.release(ReturnTiming::Immediate);
    assert_eq!(released.owner(), ReturnStatus::Returned);

    // Exercise `up_streamer_core::ForwardDriver` over `Loopback` (`SourceAccess` -> `Held`).
    let native_id = Some(NativeIdentity {
        name: 0xABCD,
        encoding: 0xF001,
        alignment: 8,
    });
    let transient = RetryCodes::new().including(UCode::Unavailable);
    let mut cfg = ValidatedStreamerConfig::<1, 4, 2, 0, 1>::new();
    cfg.add_route(RouteDescriptor {
        id: 1,
        source: topic.clone(),
        path: RoutePath {
            ingress: CarrierLeg::Slot,
            egress: CarrierLeg::Slot,
            ingress_native: native_id,
            egress_native: native_id,
            loan_access: LoanAccess::SourceAccess,
            output_layout: 0,
        },
        payload: PayloadPolicy {
            declared_native: native_id,
            encoding_filter: None,
        },
        limits: RouteLimits {
            max_payload: 64,
            max_token: 0,
            envelope_fields: 12,
        },
        retry: RetryPolicy {
            retries: 0,
            transient,
            eligible: transient,
        },
        queue: QueuePolicy {
            retention: 1,
            capacity: 2,
            overflow: OverflowStrategy::Oldest,
        },
        monitors: [],
    })
    .expect("add route");
    let mut kernel = UStreamerKernel::new(cfg);
    let mut ingress = Loopback::<2, 64, 128, 0>::new(TransportOrigin(201));
    let mut egress = Loopback::<2, 64, 128, 0>::new(TransportOrigin(202));
    let in_route = ingress
        .prepare_tx(
            RouteSpec::new(&topic, None, PROTOBUF_WIRE_FORMAT_ID),
            RouteSetup::new(
                AdmissionPath::SnapshotUntrustedWriter,
                RouteDirection::Bidirectional,
                8,
                64,
            )
            .expect("ingress setup"),
        )
        .expect("prepare ingress");
    let out_route = egress
        .prepare_tx(
            RouteSpec::new(&topic, None, PROTOBUF_WIRE_FORMAT_ID),
            RouteSetup::new(
                AdmissionPath::DirectTrustedSealed,
                RouteDirection::Bidirectional,
                8,
                64,
            )
            .expect("egress setup"),
        )
        .expect("prepare egress");

    let id = UUID::from_words((1_000_u64 << 16) | 0x7000, 0x8000_0000_0000_0001);
    let msg = CoreUMessage::publish(id, TopicAddress::new(&topic).expect("topic addr"))
        .expect("publish msg")
        .with_ttl(up_core::time::TtlMs::SEC_5)
        .with_payload(EncodingId(0xF001), &frame_buf.0);
    let attrs_ref = msg.attributes().expect("publish attributes");
    let owned_attrs = CoreUAttributes::<0, 0>::from_ref(attrs_ref).expect("owned attrs");
    let mut raw_meta = [0_u8; 128];
    let meta_len = CoreProtobufAttributesCodec::<0, 0>::CURRENT
        .encode(&owned_attrs, &mut raw_meta)
        .expect("encode raw metadata");
    let frame_meta = up_core::frame::FrameMetaRef::for_len(
        attrs_ref,
        Some(frame_buf.0.len()),
        PROTOBUF_WIRE_FORMAT_ID,
    )
    .expect("frame meta");
    let tx_res = ingress
        .reserve(in_route, &frame_meta, Some(&raw_meta[..meta_len]))
        .expect("ingress reserve");
    ingress
        .slot_mut(&tx_res)
        .expect("ingress slot_mut")
        .copy_from_slice(&frame_buf.0);
    ingress.commit(tx_res, Some(56)).expect("ingress commit");

    let binding = ForwardingBinding {
        route_id: 1,
        ingress: in_route,
        egress: out_route,
        metadata: MetadataEvidence::reused(0, CoverageChange::Unchanged, ProtectionClaim::Claimed),
        native_representation: Some(0xABCD),
    };
    let mark = ingress.drain_mark();
    let step = {
        let mut driver = ForwardDriver::new(&mut kernel, &mut ingress, &mut egress);
        driver
            .forward_one(binding, mark, Some(1_000))
            .expect("forward_one")
    };
    assert!(
        matches!(
            step,
            ForwardStep::Forwarded {
                route: 1,
                ordinal: 0,
                attempts: 1,
                payload_bytes: Some(56),
                ..
            }
        ),
        "unexpected ForwardDriver step: {step:?}"
    );
    let out_mark = egress.drain_mark();
    let out_len = egress
        .recv(out_route, out_mark, |m| Ok(m.payload().map(<[u8]>::len)))
        .expect("egress recv")
        .flatten();
    assert_eq!(out_len, Some(56));
}
