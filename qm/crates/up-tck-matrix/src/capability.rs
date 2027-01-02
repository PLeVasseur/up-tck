// SPDX-License-Identifier: Apache-2.0

//! Compile-time shipping SDK trait-spine checks and capability conformance
//! table rendered separately from matrix compatibility and verification
//! coverage.

use std::sync::Arc;

use up_core::loopback::Loopback;
use up_core::{Rx, Tx, UAttributes as CoreUAttributes, WireCodec, WireEnvelope, WireFormatId};
use up_rust::{
    AttributesCodec, TransportHandle, TransportIdentity, UAttributes as QmUAttributes, UStatus,
    UTransport, WireDecoder, WireEncoder,
};
use up_streamer::{
    ClassicInboxListener, ClassicToShmBinding, ClassicToShmDriver, ClassicToShmError,
    ClassicToShmListener, ClassicToShmStep, CoreAttributesCodec, ForwardOneFuture,
    ShmToClassicBinding, ShmToClassicDriver, ShmToClassicError, ShmToClassicStep, StreamerConfig,
    StreamerEngine,
};
use up_streamer_core::{
    ForwardDriver, ForwardStep, ForwardingBinding, StepFault, UStreamerKernel,
    ValidatedStreamerConfig,
};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber};
use up_transport_zenoh::ZenohTransport;
use up_wire_e2e::{CoveredSpan, DataId, E2eEnvelope, VerifiedSpans};
use up_wire_native::{
    AdmittedArrival, ArrivalFrame, NativeLease, NativeWire, ProtectedLease, ReturnTiming,
    ScreenCheck,
};
use up_wire_protobuf::ProtobufAttributesCodec as QmProtobufAttributesCodec;
use up_wire_protobuf_core::{
    OwnedMessage, OwnedStatus, ProtobufAttributesCodec as CoreProtobufAttributesCodec,
    ProtobufMessageCodec, ProtobufStatusCodec, ProtobufUUriCodec, ProtobufUuidCodec,
};

use crate::model::{
    CapabilityConformanceRow, CapabilityConformanceStatus, CapabilitySummary, MatrixRowResult,
    RowStatus,
};

/// Compile-time assertions binding every advertised shipping SDK trait to its
/// concrete shipping types so removing any trait implementation fails even a
/// plain library `cargo check --locked`.
const _: fn() = || {
    fn assert_tx<T: Tx>() {}
    fn assert_rx<R: Rx>() {}
    fn assert_classic<T: UTransport + TransportIdentity + Send + Sync + 'static>() {}
    fn assert_qm_attributes_codec<
        C: AttributesCodec + WireEncoder<QmUAttributes> + WireDecoder<QmUAttributes> + Send + Sync,
    >() {
    }
    fn assert_core_codec<C: WireCodec<Message = M>, M>() {}
    fn assert_wire_envelope<E: WireEnvelope>() {}
    fn assert_same_wire_format(_: WireFormatId, _: up_rust::WireFormatId) {}
    fn assert_same_covered_spans<'a>(_: &'a [CoveredSpan], _: &'a [CoveredSpan]) {}
    fn assert_same_data_id(_: DataId, _: DataId) {}
    fn assert_handle_accepts_zenoh(t: Arc<ZenohTransport>) -> Result<TransportHandle, UStatus> {
        TransportHandle::new(t.transport_id()).with_classic(t)
    }
    fn assert_native_wire_spine<'a, 'i>(
        wire: &'a NativeWire,
        frame: &ArrivalFrame,
        check: &ScreenCheck,
        payload: &'i [u8],
    ) {
        assert_same_covered_spans(wire.covered_spans(), &[]);
        if let Ok(screened) = wire.screen(frame, check)
            && let Ok(admitted) = screened.preflight(payload)
        {
            let _: &AdmittedArrival<'a, 'i> = &admitted;
            if let Ok(protected) = NativeLease::issue_protected(admitted) {
                let lease: ProtectedLease<'a, 'i> = protected;
                let verified: VerifiedSpans<'_, 'a> = lease.verified();
                assert_same_data_id(lease.data_id(), verified.data_id());
                let _ = lease.span(0);
                let _released: NativeLease = lease.release(ReturnTiming::Immediate);
            }
        }
    }
    fn assert_forward_driver_accepts<I: Rx, E: Tx>(
        kernel: &mut UStreamerKernel<1, 4, 2, 0, 1>,
        ingress: &mut I,
        egress: &mut E,
        binding: ForwardingBinding,
    ) -> Result<ForwardStep, up_streamer_core::DriverError> {
        let mark = ingress.drain_mark();
        let mut driver = ForwardDriver::new(kernel, ingress, egress);
        driver.forward_one(binding, mark, None)
    }

    fn assert_qm_shm_to_classic<'a, I: Rx, E: UTransport + ?Sized, C: AttributesCodec + ?Sized>(
        driver: &'a mut ShmToClassicDriver<'a, E, C, 1, 4, 2, 0, 1>,
        ingress: &mut I,
        binding: &ShmToClassicBinding,
    ) -> ForwardOneFuture<'a, E, 1, 4, 2, 0, 1> {
        let mark = ingress.drain_mark();
        driver.forward_one(ingress, binding, mark, None)
    }
    fn assert_qm_classic_to_shm<E: Tx, C: AttributesCodec + ?Sized>(
        kernel: &mut UStreamerKernel<1, 4, 2, 0, 1>,
        egress: &mut E,
        codec: &C,
        binding: ClassicToShmBinding,
        inbox: &ClassicInboxListener,
    ) -> Result<up_streamer::ClassicToShmSummary, up_streamer::ClassicToShmDrainError> {
        let mut driver = ClassicToShmDriver::new(kernel, egress);
        driver.drain_inbox(binding, codec, inbox, 1, None)
    }
    fn assert_step_fault_exhaustive(fault: StepFault) -> &'static str {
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

    type ShippingPub = Iceoryx2ShmPublisher<4, 128, 0, 0, CoreProtobufAttributesCodec<0, 0>>;
    type ShippingSub = Iceoryx2ShmSubscriber<4, 128, 0, 0, CoreProtobufAttributesCodec<0, 0>>;

    assert_tx::<ShippingPub>();
    assert_rx::<ShippingSub>();
    assert_tx::<Loopback<2, 64, 0, 0>>();
    assert_rx::<Loopback<2, 64, 0, 0>>();

    let _: fn(
        &mut UStreamerKernel<1, 4, 2, 0, 1>,
        &mut ShippingSub,
        &mut ShippingPub,
        ForwardingBinding,
    ) -> Result<ForwardStep, up_streamer_core::DriverError> = assert_forward_driver_accepts;
    let _: fn(
        &mut UStreamerKernel<1, 4, 2, 0, 1>,
        &mut Loopback<2, 64, 0, 0>,
        &mut Loopback<2, 64, 0, 0>,
        ForwardingBinding,
    ) -> Result<ForwardStep, up_streamer_core::DriverError> = assert_forward_driver_accepts;
    let _ = ShmToClassicDriver::<dyn UTransport, dyn AttributesCodec, 1, 4, 2, 0, 1>::new;
    let _ = assert_qm_shm_to_classic::<ShippingSub, dyn UTransport, dyn AttributesCodec>;
    let _ = assert_qm_shm_to_classic::<ShippingSub, ZenohTransport, QmProtobufAttributesCodec>;
    let _ = assert_qm_classic_to_shm::<ShippingPub, dyn AttributesCodec>;
    let _ = assert_qm_classic_to_shm::<ShippingPub, QmProtobufAttributesCodec>;
    assert_qm_attributes_codec::<CoreAttributesCodec<CoreProtobufAttributesCodec<0, 0>, 0, 0>>();
    let _ = StreamerEngine::new;
    let _ = StreamerConfig {
        source: up_core::UUri::any(),
        allowed_encoding: 2,
        max_payload: 64,
    };
    let _ = std::marker::PhantomData::<(
        ShmToClassicStep,
        ShmToClassicError,
        ClassicToShmStep,
        ClassicToShmError,
        ClassicToShmListener<Loopback<2, 64, 0, 0>, QmProtobufAttributesCodec, 1, 1, 0, 0, 1>,
    )>;
    let _ = assert_step_fault_exhaustive;
    let _ = ValidatedStreamerConfig::<1, 4, 2, 0, 1>::new;
    let _ = assert_native_wire_spine;

    assert_classic::<ZenohTransport>();
    let _ = assert_handle_accepts_zenoh;

    assert_qm_attributes_codec::<QmProtobufAttributesCodec>();
    let _: fn(QmProtobufAttributesCodec) -> Arc<dyn AttributesCodec> = |c| Arc::new(c);

    assert_core_codec::<CoreProtobufAttributesCodec<0, 0>, CoreUAttributes<0, 0>>();
    assert_core_codec::<ProtobufStatusCodec<64>, OwnedStatus<64>>();
    assert_core_codec::<ProtobufUuidCodec, up_core::UUID>();
    assert_core_codec::<ProtobufUUriCodec, up_core::UUri>();
    assert_core_codec::<ProtobufMessageCodec<0, 0, 64>, OwnedMessage<0, 0, 64>>();

    assert_wire_envelope::<E2eEnvelope<'_>>();
    assert_wire_envelope::<up_core::NoEnvelope>();

    assert_same_wire_format(
        up_wire_protobuf_core::PROTOBUF_WIRE_FORMAT_ID,
        up_wire_protobuf::PROTOBUF_WIRE_FORMAT_ID,
    );
};

fn status_from_matrix_rows(
    rows: &[MatrixRowResult],
    row_ids: &[&str],
    live_detail: &str,
    unrun_detail: &str,
) -> (CapabilityConformanceStatus, String) {
    let mut passed = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for &row_id in row_ids {
        if let Some(row) = rows.iter().find(|r| r.spec.id == row_id) {
            match &row.status {
                RowStatus::Pass { .. } => passed += 1,
                RowStatus::Fail { reason, .. } => failed.push(format!("{row_id} failed: {reason}")),
                RowStatus::NotRun { .. } => {}
            }
        }
    }
    if !failed.is_empty() {
        return (CapabilityConformanceStatus::Fail, failed.join("; "));
    }
    if passed == row_ids.len() && !row_ids.is_empty() {
        (CapabilityConformanceStatus::Pass, live_detail.to_owned())
    } else {
        (CapabilityConformanceStatus::NotRun, unrun_detail.to_owned())
    }
}

/// Derives the honest capability conformance rows from evaluated matrix results.
///
/// Capabilities with zero shipping middleware implementors (QM Owned, Byte-Loan,
/// and Typed zero-copy transports) always print `NOT_IMPLEMENTED`.
#[must_use]
pub fn evaluate_capability_conformance(
    matrix_rows: &[MatrixRowResult],
) -> Vec<CapabilityConformanceRow> {
    let (tx_rx_status, tx_rx_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M01", "M02", "M03", "M06", "M08"],
        "compile-time trait spine verified and exercised live in M01, M02, M03, M06, and M08 via generic Tx/Rx",
        "compile-time trait spine verified; live M01/M02/M03/M06/M08 scenarios not all run",
    );
    let (core_codec_status, core_codec_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M03"],
        "compile-time trait spine verified and exercised live in M03 over up_core::WireCodec",
        "compile-time trait spine verified; live M03 scenario not run",
    );
    let (envelope_status, envelope_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M02", "M03", "M06", "M08"],
        "compile-time trait spine verified and exercised live in M02, M03, M06, and M08 E2E Profile 1",
        "compile-time trait spine verified; live M02/M03/M06/M08 E2E scenarios not all run",
    );
    let (classic_status, classic_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M08"],
        "compile-time trait spine verified and exercised live in M08 via Arc<dyn UTransport> on Zenoh",
        "compile-time trait spine verified; live M08 QM streamer scenario not run",
    );
    let (qm_codec_status, qm_codec_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M08"],
        "compile-time trait spine verified and exercised live in M08 via AttributesCodec",
        "compile-time trait spine verified; live M08 QM streamer scenario not run",
    );
    let (native_wire_status, native_wire_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M01", "M02"],
        "compile-time trait spine verified and exercised live in M01 Plain and M02 Profile 1 ProtectedLease",
        "compile-time trait spine verified; live M01/M02 native scenarios not all run",
    );
    let (streamer_status, streamer_detail) = status_from_matrix_rows(
        matrix_rows,
        &["M06"],
        "compile-time trait spine verified and exercised live in M06 via ForwardDriver over SourceAccess -> Held",
        "compile-time trait spine verified; live M06 safety streamer scenario not run",
    );

    vec![
        CapabilityConformanceRow {
            id: "C01",
            capability: "Safety Direct Tx/Rx",
            contract: "up_core::{Tx, Rx}",
            implementors: "up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber}, up_core::loopback::Loopback",
            status: tx_rx_status,
            detail: tx_rx_detail,
        },
        CapabilityConformanceRow {
            id: "C02",
            capability: "Safety WireCodec",
            contract: "up_core::WireCodec",
            implementors: "up_wire_protobuf_core::{ProtobufAttributesCodec, ProtobufStatusCodec, ProtobufUuidCodec, ProtobufUUriCodec, ProtobufMessageCodec}",
            status: core_codec_status,
            detail: core_codec_detail,
        },
        CapabilityConformanceRow {
            id: "C03",
            capability: "Safety WireEnvelope",
            contract: "up_core::WireEnvelope",
            implementors: "up_wire_e2e::{E2eEnvelope, E2eProfile1}, up_core::NoEnvelope",
            status: envelope_status,
            detail: envelope_detail,
        },
        CapabilityConformanceRow {
            id: "C04",
            capability: "QM Classic Transport",
            contract: "up_rust::{UTransport, TransportIdentity}",
            implementors: "up_transport_zenoh::ZenohTransport",
            status: classic_status,
            detail: classic_detail,
        },
        CapabilityConformanceRow {
            id: "C05",
            capability: "QM AttributesCodec",
            contract: "up_rust::AttributesCodec",
            implementors: "up_wire_protobuf::ProtobufAttributesCodec",
            status: qm_codec_status,
            detail: qm_codec_detail,
        },
        CapabilityConformanceRow {
            id: "C06",
            capability: "QM Owned Transport",
            contract: "up_rust::UOwnedTransport",
            implementors: "none",
            status: CapabilityConformanceStatus::NotImplemented,
            detail: "0 shipping middleware implementors".to_owned(),
        },
        CapabilityConformanceRow {
            id: "C07",
            capability: "QM Byte-Loan Transport",
            contract: "up_rust::UZeroCopyByteTransport",
            implementors: "none",
            status: CapabilityConformanceStatus::NotImplemented,
            detail: "0 shipping middleware implementors".to_owned(),
        },
        CapabilityConformanceRow {
            id: "C08",
            capability: "QM Typed Zero-Copy Transport",
            contract: "up_rust::{UTypedZeroCopyTransport, UpNativeLayout}",
            implementors: "none",
            status: CapabilityConformanceStatus::NotImplemented,
            detail: "0 shipping middleware implementors".to_owned(),
        },
        CapabilityConformanceRow {
            id: "C09",
            capability: "Safety Native Wire",
            contract: "up_wire_native::{NativeWire, NativeLease, ProtectedLease}",
            implementors: "up_wire_native::{NativeWire, NativeLease, ProtectedLease}",
            status: native_wire_status,
            detail: native_wire_detail,
        },
        CapabilityConformanceRow {
            id: "C10",
            capability: "Safety Streamer Driver",
            contract: "up_streamer_core::{UStreamerKernel, ForwardDriver}",
            implementors: "up_streamer_core::{UStreamerKernel, ForwardDriver}",
            status: streamer_status,
            detail: streamer_detail,
        },
    ]
}

/// Computes aggregate capability conformance totals dynamically from rows.
#[must_use]
pub fn summarize_capabilities(rows: &[CapabilityConformanceRow]) -> CapabilitySummary {
    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut not_run = 0usize;
    let mut not_implemented = 0usize;
    for row in rows {
        match row.status {
            CapabilityConformanceStatus::Pass => pass += 1,
            CapabilityConformanceStatus::Fail => fail += 1,
            CapabilityConformanceStatus::NotRun => not_run += 1,
            CapabilityConformanceStatus::NotImplemented => not_implemented += 1,
        }
    }
    CapabilitySummary {
        pass,
        fail,
        not_run,
        not_implemented,
        total: rows.len(),
    }
}
