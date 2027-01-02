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
use up_streamer_core::{
    ForwardDriver, ForwardStep, ForwardingBinding, UStreamerKernel, ValidatedStreamerConfig,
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

fn status_from_matrix_row(
    rows: &[MatrixRowResult],
    row_id: &str,
    live_detail: &str,
    unrun_detail: &str,
) -> (CapabilityConformanceStatus, String) {
    match rows.iter().find(|r| r.spec.id == row_id) {
        Some(row) => match &row.status {
            RowStatus::Pass { .. } => (CapabilityConformanceStatus::Pass, live_detail.to_owned()),
            RowStatus::Fail { reason, .. } => (
                CapabilityConformanceStatus::Fail,
                format!("{row_id} failed: {reason}"),
            ),
            RowStatus::NotRun { .. } => {
                (CapabilityConformanceStatus::NotRun, unrun_detail.to_owned())
            }
        },
        None => (CapabilityConformanceStatus::NotRun, unrun_detail.to_owned()),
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
    let (tx_rx_status, tx_rx_detail) = status_from_matrix_row(
        matrix_rows,
        "M03",
        "compile-time trait spine verified and exercised live in M03 via generic Tx/Rx",
        "compile-time trait spine verified; live M03 scenario not run",
    );
    let (core_codec_status, core_codec_detail) = status_from_matrix_row(
        matrix_rows,
        "M03",
        "compile-time trait spine verified and exercised live in M03 over up_core::WireCodec",
        "compile-time trait spine verified; live M03 scenario not run",
    );
    let (envelope_status, envelope_detail) = status_from_matrix_row(
        matrix_rows,
        "M03",
        "compile-time trait spine verified and exercised live in M03 E2E Profile 1",
        "compile-time trait spine verified; live M03 scenario not run",
    );
    let (classic_status, classic_detail) = status_from_matrix_row(
        matrix_rows,
        "M08",
        "compile-time trait spine verified and exercised live in M08 via UTransport",
        "compile-time trait spine verified; live M08 QM streamer driver not wired yet",
    );
    let (qm_codec_status, qm_codec_detail) = status_from_matrix_row(
        matrix_rows,
        "M08",
        "compile-time trait spine verified and exercised live in M08 via AttributesCodec",
        "compile-time trait spine verified; live M08 QM streamer driver not wired yet",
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
            implementors: "up_wire_e2e::E2eEnvelope, up_core::NoEnvelope",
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
