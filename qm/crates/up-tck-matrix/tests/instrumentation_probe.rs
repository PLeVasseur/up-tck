// SPDX-License-Identifier: Apache-2.0

//! Live process-level verification of [`CountingSystemAlloc`], pass-through
//! [`CountingTx`] / [`CountingRx`] counters, and [`PointerIdentityObservation`]
//! break-tests with `CountingSystemAlloc` installed as `#[global_allocator]`.

use std::hint::black_box;

use up_core::frame::{AdmissionPath, RouteDirection, RouteSetup, RouteSpec, TransportOrigin};
use up_core::loopback::Loopback;
use up_core::{
    AuthorityName, EncodingId, EntityId, Rx, TopicAddress, Tx, UMessage, UStatusCode, UUID, UUri,
    WireFormatId,
};
use up_tck_matrix::catalog::matrix_catalog;
use up_tck_matrix::evaluator::evaluate_row;
use up_tck_matrix::instrumentation::{
    CountingRx, CountingSystemAlloc, CountingTx, PointerIdentityObservation, RefusingRx,
    measure_hot_alloc_window, verify_counting_allocator_installed,
};
use up_tck_matrix::model::{
    AbortScrubEvidence, DeliveryObservation, FailReason, FaultCheckEvidence, FaultInjectionKind,
    HopInstrumentation, ProbeEvidence, ProbeOutcome, RefusalCause, RowStatus, SubcaseObservation,
    TraitPathRefusalEvidence, VerificationTool,
};

#[global_allocator]
static GLOBAL_ALLOC: CountingSystemAlloc = CountingSystemAlloc::new();

#[test]
fn counting_global_alloc_measures_zero_on_allocation_free_window_and_catches_planted_alloc() {
    verify_counting_allocator_installed().expect("CountingSystemAlloc must be active");

    let (sum, clean_counts) = measure_hot_alloc_window(|| black_box(21_u64).wrapping_mul(2));
    assert_eq!(sum, 42);
    assert_eq!(clean_counts.alloc_calls, 0);
    assert_eq!(clean_counts.alloc_bytes, 0);

    // Planted allocation inside the armed hot window must be caught and demote M03 to FAIL.
    let (_buf, planted_counts) = measure_hot_alloc_window(|| black_box(vec![0x5A_u8; 64]));
    assert!(planted_counts.alloc_calls >= 1);
    assert!(planted_counts.alloc_bytes >= 64);

    let m03 = matrix_catalog()
        .into_iter()
        .find(|r| r.id == "M03")
        .expect("M03 in catalog");
    let topic = UUri::new(
        AuthorityName::from_utf8_bytes(b"veh.tck").expect("auth"),
        EntityId::from_parts(0x10AB, 1),
        1,
        0x8001,
    )
    .expect("topic");
    let setup = RouteSetup::new(
        AdmissionPath::DirectTrustedSealed,
        RouteDirection::Bidirectional,
        1,
        64,
    )
    .expect("setup");
    let mut tx = CountingTx::new(Loopback::<2, 64, 0, 0>::new(TransportOrigin(1)));
    let route = tx
        .prepare_tx(RouteSpec::new(&topic, None, WireFormatId(2)), setup)
        .expect("prepare_tx");
    let msg = UMessage::publish(
        UUID::from_words(0x0190_e4c3_1a2b_7000, 0x8000_0000_0000_0001),
        TopicAddress::new(&topic).expect("topic addr"),
    )
    .expect("msg")
    .with_payload(EncodingId(2), b"payload");
    let (send_res, tx_hot) = measure_hot_alloc_window(|| tx.send(route, &msg, WireFormatId(2)));
    send_res.expect("send");
    assert_eq!(tx_hot.alloc_calls, 0);

    let tx_counts = tx.counters();
    let mut rx = CountingRx::new(tx.into_inner());
    let aux_route = rx
        .prepare_rx(RouteSpec::new(&topic, None, WireFormatId(2)), setup)
        .expect("prepare_rx");
    let mark = rx.drain_mark();
    let (rx_ptr, rx_hot) = measure_hot_alloc_window(|| {
        let lease = rx.poll(route, mark).expect("poll").expect("lease");
        let ev = rx.lease_evidence(&lease).expect("evidence");
        let slice = rx.payload(&lease).expect("payload").expect("bytes");
        let ptr_obs = PointerIdentityObservation {
            borrowed_ptr_addr: slice.as_ptr().addr(),
            evidence_payload_base: ev.payload_base,
            observed_len: slice.len(),
            evidence_initialized_len: ev.initialized_len,
        };
        let _ = rx.release(lease).expect("release");
        ptr_obs
    });
    rx.retire_rx(aux_route).expect("retire_rx");
    assert_eq!(rx_hot.alloc_calls, 0);
    assert!(rx_ptr.matches_held_loan());

    let rx_counts = rx.counters();
    let build_ev = |hot_alloc: usize, ptr_obs: PointerIdentityObservation, commit_calls: u32| {
        let mk_sub = |id: &str| SubcaseObservation {
            subcase_id: id.to_owned(),
            observed_sent: 1,
            expected_payload_bytes: b"payload".to_vec(),
            deliveries: vec![DeliveryObservation {
                recipient_id: "sub-1".to_owned(),
                observed_payload_bytes: b"payload".to_vec(),
            }],
            hop_instrumentation: vec![HopInstrumentation {
                hop_id: "direct_shm".to_owned(),
                sender_origin: 1,
                receiver_origin: 2,
                tx_prepare_calls: tx_counts.prepare_tx_calls,
                tx_reserve_calls: tx_counts.reserve_calls,
                tx_slot_mut_calls: tx_counts.slot_mut_calls,
                tx_commit_calls: commit_calls,
                rx_prepare_calls: rx_counts.prepare_rx_calls,
                rx_poll_hits: rx_counts.poll_hits,
                rx_payload_borrow_calls: rx_counts.payload_borrow_calls,
                rx_copy_payload_into_calls: rx_counts.copy_payload_into_calls,
                rx_release_calls: rx_counts.release_calls,
                tx_hot_alloc_calls: hot_alloc,
                rx_hot_alloc_calls: 0,
                tx_cold_alloc_calls: 0,
                rx_cold_alloc_calls: 0,
                held_pointer_identity: Some(ptr_obs),
            }],
            observed_egress_bytes: 7,
            observed_refusal_cause: None,
            replay_window: None,
            black_channel_frames: None,
        };
        ProbeEvidence {
            subcases: vec![
                mk_sub("iceoryx2_protobuf_plain"),
                mk_sub("iceoryx2_protobuf_e2e"),
            ],
            planted_fault_checks: vec![
                FaultCheckEvidence {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    injected_events: 1,
                    observed_deliveries: 0,
                    observed_egress_bytes: 0,
                    observed_refusal_cause: Some(RefusalCause::CodecAbortScrubbed),
                    abort_scrub: Some(AbortScrubEvidence {
                        slot_bytes_readback: vec![0_u8; 32],
                        sender_counter_before: 0,
                        sender_counter_after: 1,
                    }),
                    trait_path_refusal: None,
                    detail: "abort scrubbed".to_owned(),
                },
                FaultCheckEvidence {
                    fault: FaultInjectionKind::BitFlip,
                    injected_events: 1,
                    observed_deliveries: 0,
                    observed_egress_bytes: 7,
                    observed_refusal_cause: Some(RefusalCause::InvalidE2eIntegrity),
                    abort_scrub: None,
                    trait_path_refusal: None,
                    detail: "bitflip refused".to_owned(),
                },
                FaultCheckEvidence {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    injected_events: 1,
                    observed_deliveries: 0,
                    observed_egress_bytes: 0,
                    observed_refusal_cause: Some(RefusalCause::TraitPathRefused),
                    abort_scrub: None,
                    trait_path_refusal: Some(TraitPathRefusalEvidence {
                        inherent_ready_probes: 1,
                        refused_status_code: UStatusCode::UNAVAILABLE.raw_code(),
                    }),
                    detail: "trait refused".to_owned(),
                },
            ],
            executed_tools: vec![VerificationTool::TwoProc],
        }
    };

    // Baseline passes.
    assert!(matches!(
        evaluate_row(
            m03.clone(),
            ProbeOutcome::Executed(build_ev(0, rx_ptr, tx_counts.commit_calls))
        )
        .status,
        RowStatus::Pass { .. }
    ));

    // Planted hot-window allocation fails closed.
    assert!(matches!(
        evaluate_row(
            m03.clone(),
            ProbeOutcome::Executed(build_ev(
                planted_counts.alloc_calls,
                rx_ptr,
                tx_counts.commit_calls
            ))
        )
        .status,
        RowStatus::Fail {
            reason: FailReason::HotWindowAllocationDetected { .. },
            ..
        }
    ));

    // Planted missing trait call fails closed.
    assert!(matches!(
        evaluate_row(m03.clone(), ProbeOutcome::Executed(build_ev(0, rx_ptr, 0))).status,
        RowStatus::Fail {
            reason: FailReason::UnverifiedTraitPath { .. },
            ..
        }
    ));

    // Planted pointer-identity mismatch fails closed.
    let mut bad_ptr = rx_ptr;
    bad_ptr.borrowed_ptr_addr = bad_ptr.borrowed_ptr_addr.wrapping_add(16);
    assert!(matches!(
        evaluate_row(
            m03,
            ProbeOutcome::Executed(build_ev(0, bad_ptr, tx_counts.commit_calls))
        )
        .status,
        RowStatus::Fail {
            reason: FailReason::HeldPointerIdentityMismatch { .. },
            ..
        }
    ));

    // RefusingRx refuses trait poll even on a seeded port.
    let mut refusing = RefusingRx::new(
        Loopback::<2, 64, 0, 0>::new(TransportOrigin(3)),
        UStatusCode::UNAVAILABLE,
    );
    let r = refusing
        .prepare_rx(RouteSpec::new(&topic, None, WireFormatId(2)), setup)
        .expect("prepare_rx");
    let m = refusing.drain_mark();
    assert_eq!(refusing.poll(r, m), Err(UStatusCode::UNAVAILABLE));
}
