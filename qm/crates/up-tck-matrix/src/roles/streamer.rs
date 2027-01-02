// SPDX-License-Identifier: Apache-2.0

//! Safety-domain streamer role executor (`safety-streamer`) instantiating the
//! shipping generic [`up_streamer_core::ForwardDriver`] and
//! [`up_streamer_core::UStreamerKernel`] directly over live
//! `up_transport_iceoryx2::Iceoryx2ShmSubscriber` (`LoanAccessClass::SourceAccess`
//! ingress) and `up_transport_iceoryx2::Iceoryx2ShmPublisher` (`Held` egress).
//!
//! Adds type instantiation and configuration only — zero synthetic relay logic,
//! zero payload decoding or CRC inspection in the streamer, and runtime copy
//! counts measured strictly from pass-through `CountingRx` / `CountingTx` and
//! `CountingSystemAlloc` wrappers (treating kernel `CarrierPlacement` strictly
//! as the kernel plan).

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use up_core::frame::{AdmissionPath, TransportOrigin};
use up_core::{Rx, Tx, UCode, UStatusCode, UUri};
use up_streamer_core::{
    CarrierLeg, CoverageChange, DriverError, ForwardDriver, ForwardError, ForwardStep,
    ForwardingBinding, LoanAccess, MetadataEvidence, NativeIdentity, OverflowStrategy,
    PayloadPolicy, ProtectionClaim, QueuePolicy, RetryCodes, RetryPolicy, RouteDescriptor,
    RouteLimits, RoutePath, StepFault, UStreamerKernel, ValidatedStreamerConfig,
};

use crate::instrumentation::{
    CountingRx, CountingTx, MutatingHookRx, RefusingRx, RefusingTx, RxApiCounters, TxApiCounters,
    measure_cold_alloc_window, measure_hot_alloc_window, verify_counting_allocator_installed,
};
use crate::model::{TraitOp, TraitRefusalOutcome};
use crate::process_harness::{
    is_worker_cancelled, wait_for_ready_or_cancel, write_ready_file_atomic,
};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    SHM_MAX_PAYLOAD, aligned_shm_config, open_m03_publisher, open_m03_subscriber,
    prepare_publish_rx_route_with_path, prepare_publish_tx_route_with_align,
};
use crate::wires::native::{
    NATIVE_E2E_PROFILE1_ENCODING, NATIVE_PROTECTED_OUTER_LEN, NATIVE_VALUE_ALIGN,
    NATIVE_WRITER_FINGERPRINT,
};
use crate::wires::protobuf::{TopicFields, current_epoch_ms};

const STREAMER_ROUTE_ID: u32 = 1;

type M06Kernel = UStreamerKernel<1, 4, 2, 0, 1>;
type M06Config = ValidatedStreamerConfig<1, 4, 2, 0, 1>;

/// Operating mode for `--internal-scenario-worker safety-streamer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamerMode {
    /// Positive `M06` opaque native forwarding via `ForwardDriver` over
    /// `SourceAccess` ingress -> `Held` egress.
    ForwardNativeE2e,
    /// `M06` `MidCopySourceMutation` fault: triggers sender `/dev/shm` mutation
    /// inside `SourceAccess` `Rx::copy_payload_into` while `ForwardDriver`
    /// stays opaque and forwards the copied bytes to egress.
    MidCopySourceMutation {
        mutate_now_file: String,
        mutated_done_file: String,
    },
    /// `M06` `TraitPathRefusal` fault on ingress `Rx`: wraps live
    /// `Iceoryx2ShmSubscriber` in `RefusingRx` after proving inherent readiness,
    /// then invokes `ForwardDriver::forward_one`.
    IngressTraitRefusal,
    /// Egress `Tx` refusal verification: wraps live `Iceoryx2ShmPublisher` in
    /// `RefusingTx`, then invokes `ForwardDriver::forward_one`.
    EgressTraitRefusal,
}

/// Typed invocation spec for `--internal-scenario-worker safety-streamer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyStreamerSpec {
    /// Mode-specific streamer behavior.
    pub mode: StreamerMode,
    /// Distinct non-zero `TransportOrigin` for the ingress subscriber port.
    pub ingress_origin: u32,
    /// Distinct non-zero `TransportOrigin` for the egress publisher port.
    pub egress_origin: u32,
    /// Isolated `iceoryx2` SHM root directory for the ingress leg.
    pub ingress_root: String,
    /// Isolated `iceoryx2` SHM root directory for the egress leg.
    pub egress_root: String,
    /// Ingress SHM service name.
    pub ingress_service: String,
    /// Egress SHM service name.
    pub egress_service: String,
    /// Configured Publish topic route identity.
    pub topic: TopicFields,
    /// Configured native protected encoding identifier (`0xF001`).
    pub encoding_id: u16,
    /// Configured native payload alignment (`8`).
    pub payload_alignment: usize,
    /// Receiver ready file waited on before opening egress publisher.
    pub wait_receiver_ready: String,
    /// Ready file published once ingress subscriber is open.
    pub streamer_ingress_ready_file: String,
    /// Ready file published once egress publisher is open and warmed.
    pub streamer_egress_ready_file: String,
    /// Sender ready file waited on before warming ingress subscriber connections.
    pub wait_sender_ready: String,
    /// Egress connected file waited on before finishing egress publisher warmup.
    pub wait_egress_connected: String,
    /// Ingress connected file written once both legs are warmed.
    pub ingress_connected_file: String,
    /// Sent file waited on before entering the `ForwardDriver` hot window.
    pub wait_sent: String,
    /// Forwarded file written after `ForwardDriver::forward_one` completes.
    pub forwarded_file: String,
    /// Sender done file written so sender can retire cleanly.
    pub sender_done_file: String,
    /// Receiver done file waited on before retiring egress publisher.
    pub wait_receiver_done: String,
    /// Cooperative cancel sentinel file path.
    pub cancel_file: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `safety-streamer`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyStreamerReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured ingress `TransportOrigin` raw value.
    pub ingress_origin: u32,
    /// Configured egress `TransportOrigin` raw value.
    pub egress_origin: u32,
    /// Number of frames forwarded cleanly (`1` on success, `0` on refusal).
    pub forwarded: u32,
    /// Forwarded payload bytes reported by `ForwardStep::Forwarded`.
    pub forwarded_payload_bytes: Option<u32>,
    /// Planned copy count from kernel `CarrierPlacement` (plan only; runtime
    /// evidence comes from `ingress_rx_counters.copy_payload_into_calls`).
    pub kernel_plan_copies: Option<u8>,
    /// Whether kernel occupied/awaiting/fault slots are all cleanly zero after step.
    pub kernel_slots_clean: bool,
    /// Whether the `MidCopySourceMutation` `SourceAccess` copy hook fired.
    pub mutation_hook_triggered: bool,
    /// API-level `up_core::Rx` wrapper counters on ingress (`SourceAccess`).
    pub ingress_rx_counters: RxApiCounters,
    /// API-level `up_core::Tx` wrapper counters on egress (`Held`).
    pub egress_tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured inside the `ForwardDriver` hot window.
    pub hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Refusal tag (`"none"`, `"trait_path_refused"`, `"egress_trait_refused"`, etc.).
    pub refusal: String,
    /// Count of successful inherent readiness checks (`ingress_trait_refusal` mode).
    pub inherent_ready_probes: u32,
    /// Exact `up_core::Rx` trait operation that failed (`ingress_trait_refusal` mode).
    pub refused_op: Option<TraitOp>,
    /// Typed refusal outcome (`ingress_trait_refusal` mode).
    pub refused_outcome: Option<TraitRefusalOutcome>,
    /// Configured non-OK raw `UStatusCode` injected on `Rx::poll`.
    pub expected_refusal_status_code: i32,
    /// Raw non-OK `UStatusCode` returned by the refusing trait call.
    pub refused_status_code: i32,
}

fn validate_and_build_kernel(spec: &SafetyStreamerSpec, topic: &UUri) -> Result<M06Kernel, String> {
    if spec.ingress_origin == 0
        || spec.egress_origin == 0
        || spec.ingress_origin == spec.egress_origin
    {
        return Err(format!(
            "safety-streamer requires distinct non-zero origins (ingress={}, egress={})",
            spec.ingress_origin, spec.egress_origin
        ));
    }
    // Verify native encoding and alignment explicitly at binding setup before
    // constructing the kernel or driver.
    if spec.encoding_id != NATIVE_E2E_PROFILE1_ENCODING.0 {
        return Err(format!(
            "safety-streamer binding requires protected native encoding 0x{:04x}, got 0x{:04x}",
            NATIVE_E2E_PROFILE1_ENCODING.0, spec.encoding_id
        ));
    }
    if spec.payload_alignment != NATIVE_VALUE_ALIGN || !spec.payload_alignment.is_power_of_two() {
        return Err(format!(
            "safety-streamer binding requires power-of-two native alignment {}, got {}",
            NATIVE_VALUE_ALIGN, spec.payload_alignment
        ));
    }
    let align_u32 =
        u32::try_from(spec.payload_alignment).map_err(|_| "alignment exceeds u32".to_owned())?;
    let max_payload =
        u64::try_from(SHM_MAX_PAYLOAD).map_err(|_| "SHM_MAX_PAYLOAD exceeds u64".to_owned())?;
    if max_payload < u64::try_from(NATIVE_PROTECTED_OUTER_LEN).unwrap_or(u64::MAX) {
        return Err("SHM_MAX_PAYLOAD smaller than protected native outer extent".to_owned());
    }

    let native_id = NativeIdentity {
        name: NATIVE_WRITER_FINGERPRINT,
        encoding: spec.encoding_id,
        alignment: align_u32,
    };
    let transient = RetryCodes::new().including(UCode::Unavailable);
    let mut cfg = M06Config::new();
    cfg.add_route(RouteDescriptor {
        id: STREAMER_ROUTE_ID,
        source: topic.clone(),
        path: RoutePath {
            ingress: CarrierLeg::Slot,
            egress: CarrierLeg::Slot,
            ingress_native: Some(native_id),
            egress_native: Some(native_id),
            loan_access: LoanAccess::SourceAccess,
            output_layout: 0,
        },
        payload: PayloadPolicy {
            declared_native: Some(native_id),
            encoding_filter: None,
        },
        limits: RouteLimits {
            max_payload,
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
    .map_err(|err| format!("ValidatedStreamerConfig::add_route failed: {err:?}"))?;

    Ok(UStreamerKernel::new(cfg))
}

fn classify_step_fault(fault: StepFault) -> (&'static str, TraitOp, TraitRefusalOutcome, i32) {
    match fault {
        StepFault::IngressPoll(code) => (
            "ingress_poll",
            TraitOp::Poll,
            TraitRefusalOutcome::PollReturnedError,
            code.raw_code(),
        ),
        StepFault::IngressInspect(code) => (
            "ingress_inspect",
            TraitOp::Meta,
            TraitRefusalOutcome::PostPollError,
            code.raw_code(),
        ),
        StepFault::IngressInspectAfterAdmission { status, .. } => (
            "ingress_inspect_after_admission",
            TraitOp::MetadataBytes,
            TraitRefusalOutcome::PostPollError,
            status.raw_code(),
        ),
        StepFault::IngressRead { status, .. } => (
            "ingress_read",
            TraitOp::CopyPayloadInto,
            TraitRefusalOutcome::PostPollError,
            status.raw_code(),
        ),
        StepFault::Kernel(_) => (
            "kernel",
            TraitOp::Meta,
            TraitRefusalOutcome::PostPollError,
            UStatusCode::INTERNAL.raw_code(),
        ),
        StepFault::RouteMismatch { .. } => (
            "route_mismatch",
            TraitOp::Meta,
            TraitRefusalOutcome::PostPollError,
            UStatusCode::PERMISSION_DENIED.raw_code(),
        ),
        StepFault::UnexpectedKernelState => (
            "unexpected_kernel_state",
            TraitOp::Meta,
            TraitRefusalOutcome::PostPollError,
            UStatusCode::INTERNAL.raw_code(),
        ),
        StepFault::EgressAbort { status, .. } => (
            "egress_abort",
            TraitOp::Abort,
            TraitRefusalOutcome::PostPollError,
            status.raw_code(),
        ),
        StepFault::ForeignToken { status, .. } => (
            "foreign_token",
            TraitOp::Release,
            TraitRefusalOutcome::PostPollError,
            status.raw_code(),
        ),
    }
}

fn kernel_slots_are_clean(kernel: &M06Kernel) -> bool {
    kernel.occupied(STREAMER_ROUTE_ID) == Ok(0)
        && kernel.awaiting_release(STREAMER_ROUTE_ID) == Ok(0)
        && kernel.has_internal_fault(STREAMER_ROUTE_ID) == Ok(false)
}

fn make_binding(ingress: up_core::RouteHandle, egress: up_core::RouteHandle) -> ForwardingBinding {
    ForwardingBinding {
        route_id: STREAMER_ROUTE_ID,
        ingress,
        egress,
        metadata: MetadataEvidence::reused(0, CoverageChange::Unchanged, ProtectionClaim::Claimed),
        native_representation: Some(NATIVE_WRITER_FINGERPRINT),
    }
}

pub(crate) fn run_safety_streamer(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: SafetyStreamerSpec = serde_json::from_str(spec_json)
        .map_err(|err| format!("invalid safety-streamer spec: {err}"))?;
    let timeout = Duration::from_millis(spec.timeout_ms);
    let cancel = Path::new(&spec.cancel_file);
    let pid = std::process::id();
    let topic = spec.topic.to_uri()?;
    let mut kernel = validate_and_build_kernel(&spec, &topic)?;
    let align_u32 =
        u32::try_from(spec.payload_alignment).map_err(|_| "alignment exceeds u32".to_owned())?;

    let in_cfg = aligned_shm_config(
        &spec.ingress_service,
        &spec.ingress_root,
        spec.payload_alignment,
    );
    let out_cfg = aligned_shm_config(
        &spec.egress_service,
        &spec.egress_root,
        spec.payload_alignment,
    );

    match &spec.mode {
        StreamerMode::ForwardNativeE2e => {
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "safety-streamer-ingress",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                align_u32,
                "safety-streamer-ingress",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_ready),
                Some(cancel),
                timeout,
            )?;
            let mut egress_tx = CountingTx::new(open_m03_publisher::<4>(
                &out_cfg,
                TransportOrigin(spec.egress_origin),
                "safety-streamer-egress",
            )?);
            let out_route = prepare_publish_tx_route_with_align(
                &mut egress_tx,
                &topic,
                align_u32,
                "safety-streamer-egress",
            )?;
            let (egress_warm1, cold1) =
                measure_cold_alloc_window(|| egress_tx.inner().update_connections());
            egress_warm1.map_err(|err| format!("streamer egress warm1 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_egress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_egress_connected),
                Some(cancel),
                timeout,
            )?;
            let (warm2, cold2) = measure_cold_alloc_window(|| {
                ingress_rx
                    .inner()
                    .update_connections()
                    .and_then(|()| egress_tx.inner().update_connections())
            });
            warm2.map_err(|err| format!("streamer warm2 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let now_ms = current_epoch_ms()?.as_millis();
            let binding = make_binding(in_route, out_route);

            let (step_res, hot_alloc) = measure_hot_alloc_window(|| {
                let mark = ingress_rx.drain_mark();
                let mut driver = ForwardDriver::new(&mut kernel, &mut ingress_rx, &mut egress_tx);
                driver.forward_one(binding, mark, Some(now_ms))
            });
            let step =
                step_res.map_err(|err| format!("ForwardDriver::forward_one failed: {err}"))?;
            let (forwarded, forwarded_payload_bytes, kernel_plan_copies) = match step {
                ForwardStep::Forwarded {
                    route,
                    attempts,
                    payload_bytes,
                    placement,
                    ..
                } if route == STREAMER_ROUTE_ID && attempts == 1 => {
                    (1_u32, payload_bytes, Some(placement.copies))
                }
                other => {
                    return Err(format!(
                        "ForwardDriver::forward_one unexpected outcome: {other:?}"
                    ));
                }
            };

            write_ready_file_atomic(Path::new(&spec.forwarded_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            ingress_rx
                .retire_rx(in_route)
                .map_err(|code| format!("streamer Rx::retire_rx failed: {code:?}"))?;
            egress_tx
                .retire_tx(out_route)
                .map_err(|code| format!("streamer Tx::retire_tx failed: {code:?}"))?;

            emit_worker_report(&SafetyStreamerReport {
                pid,
                ingress_origin: ingress_rx.inner().origin().0,
                egress_origin: egress_tx.inner().origin().0,
                forwarded,
                forwarded_payload_bytes,
                kernel_plan_copies,
                kernel_slots_clean: slots_clean,
                mutation_hook_triggered: false,
                ingress_rx_counters: ingress_rx.counters(),
                egress_tx_counters: egress_tx.counters(),
                hot_alloc_calls: hot_alloc.alloc_calls,
                cold_alloc_calls: cold1.alloc_calls.saturating_add(cold2.alloc_calls),
                refusal: "none".to_owned(),
                ..Default::default()
            })?;
            drop(egress_tx);
            drop(ingress_rx);
            Ok(())
        }
        StreamerMode::MidCopySourceMutation {
            mutate_now_file,
            mutated_done_file,
        } => {
            let sub = open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "safety-streamer-midcopy-ingress",
            )?;
            let trigger_path = mutate_now_file.clone();
            let done_path = mutated_done_file.clone();
            let cancel_path_owned = spec.cancel_file.clone();
            let mut ingress_rx = CountingRx::new(MutatingHookRx::new(sub, move || {
                write_ready_file_atomic(Path::new(&trigger_path), &format!("pid={pid}\n"))
                    .map_err(|_| UStatusCode::INTERNAL)?;
                wait_for_ready_or_cancel(
                    Path::new(&done_path),
                    Some(Path::new(&cancel_path_owned)),
                    timeout,
                )
                .map(|_| ())
                .map_err(|_| UStatusCode::DEADLINE_EXCEEDED)
            }));
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                align_u32,
                "safety-streamer-midcopy-ingress",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_ready),
                Some(cancel),
                timeout,
            )?;
            let mut egress_tx = CountingTx::new(open_m03_publisher::<4>(
                &out_cfg,
                TransportOrigin(spec.egress_origin),
                "safety-streamer-midcopy-egress",
            )?);
            let out_route = prepare_publish_tx_route_with_align(
                &mut egress_tx,
                &topic,
                align_u32,
                "safety-streamer-midcopy-egress",
            )?;
            let (egress_warm1, cold1) =
                measure_cold_alloc_window(|| egress_tx.inner().update_connections());
            egress_warm1.map_err(|err| format!("midcopy egress warm1 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_egress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_egress_connected),
                Some(cancel),
                timeout,
            )?;
            let (warm2, cold2) = measure_cold_alloc_window(|| {
                ingress_rx
                    .inner()
                    .inner()
                    .update_connections()
                    .and_then(|()| egress_tx.inner().update_connections())
            });
            warm2.map_err(|err| format!("midcopy warm2 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let now_ms = current_epoch_ms()?.as_millis();
            let binding = make_binding(in_route, out_route);
            let mark = ingress_rx.drain_mark();
            let step = {
                let mut driver = ForwardDriver::new(&mut kernel, &mut ingress_rx, &mut egress_tx);
                driver
                    .forward_one(binding, mark, Some(now_ms))
                    .map_err(|err| format!("midcopy ForwardDriver::forward_one failed: {err}"))?
            };
            let (forwarded, forwarded_payload_bytes, kernel_plan_copies) = match step {
                ForwardStep::Forwarded {
                    route,
                    attempts,
                    payload_bytes,
                    placement,
                    ..
                } if route == STREAMER_ROUTE_ID && attempts == 1 => {
                    (1_u32, payload_bytes, Some(placement.copies))
                }
                other => {
                    return Err(format!(
                        "midcopy ForwardDriver::forward_one unexpected outcome: {other:?}"
                    ));
                }
            };

            write_ready_file_atomic(Path::new(&spec.forwarded_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let hook_triggered = ingress_rx.inner().triggered();
            ingress_rx
                .retire_rx(in_route)
                .map_err(|code| format!("midcopy Rx::retire_rx failed: {code:?}"))?;
            egress_tx
                .retire_tx(out_route)
                .map_err(|code| format!("midcopy Tx::retire_tx failed: {code:?}"))?;

            emit_worker_report(&SafetyStreamerReport {
                pid,
                ingress_origin: ingress_rx.inner().inner().origin().0,
                egress_origin: egress_tx.inner().origin().0,
                forwarded,
                forwarded_payload_bytes,
                kernel_plan_copies,
                kernel_slots_clean: slots_clean,
                mutation_hook_triggered: hook_triggered,
                ingress_rx_counters: ingress_rx.counters(),
                egress_tx_counters: egress_tx.counters(),
                hot_alloc_calls: 0,
                cold_alloc_calls: cold1.alloc_calls.saturating_add(cold2.alloc_calls),
                refusal: "none".to_owned(),
                ..Default::default()
            })?;
            drop(egress_tx);
            drop(ingress_rx);
            Ok(())
        }
        StreamerMode::IngressTraitRefusal => {
            let sub = open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "safety-streamer-refusal-ingress",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut ingress_rx = CountingRx::new(RefusingRx::new(sub, injected_status));
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                align_u32,
                "safety-streamer-refusal-ingress",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_ready),
                Some(cancel),
                timeout,
            )?;
            let mut egress_tx = CountingTx::new(open_m03_publisher::<4>(
                &out_cfg,
                TransportOrigin(spec.egress_origin),
                "safety-streamer-refusal-egress",
            )?);
            let out_route = prepare_publish_tx_route_with_align(
                &mut egress_tx,
                &topic,
                align_u32,
                "safety-streamer-refusal-egress",
            )?;
            let (egress_warm1, cold1) =
                measure_cold_alloc_window(|| egress_tx.inner().update_connections());
            egress_warm1.map_err(|err| format!("refusal egress warm1 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_egress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_egress_connected),
                Some(cancel),
                timeout,
            )?;
            let (warm2, cold2) = measure_cold_alloc_window(|| {
                ingress_rx
                    .inner()
                    .inner()
                    .update_connections()
                    .and_then(|()| egress_tx.inner().update_connections())
            });
            warm2.map_err(|err| format!("refusal warm2 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;

            // Prove inherent readiness sees the live frame in ingress SHM before
            // invoking `ForwardDriver::forward_one` over `RefusingRx`.
            let deadline = Instant::now() + timeout;
            let mut inherent_ready_probes = 0_u32;
            while Instant::now() < deadline {
                if is_worker_cancelled(Some(cancel)) {
                    return Err("streamer cancelled waiting for inherent readiness".to_owned());
                }
                let _ = ingress_rx.inner().inner().update_connections();
                if ingress_rx
                    .inner()
                    .inner()
                    .has_samples()
                    .map_err(|err| format!("streamer has_samples failed: {err}"))?
                {
                    inherent_ready_probes = inherent_ready_probes.saturating_add(1);
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            if inherent_ready_probes == 0 {
                return Err(
                    "streamer trait-refusal expected inherent has_samples() == true".to_owned(),
                );
            }

            let expected_refusal = ingress_rx.inner().refusal();
            let now_ms = current_epoch_ms()?.as_millis();
            let binding = make_binding(in_route, out_route);
            let mark = ingress_rx.drain_mark();
            let step_res = {
                let mut driver = ForwardDriver::new(&mut kernel, &mut ingress_rx, &mut egress_tx);
                driver.forward_one(binding, mark, Some(now_ms))
            };
            let (forwarded, refusal, refused_op, refused_outcome, refused_status_code) =
                match step_res {
                    Ok(ForwardStep::Forwarded { .. }) => (
                        1_u32,
                        "none".to_owned(),
                        None,
                        Some(TraitRefusalOutcome::UnexpectedDelivery),
                        0_i32,
                    ),
                    Ok(ForwardStep::Empty) => (
                        0_u32,
                        "trait_path_empty_poll".to_owned(),
                        Some(TraitOp::Poll),
                        Some(TraitRefusalOutcome::PollReturnedEmpty),
                        0_i32,
                    ),
                    Err(DriverError::Step(fault)) => {
                        let (label, op, outcome, status_raw) = classify_step_fault(fault);
                        let tag = match fault {
                            StepFault::IngressPoll(code) if code == expected_refusal => {
                                "trait_path_refused".to_owned()
                            }
                            StepFault::IngressPoll(_) => "trait_path_wrong_status".to_owned(),
                            _ => format!("trait_path_unexpected_{label}"),
                        };
                        (0_u32, tag, Some(op), Some(outcome), status_raw)
                    }
                    Err(DriverError::IngressRelease { release, .. }) => (
                        0_u32,
                        format!("trait_path_unexpected_ingress_release_{}", release.status),
                        Some(TraitOp::Release),
                        Some(TraitRefusalOutcome::PostPollError),
                        release.status.raw_code(),
                    ),
                    Ok(_) => (
                        0_u32,
                        "trait_path_unexpected_step".to_owned(),
                        Some(TraitOp::Meta),
                        Some(TraitRefusalOutcome::PostPollError),
                        UStatusCode::INTERNAL.raw_code(),
                    ),
                };

            write_ready_file_atomic(Path::new(&spec.forwarded_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let _ = ingress_rx.retire_rx(in_route);
            let _ = egress_tx.retire_tx(out_route);

            emit_worker_report(&SafetyStreamerReport {
                pid,
                ingress_origin: ingress_rx.inner().inner().origin().0,
                egress_origin: egress_tx.inner().origin().0,
                forwarded,
                forwarded_payload_bytes: None,
                kernel_plan_copies: None,
                kernel_slots_clean: slots_clean,
                mutation_hook_triggered: false,
                ingress_rx_counters: ingress_rx.counters(),
                egress_tx_counters: egress_tx.counters(),
                hot_alloc_calls: 0,
                cold_alloc_calls: cold1.alloc_calls.saturating_add(cold2.alloc_calls),
                refusal,
                inherent_ready_probes,
                refused_op,
                refused_outcome,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
            })?;
            drop(egress_tx);
            drop(ingress_rx);
            Ok(())
        }
        StreamerMode::EgressTraitRefusal => {
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "safety-streamer-egress-refusal-in",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                align_u32,
                "safety-streamer-egress-refusal-in",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_ready),
                Some(cancel),
                timeout,
            )?;
            let pub_port = open_m03_publisher::<4>(
                &out_cfg,
                TransportOrigin(spec.egress_origin),
                "safety-streamer-egress-refusal-out",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut egress_tx = CountingTx::new(RefusingTx::new(pub_port, injected_status));
            let out_route = prepare_publish_tx_route_with_align(
                &mut egress_tx,
                &topic,
                align_u32,
                "safety-streamer-egress-refusal-out",
            )?;
            let (egress_warm1, cold1) =
                measure_cold_alloc_window(|| egress_tx.inner().inner().update_connections());
            egress_warm1.map_err(|err| format!("egress-refusal warm1 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_egress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_egress_connected),
                Some(cancel),
                timeout,
            )?;
            let (warm2, cold2) = measure_cold_alloc_window(|| {
                ingress_rx
                    .inner()
                    .update_connections()
                    .and_then(|()| egress_tx.inner().inner().update_connections())
            });
            warm2.map_err(|err| format!("egress-refusal warm2 failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let expected_refusal = egress_tx.inner().refusal();
            let now_ms = current_epoch_ms()?.as_millis();
            let binding = make_binding(in_route, out_route);
            let mark = ingress_rx.drain_mark();
            let step_res = {
                let mut driver = ForwardDriver::new(&mut kernel, &mut ingress_rx, &mut egress_tx);
                driver.forward_one(binding, mark, Some(now_ms))
            };
            let observed_tx_refusal = egress_tx.last_refused();
            let tx_counts_after = egress_tx.counters();
            let (forwarded, refusal, refused_op, refused_status_code) = match step_res {
                Ok(ForwardStep::Discarded {
                    route,
                    attempts,
                    cause: ForwardError::Failed { status },
                    ..
                }) => {
                    let observed_code = status.to_status_code();
                    let observed_op = observed_tx_refusal.map(|(op, _)| op);
                    let tx_observed_matching_reserve_refusal = observed_tx_refusal
                        == Some((TraitOp::Reserve, observed_code))
                        && tx_counts_after.reserve_attempts == 1
                        && tx_counts_after.reserve_refusals == 1
                        && tx_counts_after.reserve_calls == 0
                        && tx_counts_after.slot_mut_calls == 0
                        && tx_counts_after.commit_calls == 0
                        && tx_counts_after.abort_calls == 0;
                    let tag = if route == STREAMER_ROUTE_ID
                        && attempts == 1
                        && observed_code == expected_refusal
                        && tx_observed_matching_reserve_refusal
                    {
                        "egress_trait_refused".to_owned()
                    } else if observed_code != expected_refusal {
                        format!("egress_discard_wrong_status_{}", observed_code.raw_code())
                    } else if !tx_observed_matching_reserve_refusal {
                        format!("egress_discard_wrong_op_{observed_op:?}")
                    } else {
                        format!("egress_discard_unexpected_route_{route}_attempts_{attempts}")
                    };
                    (0_u32, tag, observed_op, observed_code.raw_code())
                }
                Ok(ForwardStep::Discarded {
                    attempts, cause, ..
                }) => (
                    0_u32,
                    format!("egress_discard_non_failed_cause_{cause}_attempts_{attempts}"),
                    observed_tx_refusal.map(|(op, _)| op),
                    observed_tx_refusal.map_or(0_i32, |(_, code)| code.raw_code()),
                ),
                Ok(ForwardStep::Forwarded { .. }) => (1_u32, "none".to_owned(), None, 0_i32),
                Ok(other) => (
                    0_u32,
                    format!("unexpected_step_{other:?}"),
                    observed_tx_refusal.map(|(op, _)| op),
                    observed_tx_refusal.map_or(0_i32, |(_, code)| code.raw_code()),
                ),
                Err(err) => (
                    0_u32,
                    format!("driver_err_{err}"),
                    observed_tx_refusal.map(|(op, _)| op),
                    observed_tx_refusal.map_or(0_i32, |(_, code)| code.raw_code()),
                ),
            };

            write_ready_file_atomic(Path::new(&spec.forwarded_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let _ = ingress_rx.retire_rx(in_route);
            let _ = egress_tx.retire_tx(out_route);

            emit_worker_report(&SafetyStreamerReport {
                pid,
                ingress_origin: ingress_rx.inner().origin().0,
                egress_origin: egress_tx.inner().inner().origin().0,
                forwarded,
                forwarded_payload_bytes: None,
                kernel_plan_copies: None,
                kernel_slots_clean: slots_clean,
                mutation_hook_triggered: false,
                ingress_rx_counters: ingress_rx.counters(),
                egress_tx_counters: egress_tx.counters(),
                hot_alloc_calls: 0,
                cold_alloc_calls: cold1.alloc_calls.saturating_add(cold2.alloc_calls),
                refusal,
                refused_op,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
                ..Default::default()
            })?;
            drop(egress_tx);
            drop(ingress_rx);
            Ok(())
        }
    }
}
