// SPDX-License-Identifier: Apache-2.0

//! Cross-domain Black-Channel QM streamer role executors
//! (`qm-streamer-ingress` and `qm-streamer-egress`) instantiating shipping
//! [`up_streamer::ShmToClassicDriver`], [`up_streamer::ClassicToShmDriver`],
//! [`up_streamer::ClassicInboxListener`], [`up_transport_iceoryx2`] `Tx`/`Rx`,
//! [`up_transport_zenoh::ZenohTransport`] behind `Arc<dyn up_rust::UTransport>`,
//! and [`up_wire_protobuf::ProtobufAttributesCodec`] behind
//! `Arc<dyn up_rust::AttributesCodec>`.
//!
//! Adds type instantiation, route configuration, and fault wrappers only —
//! zero synthetic relay or conversion shortcuts.

use std::future::Future;
use std::path::Path;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use up_core::frame::{AdmissionPath, TransportOrigin};
use up_core::time::EpochMs;
use up_core::{
    AuthorityName, EntityId, RefusalCode, Rx, Tx, UCode, UMessageType, UPriority, UStatusCode, UUri,
};
use up_rust::platform::WallClock;
use up_rust::{
    AttributesCodec, BoxFuture, CommitError, Exposure, ListenerGuard, SendFuture, TransportId,
    TransportIdentity, UAttributes, UListener, UMessage, UStatus, UTransport,
};
use up_streamer::{
    ClassicInboxListener, ClassicToShmBinding, ClassicToShmDriver, MetadataRejectReason,
    ShmPreSendOutcome, ShmToClassicBinding, ShmToClassicDriver, ShmToClassicError,
    ShmToClassicFault, ShmToClassicStep,
};
use up_streamer_core::{
    CarrierLeg, CoverageChange, EncodingFilter, ForwardError, LoanAccess, MetadataEvidence,
    OverflowStrategy, PayloadPolicy, ProtectionClaim, QueuePolicy, RetryCodes, RetryPolicy,
    RouteDescriptor, RouteLimits, RoutePath, UStreamerKernel, ValidatedStreamerConfig,
};
use up_transport_zenoh::{UFrame, ZenohTransport, ZenohTransportConfig};
use up_wire_protobuf::ProtobufAttributesCodec as QmProtobufAttributesCodec;
use up_wire_protobuf_core::PROTOBUF_WIRE_FORMAT_ID;

use crate::instrumentation::{
    CountingRx, CountingTx, HotAllocRx, HotAllocTx, RefusingRx, RxApiCounters, TxApiCounters,
    WithholdingReleaseRx, measure_cold_alloc_window, verify_counting_allocator_installed,
};
use crate::model::{TraitOp, TraitRefusalOutcome};
use crate::process_harness::{wait_for_ready_or_cancel, write_ready_file_atomic};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    SHM_MAX_PAYLOAD, default_shm_config, open_m03_publisher, open_m03_subscriber,
    prepare_publish_rx_route_with_path, prepare_publish_tx_route,
};
use crate::wires::e2e::topic_payload_flip_offset;
use crate::wires::native::NATIVE_WRITER_FINGERPRINT;
use crate::wires::protobuf::{TopicFields, current_epoch_ms};

const QM_ROUTE_ID: u32 = 1;
const QM_ENCODING_FILTER_ID: u32 = 1;

type QmKernel = UStreamerKernel<1, 1, 0, 0, 1>;
type QmConfig = ValidatedStreamerConfig<1, 1, 0, 0, 1>;

struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn now_ms(&self) -> Option<u64> {
        current_epoch_ms().ok().map(EpochMs::as_millis)
    }
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_timeout<F: Future>(future: F, timeout: Duration) -> Result<F::Output, String> {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(future);
    let deadline = Instant::now() + timeout;
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return Ok(out),
            Poll::Pending => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "async operation timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::park_timeout(remaining.min(Duration::from_millis(20)));
            }
        }
    }
}

fn close_zenoh_transport(zenoh: Arc<ZenohTransport>) {
    if let Ok(owned) = Arc::try_unwrap(zenoh) {
        let _ = owned.close();
    }
}

fn build_shm_to_classic_kernel(
    topic: &UUri,
    allowed_encoding: u16,
    retries: u8,
) -> Result<QmKernel, String> {
    let max_payload =
        u64::try_from(SHM_MAX_PAYLOAD).map_err(|_| "SHM_MAX_PAYLOAD exceeds u64".to_owned())?;
    let transient = RetryCodes::new().including(UCode::Unavailable);
    let mut cfg = QmConfig::new();
    cfg.add_route(RouteDescriptor {
        id: QM_ROUTE_ID,
        source: topic.clone(),
        path: RoutePath {
            ingress: CarrierLeg::Slot,
            egress: CarrierLeg::Bytes,
            ingress_native: None,
            egress_native: None,
            loan_access: LoanAccess::SourceAccess,
            output_layout: 0,
        },
        payload: PayloadPolicy {
            declared_native: None,
            encoding_filter: Some(EncodingFilter {
                filter: QM_ENCODING_FILTER_ID,
                accepted: [Some(allowed_encoding)],
            }),
        },
        limits: RouteLimits {
            max_payload,
            max_token: 0,
            envelope_fields: 12,
        },
        retry: RetryPolicy {
            retries,
            transient,
            eligible: transient,
        },
        queue: QueuePolicy {
            retention: 0,
            capacity: 1,
            overflow: OverflowStrategy::Newest,
        },
        monitors: [],
    })
    .map_err(|err| format!("ValidatedStreamerConfig::add_route(shm->classic) failed: {err:?}"))?;
    Ok(UStreamerKernel::new(cfg))
}

fn build_classic_to_shm_kernel(topic: &UUri, allowed_encoding: u16) -> Result<QmKernel, String> {
    let max_payload =
        u64::try_from(SHM_MAX_PAYLOAD).map_err(|_| "SHM_MAX_PAYLOAD exceeds u64".to_owned())?;
    let mut cfg = QmConfig::new();
    cfg.add_route(RouteDescriptor {
        id: QM_ROUTE_ID,
        source: topic.clone(),
        path: RoutePath {
            ingress: CarrierLeg::Bytes,
            egress: CarrierLeg::Slot,
            ingress_native: None,
            egress_native: None,
            loan_access: LoanAccess::Held,
            output_layout: 0,
        },
        payload: PayloadPolicy {
            declared_native: None,
            encoding_filter: Some(EncodingFilter {
                filter: QM_ENCODING_FILTER_ID,
                accepted: [Some(allowed_encoding)],
            }),
        },
        limits: RouteLimits {
            max_payload,
            max_token: 0,
            envelope_fields: 12,
        },
        retry: RetryPolicy {
            retries: 0,
            transient: RetryCodes::new(),
            eligible: RetryCodes::new(),
        },
        queue: QueuePolicy {
            retention: 0,
            capacity: 1,
            overflow: OverflowStrategy::Newest,
        },
        monitors: [],
    })
    .map_err(|err| format!("ValidatedStreamerConfig::add_route(classic->shm) failed: {err:?}"))?;
    Ok(UStreamerKernel::new(cfg))
}

fn kernel_slots_are_clean(kernel: &QmKernel) -> bool {
    kernel.occupied(QM_ROUTE_ID) == Ok(0)
        && kernel.awaiting_release(QM_ROUTE_ID) == Ok(0)
        && kernel.has_internal_fault(QM_ROUTE_ID) == Ok(false)
}

fn shm_to_classic_binding(
    ingress: up_core::RouteHandle,
    native_representation: Option<u64>,
) -> ShmToClassicBinding {
    ShmToClassicBinding {
        route_id: QM_ROUTE_ID,
        ingress,
        metadata: MetadataEvidence::reused(0, CoverageChange::Unchanged, ProtectionClaim::Claimed),
        native_representation,
        require_raw_metadata: true,
    }
}

/// Pass-through Classic `UTransport` wrapper recording send call counts.
struct CountingClassicTransport {
    inner: Arc<ZenohTransport>,
    send_calls: AtomicU32,
}

impl CountingClassicTransport {
    fn new(inner: Arc<ZenohTransport>) -> Self {
        Self {
            inner,
            send_calls: AtomicU32::new(0),
        }
    }

    fn send_calls(&self) -> u32 {
        self.send_calls.load(Ordering::SeqCst)
    }
}

impl TransportIdentity for CountingClassicTransport {
    fn transport_id(&self) -> TransportId {
        self.inner.transport_id()
    }
}

impl UTransport for CountingClassicTransport {
    fn send(&self, message: UMessage) -> SendFuture<'_> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.send(message)
    }

    fn send_owned(self: Arc<Self>, message: UMessage) -> SendFuture<'static> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        Arc::clone(&self.inner).send_owned(message)
    }

    fn register_listener<'a>(
        &'a self,
        source: &'a UUri,
        sink: Option<&'a UUri>,
        listener: Arc<dyn UListener>,
    ) -> BoxFuture<'a, Result<ListenerGuard, UStatus>> {
        self.inner.register_listener(source, sink, listener)
    }
}

/// Fault wrapper around `ZenohTransport` that flips 1 covered payload bit in
/// transit on the Classic Zenoh hop (`M08` `BitFlip`).
struct BitFlipClassicTransport {
    inner: Arc<ZenohTransport>,
    send_calls: AtomicU32,
}

fn internal_not_exposed(msg: &str) -> CommitError {
    CommitError::not_exposed(UStatus::fail(UCode::Internal, msg))
}

impl BitFlipClassicTransport {
    fn new(inner: Arc<ZenohTransport>) -> Self {
        Self {
            inner,
            send_calls: AtomicU32::new(0),
        }
    }

    fn flip_message(message: UMessage) -> Result<UMessage, CommitError> {
        let attrs = message.attributes().clone();
        let mut payload = message
            .try_payload()
            .map_err(|s| {
                CommitError::try_new(s.clone(), Exposure::NotExposed)
                    .unwrap_or_else(|_| CommitError::not_exposed(s))
            })?
            .ok_or_else(|| internal_not_exposed("bitflip fault message had empty payload"))?
            .to_vec();
        let offset = topic_payload_flip_offset();
        let Some(target) = payload.get_mut(offset) else {
            return Err(internal_not_exposed("bitflip offset out of payload bounds"));
        };
        *target ^= 0x01;
        UMessage::from_parts(attrs, Some(payload))
            .map_err(|_| internal_not_exposed("failed to rebuild bitflipped UMessage"))
    }
}

impl TransportIdentity for BitFlipClassicTransport {
    fn transport_id(&self) -> TransportId {
        self.inner.transport_id()
    }
}

impl UTransport for BitFlipClassicTransport {
    fn send(&self, message: UMessage) -> SendFuture<'_> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        match Self::flip_message(message) {
            Ok(mutated) => self.inner.send(mutated),
            Err(err) => SendFuture::from_ready(Err(err)),
        }
    }

    fn send_owned(self: Arc<Self>, message: UMessage) -> SendFuture<'static> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        match Self::flip_message(message) {
            Ok(mutated) => Arc::clone(&self.inner).send_owned(mutated),
            Err(err) => SendFuture::from_ready(Err(err)),
        }
    }

    fn register_listener<'a>(
        &'a self,
        source: &'a UUri,
        sink: Option<&'a UUri>,
        listener: Arc<dyn UListener>,
    ) -> BoxFuture<'a, Result<ListenerGuard, UStatus>> {
        self.inner.register_listener(source, sink, listener)
    }
}

/// Fault wrapper around `ZenohTransport` that publishes onto the subscriber's
/// Zenoh key while mutating the encoded `UAttributes.source` resource ID so
/// `ZenohTransport::verify_sample_key_matches_attributes` rejects it fail-closed
/// (`M08` `KeyMutation`).
struct KeyMutatingClassicTransport {
    inner: Arc<ZenohTransport>,
    codec: Arc<dyn AttributesCodec>,
    send_calls: AtomicU32,
}

impl KeyMutatingClassicTransport {
    fn new(inner: Arc<ZenohTransport>, codec: Arc<dyn AttributesCodec>) -> Self {
        Self {
            inner,
            codec,
            send_calls: AtomicU32::new(0),
        }
    }

    fn send_key_mutated(&self, message: UMessage) -> Result<(), CommitError> {
        let orig_attrs = message.attributes();
        let orig_source = orig_attrs.source();
        let mutated_res = orig_source.resource_id() ^ 0x0001;
        let auth = AuthorityName::from_utf8_bytes(orig_source.authority_bytes())
            .map_err(|_| internal_not_exposed("invalid authority in key-mutation fault"))?;
        let mutated_source = UUri::new(
            auth,
            EntityId::from_parts(
                orig_source.uentity_type_id(),
                orig_source.uentity_instance_id(),
            ),
            orig_source.uentity_major_version(),
            mutated_res,
        )
        .map_err(|_| internal_not_exposed("invalid mutated UUri in key-mutation fault"))?;
        let mut mutated_attrs = UAttributes::publish(orig_attrs.id(), mutated_source)
            .map_err(|_| internal_not_exposed("invalid mutated UAttributes"))?
            .with_priority(UPriority::CS1)
            .with_ttl(orig_attrs.ttl());
        if let Some(enc) = orig_attrs.encoding() {
            mutated_attrs = mutated_attrs.with_encoding(enc);
        }
        let mut encoded_meta = Vec::new();
        self.codec
            .encode(&mutated_attrs, &mut encoded_meta)
            .map_err(|_| internal_not_exposed("failed to encode mutated UAttributes"))?;
        let payload = message
            .try_payload()
            .map_err(|_| internal_not_exposed("missing payload in key-mutation fault"))?
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let frame = UFrame {
            kind: UMessageType::Publish,
            source: orig_source.clone(),
            sink: None,
            priority: UPriority::CS1,
            metadata: encoded_meta,
            payload,
        };
        self.inner
            .publish(&frame)
            .map_err(|_| internal_not_exposed("Zenoh publish failed in key-mutation fault"))
    }
}

impl TransportIdentity for KeyMutatingClassicTransport {
    fn transport_id(&self) -> TransportId {
        self.inner.transport_id()
    }
}

impl UTransport for KeyMutatingClassicTransport {
    fn send(&self, message: UMessage) -> SendFuture<'_> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        SendFuture::from_ready(self.send_key_mutated(message))
    }

    fn send_owned(self: Arc<Self>, message: UMessage) -> SendFuture<'static> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        SendFuture::from_ready(self.send_key_mutated(message))
    }

    fn register_listener<'a>(
        &'a self,
        source: &'a UUri,
        sink: Option<&'a UUri>,
        listener: Arc<dyn UListener>,
    ) -> BoxFuture<'a, Result<ListenerGuard, UStatus>> {
        self.inner.register_listener(source, sink, listener)
    }
}

struct CancelWitnessGuard {
    exposed: Arc<AtomicBool>,
    witness: Arc<AtomicU32>,
}

impl Drop for CancelWitnessGuard {
    fn drop(&mut self) {
        let state = if self.exposed.load(Ordering::Acquire) {
            2_u32
        } else {
            1_u32
        };
        self.witness.store(state, Ordering::Release);
    }
}

/// Fault wrapper for `M08` `CancelBeforeExposure` and `CancelAfterExposure`.
///
/// On call 1:
/// - `expose_first == false`: stays `Poll::Pending` with `Exposure::NotExposed`
///   without touching the inner `ZenohTransport`.
/// - `expose_first == true`: hands off to the real `ZenohTransport` (marking
///   `exposed = true`), awaits handoff completion, and then stays `Poll::Pending`
///   (modeling lost ack after wire exposure).
///
/// On call 2+: forwards normally via `ZenohTransport::send`.
struct CancellableFirstSendTransport {
    inner: Arc<ZenohTransport>,
    expose_first: bool,
    outer_send_calls: AtomicU32,
    inner_zenoh_sends: AtomicU32,
    cancel_witness: Arc<AtomicU32>,
    timeout: Duration,
}

impl CancellableFirstSendTransport {
    fn new(inner: Arc<ZenohTransport>, expose_first: bool, timeout: Duration) -> Self {
        Self {
            inner,
            expose_first,
            outer_send_calls: AtomicU32::new(0),
            inner_zenoh_sends: AtomicU32::new(0),
            cancel_witness: Arc::new(AtomicU32::new(0)),
            timeout,
        }
    }

    fn outer_send_calls(&self) -> u32 {
        self.outer_send_calls.load(Ordering::SeqCst)
    }

    fn inner_zenoh_sends(&self) -> u32 {
        self.inner_zenoh_sends.load(Ordering::SeqCst)
    }

    /// Returns `1` when frame 1 was cancelled with `exposed == false`,
    /// `2` when cancelled with `exposed == true`, or `0` if never dropped.
    fn cancel_witness(&self) -> u32 {
        self.cancel_witness.load(Ordering::Acquire)
    }

    fn make_first_future(&self, message: UMessage) -> SendFuture<'static> {
        let exposed = Arc::new(AtomicBool::new(false));
        let witness = CancelWitnessGuard {
            exposed: Arc::clone(&exposed),
            witness: Arc::clone(&self.cancel_witness),
        };
        if self.expose_first {
            // Perform real Zenoh handoff and set `exposed = true`, then pend
            // forever so caller drop settles `Exposure::Uncertain` (`AckLost`).
            let exposed_inner = Arc::clone(&exposed);
            let inner_zenoh = Arc::clone(&self.inner);
            let timeout = self.timeout;
            self.inner_zenoh_sends.fetch_add(1, Ordering::SeqCst);
            let handoff_fut = async move {
                let _guard = witness;
                exposed_inner.store(true, Ordering::Release);
                let _ = block_on_timeout(inner_zenoh.send(message), timeout);
                std::future::pending::<Result<(), CommitError>>().await
            };
            SendFuture::new(Box::pin(handoff_fut), exposed)
        } else {
            let pending_fut = async move {
                let _guard = witness;
                std::future::pending::<Result<(), CommitError>>().await
            };
            SendFuture::new(Box::pin(pending_fut), exposed)
        }
    }
}

impl TransportIdentity for CancellableFirstSendTransport {
    fn transport_id(&self) -> TransportId {
        self.inner.transport_id()
    }
}

impl UTransport for CancellableFirstSendTransport {
    fn send(&self, message: UMessage) -> SendFuture<'_> {
        let call_num = self.outer_send_calls.fetch_add(1, Ordering::SeqCst);
        if call_num == 0 {
            self.make_first_future(message)
        } else {
            self.inner_zenoh_sends.fetch_add(1, Ordering::SeqCst);
            self.inner.send(message)
        }
    }

    fn send_owned(self: Arc<Self>, message: UMessage) -> SendFuture<'static> {
        let call_num = self.outer_send_calls.fetch_add(1, Ordering::SeqCst);
        if call_num == 0 {
            self.make_first_future(message)
        } else {
            self.inner_zenoh_sends.fetch_add(1, Ordering::SeqCst);
            Arc::clone(&self.inner).send_owned(message)
        }
    }

    fn register_listener<'a>(
        &'a self,
        source: &'a UUri,
        sink: Option<&'a UUri>,
        listener: Arc<dyn UListener>,
    ) -> BoxFuture<'a, Result<ListenerGuard, UStatus>> {
        self.inner.register_listener(source, sink, listener)
    }
}

/// Operating mode for `--internal-scenario-worker qm-streamer-ingress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QmIngressMode {
    /// Positive SHM -> Classic forwarding via `ShmToClassicDriver` over Zenoh `Arc<dyn UTransport>`.
    Forward,
    /// Inject 1-bit payload corruption on the Classic Zenoh leg (`M08` `BitFlip`).
    BitFlipOnClassic,
    /// Mutate Zenoh key vs attributes on the Classic Zenoh leg (`M08` `KeyMutation`).
    KeyMutationOnClassic,
    /// Expect `ShmToClassicStep::MetadataRejected(RoundTripMismatch)` with 0 Classic sends (`M08` `UnknownMetadata`).
    UnknownMetadata,
    /// Fail `Rx::release` before Classic send and expect `ShmToClassicError::IngressRelease` (`M08` `WithheldRelease`).
    WithheldRelease,
    /// Cancel `ForwardOneFuture` while pending before exposure (`NotExposed`), then forward follow-up frame.
    CancelBeforeExposure {
        send_second_file: String,
        wait_sent_second: String,
    },
    /// Cancel `ForwardOneFuture` while pending after exposure (`Uncertain`), verify 0 retry, then forward follow-up frame.
    CancelAfterExposure {
        send_second_file: String,
        wait_sent_second: String,
    },
    /// Supply native representation on Classic byte leg and expect `UnsupportedNativeBinding` before `Rx::poll`.
    ForcedClassicFallbackOnLoan,
    /// Wrap live SHM subscriber in `RefusingRx` after proving inherent readiness and invoke `ShmToClassicDriver`.
    IngressTraitRefusal,
}

/// Typed invocation spec for `--internal-scenario-worker qm-streamer-ingress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmStreamerIngressSpec {
    /// Mode-specific behavior.
    pub mode: QmIngressMode,
    /// Distinct non-zero `TransportOrigin` for the SHM ingress subscriber port.
    pub ingress_origin: u32,
    /// Isolated `iceoryx2` SHM root directory for the ingress leg.
    pub ingress_root: String,
    /// Ingress SHM service name.
    pub ingress_service: String,
    /// Configured Publish topic route identity.
    pub topic: TopicFields,
    /// Allowed wire encoding identifier (`0xF102`).
    pub encoding_id: u16,
    /// Local authority name configured on this Zenoh session.
    pub zenoh_local_authority: String,
    /// Ready file published by `qm-streamer-egress` containing its TCP locator.
    pub wait_zenoh_ready: String,
    /// Ready file published once ingress SHM subscriber is open.
    pub streamer_ingress_ready_file: String,
    /// Sender ready file waited on before warming ingress SHM connections.
    pub wait_sender_ready: String,
    /// Ingress connected file written once SHM and Zenoh connections are ready.
    pub ingress_connected_file: String,
    /// Sent marker file waited on before running `ShmToClassicDriver`.
    pub wait_sent: String,
    /// Done file written once `qm-streamer-ingress` finishes processing.
    pub ingress_done_file: String,
    /// Sender done file written so `safety-sender` can retire cleanly.
    pub sender_done_file: String,
    /// Receiver done file waited on before closing Zenoh and retiring SHM.
    pub wait_receiver_done: String,
    /// Cooperative cancel sentinel file path.
    pub cancel_file: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `qm-streamer-ingress`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmStreamerIngressReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured ingress `TransportOrigin` raw value.
    pub ingress_origin: u32,
    /// Frames forwarded cleanly onto Classic `UTransport`.
    pub forwarded: u32,
    /// Forwarded payload byte length from the last `ShmToClassicStep::Forwarded`.
    pub forwarded_payload_bytes: Option<u32>,
    /// Whether `Rx::release` completed before `ForwardOneFuture` was first polled.
    pub lease_released_before_await: bool,
    /// Whether kernel occupied/awaiting/fault slots were cleanly zero after execution.
    pub kernel_slots_clean: bool,
    /// Number of Classic `UTransport::send` calls made on the outer Classic leg.
    pub classic_send_calls: u32,
    /// Number of Classic sends that reached the inner `ZenohTransport`.
    pub classic_inner_zenoh_sends: u32,
    /// Number of cancelled-frame attempts recorded on cancel faults (`1` = zero retry).
    pub cancelled_frame_attempts: u32,
    /// Kernel loss count recorded for `RefusalCode::CANCELLED`.
    pub cancelled_loss_count: u64,
    /// Kernel loss count recorded for `RefusalCode::UNKNOWN` (`AckLost`).
    pub uncertain_loss_count: u64,
    /// API-level `up_core::Rx` wrapper counters on SHM ingress.
    pub ingress_rx_counters: RxApiCounters,
    /// Rust `GlobalAlloc` calls measured strictly inside armed SHM `Rx` calls.
    pub shm_hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Refusal or disposition tag (`"none"`, `"metadata_rejected"`, `"ingress_release_withheld"`, etc.).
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

/// Operating mode for `--internal-scenario-worker qm-streamer-egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum QmEgressMode {
    /// Drain `expected_frames` messages from `ClassicInboxListener` onto SHM `Tx` via `ClassicToShmDriver`.
    Forward { expected_frames: usize },
    /// Expect zero forwarded messages after `qm-streamer-ingress` completes (and optionally assert `malformed_dropped >= 1`).
    ExpectZero { require_malformed_drop: bool },
}

/// Typed invocation spec for `--internal-scenario-worker qm-streamer-egress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmStreamerEgressSpec {
    /// Mode-specific behavior.
    pub mode: QmEgressMode,
    /// Distinct non-zero `TransportOrigin` for the SHM egress publisher port.
    pub egress_origin: u32,
    /// Isolated `iceoryx2` SHM root directory for the egress leg.
    pub egress_root: String,
    /// Egress SHM service name.
    pub egress_service: String,
    /// Configured Publish topic route identity.
    pub topic: TopicFields,
    /// Allowed wire encoding identifier (`0xF102`).
    pub encoding_id: u16,
    /// Local authority name configured on this Zenoh session.
    pub zenoh_local_authority: String,
    /// Receiver ready file waited on before opening egress SHM publisher.
    pub wait_receiver_ready: String,
    /// Ready file written with Zenoh listening TCP locator once `ClassicInboxListener` is registered.
    pub zenoh_ready_file: String,
    /// Ready file written once egress SHM publisher is open and warmed.
    pub streamer_egress_ready_file: String,
    /// Egress connected file waited on before finishing SHM warmup.
    pub wait_egress_connected: String,
    /// Ingress done file waited on in `ExpectZero` mode before checking inbox & `malformed_dropped`.
    pub wait_ingress_done: String,
    /// Forwarded file written once `ClassicToShmDriver::drain_inbox` completes.
    pub forwarded_file: String,
    /// Receiver done file waited on before unregistering listener and closing Zenoh/SHM.
    pub wait_receiver_done: String,
    /// Cooperative cancel sentinel file path.
    pub cancel_file: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Structured stdout report emitted by `qm-streamer-egress`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QmStreamerEgressReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured egress `TransportOrigin` raw value.
    pub egress_origin: u32,
    /// Frames forwarded cleanly onto SHM `Tx`.
    pub forwarded: u32,
    /// Total frames processed by `ClassicToShmDriver::drain_inbox`.
    pub processed: u32,
    /// Malformed samples dropped fail-closed by `ZenohTransport` (e.g., key mismatch).
    pub malformed_dropped: u64,
    /// Messages dropped by `ClassicInboxListener` due to inbox capacity.
    pub inbox_dropped_full: u64,
    /// Whether kernel occupied/awaiting/fault slots were cleanly zero after execution.
    pub kernel_slots_clean: bool,
    /// API-level `up_core::Tx` wrapper counters on SHM egress.
    pub egress_tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured strictly inside armed SHM `Tx` calls.
    pub shm_hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
}

fn parse_zenoh_locator(ready_content: &str) -> Result<String, String> {
    ready_content
        .lines()
        .find_map(|line| line.strip_prefix("locator="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing locator=... line in zenoh ready file: '{ready_content}'"))
}

fn open_zenoh_connector(
    local_authority: &str,
    locator: &str,
    codec: Arc<dyn AttributesCodec>,
    topic: &UUri,
    timeout: Duration,
) -> Result<Arc<ZenohTransport>, String> {
    let cfg = ZenohTransportConfig::tcp_connector(local_authority, locator);
    let zenoh = ZenohTransport::open_with_codec(cfg, codec)
        .map_err(|err| format!("qm-streamer-ingress ZenohTransport open failed: {err}"))?;
    let matched = zenoh
        .wait_for_matching_subscriber(UMessageType::Publish, topic, None, timeout)
        .map_err(|err| format!("qm-streamer-ingress wait_for_matching_subscriber failed: {err}"))?;
    if !matched {
        let _ = zenoh.close();
        return Err(
            "qm-streamer-ingress timed out waiting for matching Zenoh subscriber".to_owned(),
        );
    }
    Ok(Arc::new(zenoh))
}

fn wait_for_shm_sample_ready<const SLOTS: usize>(
    sub: &crate::transports::iceoryx2::M03Subscriber<SLOTS>,
    cancel: &Path,
    timeout: Duration,
) -> Result<u32, String> {
    let deadline = Instant::now() + timeout;
    let mut probes = 0_u32;
    while Instant::now() < deadline {
        if cancel.exists() {
            return Err("qm-streamer-ingress cancelled waiting for sample readiness".to_owned());
        }
        let _ = sub.update_connections();
        if sub
            .has_samples()
            .map_err(|err| format!("qm-streamer-ingress has_samples failed: {err}"))?
        {
            probes = probes.saturating_add(1);
            return Ok(probes);
        }
        thread::sleep(Duration::from_millis(2));
    }
    Err("qm-streamer-ingress timed out waiting for inherent has_samples() == true".to_owned())
}

pub(crate) fn run_qm_streamer_ingress(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: QmStreamerIngressSpec = serde_json::from_str(spec_json)
        .map_err(|err| format!("invalid qm-streamer-ingress spec: {err}"))?;
    if spec.ingress_origin == 0 {
        return Err("qm-streamer-ingress requires non-zero ingress_origin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let cancel = Path::new(&spec.cancel_file);
    let pid = std::process::id();
    let topic = spec.topic.to_uri()?;
    let codec: Arc<dyn AttributesCodec> = Arc::new(QmProtobufAttributesCodec::CURRENT);
    let wall = SystemWallClock;
    let in_cfg = default_shm_config(&spec.ingress_service, &spec.ingress_root);

    let zenoh_ready_text =
        wait_for_ready_or_cancel(Path::new(&spec.wait_zenoh_ready), Some(cancel), timeout)?;
    let locator = parse_zenoh_locator(&zenoh_ready_text)?;

    match &spec.mode {
        QmIngressMode::Forward => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let mut ingress_rx = HotAllocRx::new(CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress",
            )?));
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CountingClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("qm-streamer-ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);

            ingress_rx.set_armed(true);
            let mark = ingress_rx.drain_mark();
            let mut driver =
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref());
            let fut = driver.forward_one(&mut ingress_rx, &binding, mark, Some(&wall));
            ingress_rx.set_armed(false);
            let lease_released_before_await = ingress_rx.inner().counters().release_calls == 1;
            let step = block_on_timeout(fut, timeout)?
                .map_err(|err| format!("ShmToClassicDriver::forward_one failed: {err}"))?;

            let (forwarded, forwarded_payload_bytes) = match step {
                ShmToClassicStep::Forwarded {
                    route,
                    attempts,
                    payload_bytes,
                    ..
                } if route == QM_ROUTE_ID && attempts == 1 => (1_u32, payload_bytes),
                other => {
                    return Err(format!(
                        "qm-streamer-ingress unexpected forward step: {other:?}"
                    ));
                }
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let classic_sends = classic.send_calls();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            ingress_rx
                .retire_rx(in_route)
                .map_err(|code| format!("qm-streamer-ingress Rx::retire_rx failed: {code:?}"))?;
            let rx_counters = ingress_rx.inner().counters();
            let shm_hot_alloc_calls = ingress_rx.hot_alloc_calls();
            let origin = ingress_rx.inner().inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                forwarded_payload_bytes,
                lease_released_before_await,
                kernel_slots_clean: slots_clean,
                classic_send_calls: classic_sends,
                classic_inner_zenoh_sends: classic_sends,
                ingress_rx_counters: rx_counters,
                shm_hot_alloc_calls,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal: "none".to_owned(),
                ..Default::default()
            })
        }
        QmIngressMode::BitFlipOnClassic => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-bitflip",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-bitflip",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(BitFlipClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().update_connections());
            warm_res.map_err(|err| format!("bitflip ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);
            let mark = ingress_rx.drain_mark();
            let step = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark, Some(&wall)),
                timeout,
            )?
            .map_err(|err| format!("bitflip forward_one failed: {err}"))?;

            let (forwarded, forwarded_payload_bytes) = match step {
                ShmToClassicStep::Forwarded { payload_bytes, .. } => (1_u32, payload_bytes),
                other => return Err(format!("bitflip unexpected step: {other:?}")),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls.load(Ordering::SeqCst);
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                forwarded_payload_bytes,
                lease_released_before_await: true,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal: "none".to_owned(),
                ..Default::default()
            })
        }
        QmIngressMode::KeyMutationOnClassic => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-keymut",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-keymut",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(KeyMutatingClassicTransport::new(
                Arc::clone(&zenoh),
                Arc::clone(&codec),
            ));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().update_connections());
            warm_res.map_err(|err| format!("keymut ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);
            let mark = ingress_rx.drain_mark();
            let step = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark, Some(&wall)),
                timeout,
            )?
            .map_err(|err| format!("keymut forward_one failed: {err}"))?;
            let forwarded = match step {
                ShmToClassicStep::Forwarded { .. } => 1_u32,
                other => return Err(format!("keymut unexpected step: {other:?}")),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls.load(Ordering::SeqCst);
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                lease_released_before_await: true,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal: "none".to_owned(),
                ..Default::default()
            })
        }
        QmIngressMode::UnknownMetadata => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-unknown-meta",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-unknown-meta",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CountingClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().update_connections());
            warm_res.map_err(|err| format!("unknown-meta ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);
            let mark = ingress_rx.drain_mark();
            let step = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark, Some(&wall)),
                timeout,
            )?
            .map_err(|err| format!("unknown-meta forward_one failed: {err}"))?;

            let (forwarded, refusal) = match step {
                ShmToClassicStep::MetadataRejected {
                    reason: MetadataRejectReason::RoundTripMismatch,
                    ..
                } => (0_u32, "metadata_rejected".to_owned()),
                ShmToClassicStep::MetadataRejected { reason, .. } => {
                    (0_u32, format!("metadata_rejected_other_{reason}"))
                }
                ShmToClassicStep::Forwarded { .. } => (1_u32, "none".to_owned()),
                other => (0_u32, format!("unexpected_step_{other:?}")),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                lease_released_before_await: rx_counters.release_calls == 1,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal,
                ..Default::default()
            })
        }
        QmIngressMode::WithheldRelease => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let sub = open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-withheld",
            )?;
            let mut ingress_rx =
                CountingRx::new(WithholdingReleaseRx::new(sub, UStatusCode::UNAVAILABLE));
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-withheld",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CountingClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("withheld ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);
            let mark = ingress_rx.drain_mark();
            let res = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark, Some(&wall)),
                timeout,
            )?;

            let (forwarded, refusal) = match res {
                Err(ShmToClassicError::IngressRelease {
                    step: Ok(ShmPreSendOutcome::DiscardedBeforeSend { .. }),
                    release,
                }) if release.status == UStatusCode::UNAVAILABLE
                    && ingress_rx.inner().withheld_calls() == 1 =>
                {
                    (0_u32, "ingress_release_withheld".to_owned())
                }
                Ok(ShmToClassicStep::Forwarded { .. }) => (1_u32, "none".to_owned()),
                other => (0_u32, format!("withheld_unexpected_{other:?}")),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                lease_released_before_await: false,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal,
                ..Default::default()
            })
        }
        QmIngressMode::CancelBeforeExposure {
            send_second_file,
            wait_sent_second,
        }
        | QmIngressMode::CancelAfterExposure {
            send_second_file,
            wait_sent_second,
        } => {
            let expose_first = matches!(spec.mode, QmIngressMode::CancelAfterExposure { .. });
            // Configure `retries = 1` with `Unavailable` transient on a 1-slot kernel so
            // any retry after `Uncertain` or any leaked slot is immediately exposed!
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 1)?;
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-cancel",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-cancel",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CancellableFirstSendTransport::new(
                Arc::clone(&zenoh),
                expose_first,
                timeout,
            ));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().update_connections());
            warm_res.map_err(|err| format!("cancel ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            // Frame 1: poll `ForwardOneFuture` once to enter Classic `send`, confirm
            // `Poll::Pending`, then drop `ForwardOneFuture` to trigger cancel settlement.
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let binding = shm_to_classic_binding(in_route, None);
            let mark1 = ingress_rx.drain_mark();
            let lease_released_before_await;
            {
                let mut driver =
                    ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref());
                let mut fut1 = driver.forward_one(&mut ingress_rx, &binding, mark1, Some(&wall));
                lease_released_before_await = ingress_rx.counters().release_calls == 1;
                let mut cx = Context::from_waker(Waker::noop());
                let poll1 = Pin::new(&mut fut1).poll(&mut cx);
                if !poll1.is_pending() {
                    return Err(format!(
                        "cancel fault expected Poll::Pending on frame 1, got {poll1:?}"
                    ));
                }
                drop(fut1);
            }

            let cancelled_frame_attempts = classic.outer_send_calls();
            let cancel_witness = classic.cancel_witness();
            let expected_status = if expose_first {
                RefusalCode::UNKNOWN
            } else {
                RefusalCode::CANCELLED
            };
            let failed_loss_count = kernel
                .losses(QM_ROUTE_ID)
                .map_err(|err| format!("kernel losses failed: {err:?}"))?
                .count(ForwardError::Failed {
                    status: expected_status,
                });
            let slots_clean_after_cancel = kernel_slots_are_clean(&kernel);

            // Frame 2: signal sender to publish follow-up frame on the same 1-slot kernel.
            write_ready_file_atomic(Path::new(send_second_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(wait_sent_second), Some(cancel), timeout)?;
            let mark2 = ingress_rx.drain_mark();
            let step2 = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark2, Some(&wall)),
                timeout,
            )?
            .map_err(|err| format!("follow-up forward_one after cancel failed: {err}"))?;
            let followup_ok = matches!(
                step2,
                ShmToClassicStep::Forwarded {
                    route: QM_ROUTE_ID,
                    ordinal: 1,
                    attempts: 1,
                    ..
                }
            );

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = slots_clean_after_cancel && kernel_slots_are_clean(&kernel);
            let outer_sends = classic.outer_send_calls();
            let inner_sends = classic.inner_zenoh_sends();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().origin().0;
            drop(ingress_rx);

            let (cancelled_loss_count, uncertain_loss_count, refusal) = if expose_first {
                let ok = cancel_witness == 2
                    && failed_loss_count == 1
                    && cancelled_frame_attempts == 1
                    && inner_sends == 2
                    && slots_clean
                    && followup_ok;
                let tag = if ok {
                    "uncertain_after_exposure".to_owned()
                } else {
                    format!(
                        "cancel_after_mismatch_wit={cancel_witness}_loss={failed_loss_count}_att={cancelled_frame_attempts}_inner={inner_sends}_clean={slots_clean}_f2={followup_ok}"
                    )
                };
                (0_u64, u64::from(failed_loss_count), tag)
            } else {
                let ok = cancel_witness == 1
                    && failed_loss_count == 1
                    && cancelled_frame_attempts == 1
                    && inner_sends == 1
                    && slots_clean
                    && followup_ok;
                let tag = if ok {
                    "cancelled_before_exposure".to_owned()
                } else {
                    format!(
                        "cancel_before_mismatch_wit={cancel_witness}_loss={failed_loss_count}_att={cancelled_frame_attempts}_inner={inner_sends}_clean={slots_clean}_f2={followup_ok}"
                    )
                };
                (u64::from(failed_loss_count), 0_u64, tag)
            };

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded: u32::from(followup_ok),
                lease_released_before_await,
                kernel_slots_clean: slots_clean,
                classic_send_calls: outer_sends,
                classic_inner_zenoh_sends: inner_sends,
                cancelled_frame_attempts,
                cancelled_loss_count,
                uncertain_loss_count,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal,
                ..Default::default()
            })
        }
        QmIngressMode::ForcedClassicFallbackOnLoan => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let mut ingress_rx = CountingRx::new(open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-native-fb",
            )?);
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-native-fb",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CountingClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().update_connections());
            warm_res.map_err(|err| format!("native-fb ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            // Declare a native loan representation on the detached byte-only Classic leg.
            let bad_binding = shm_to_classic_binding(in_route, Some(NATIVE_WRITER_FINGERPRINT));
            let mark = ingress_rx.drain_mark();
            let res = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &bad_binding, mark, Some(&wall)),
                timeout,
            )?;

            let rx_after = ingress_rx.counters();
            let (forwarded, refusal) = match res {
                Err(ShmToClassicError::Step(ShmToClassicFault::UnsupportedNativeBinding))
                    if rx_after.poll_calls == 0 && rx_after.poll_hits == 0 =>
                {
                    (0_u32, "native_to_net_disallowed".to_owned())
                }
                Ok(ShmToClassicStep::Forwarded { .. }) => (1_u32, "none".to_owned()),
                other => (0_u32, format!("native_fb_unexpected_{other:?}")),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let origin = ingress_rx.inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                lease_released_before_await: false,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_after,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal,
                ..Default::default()
            })
        }
        QmIngressMode::IngressTraitRefusal => {
            let mut kernel = build_shm_to_classic_kernel(&topic, spec.encoding_id, 0)?;
            let sub = open_m03_subscriber::<4>(
                &in_cfg,
                TransportOrigin(spec.ingress_origin),
                "qm-streamer-ingress-refusal",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut ingress_rx = CountingRx::new(RefusingRx::new(sub, injected_status));
            let in_route = prepare_publish_rx_route_with_path(
                &mut ingress_rx,
                &topic,
                AdmissionPath::SnapshotUntrustedWriter,
                1,
                "qm-streamer-ingress-refusal",
            )?;
            write_ready_file_atomic(
                Path::new(&spec.streamer_ingress_ready_file),
                &format!("pid={pid}\n"),
            )?;

            let zenoh = open_zenoh_connector(
                &spec.zenoh_local_authority,
                &locator,
                Arc::clone(&codec),
                &topic,
                timeout,
            )?;
            let classic = Arc::new(CountingClassicTransport::new(Arc::clone(&zenoh)));
            let classic_dyn: Arc<dyn UTransport> = Arc::clone(&classic) as Arc<dyn UTransport>;

            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_sender_ready),
                Some(cancel),
                timeout,
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| ingress_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("refusal ingress warmup failed: {err}"))?;
            write_ready_file_atomic(
                Path::new(&spec.ingress_connected_file),
                &format!("pid={pid}\n"),
            )?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), Some(cancel), timeout)?;
            let inherent_ready_probes =
                wait_for_shm_sample_ready(ingress_rx.inner().inner(), cancel, timeout)?;

            let expected_refusal = ingress_rx.inner().refusal();
            let binding = shm_to_classic_binding(in_route, None);
            let mark = ingress_rx.drain_mark();
            let res = block_on_timeout(
                ShmToClassicDriver::new(&mut kernel, classic_dyn.as_ref(), codec.as_ref())
                    .forward_one(&mut ingress_rx, &binding, mark, Some(&wall)),
                timeout,
            )?;

            let (forwarded, refusal, refused_op, refused_outcome, refused_status_code) = match res {
                Ok(ShmToClassicStep::Forwarded { .. }) => (
                    1_u32,
                    "none".to_owned(),
                    None,
                    Some(TraitRefusalOutcome::UnexpectedDelivery),
                    0_i32,
                ),
                Ok(ShmToClassicStep::Empty) => (
                    0_u32,
                    "trait_path_empty_poll".to_owned(),
                    Some(TraitOp::Poll),
                    Some(TraitRefusalOutcome::PollReturnedEmpty),
                    0_i32,
                ),
                Err(ShmToClassicError::Step(ShmToClassicFault::IngressPoll(code))) => {
                    let tag = if code == expected_refusal {
                        "trait_path_refused"
                    } else {
                        "trait_path_wrong_status"
                    };
                    (
                        0_u32,
                        tag.to_owned(),
                        Some(TraitOp::Poll),
                        Some(TraitRefusalOutcome::PollReturnedError),
                        code.raw_code(),
                    )
                }
                Err(other) => (
                    0_u32,
                    format!("trait_path_unexpected_{other}"),
                    Some(TraitOp::Meta),
                    Some(TraitRefusalOutcome::PostPollError),
                    UStatusCode::INTERNAL.raw_code(),
                ),
                Ok(_) => (
                    0_u32,
                    "trait_path_unexpected_step".to_owned(),
                    Some(TraitOp::Meta),
                    Some(TraitRefusalOutcome::PostPollError),
                    UStatusCode::INTERNAL.raw_code(),
                ),
            };

            write_ready_file_atomic(Path::new(&spec.ingress_done_file), &format!("pid={pid}\n"))?;
            write_ready_file_atomic(Path::new(&spec.sender_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_receiver_done),
                Some(cancel),
                timeout,
            )?;

            let slots_clean = kernel_slots_are_clean(&kernel);
            let sends = classic.send_calls();
            drop(classic_dyn);
            drop(classic);
            close_zenoh_transport(zenoh);

            let _ = ingress_rx.retire_rx(in_route);
            let rx_counters = ingress_rx.counters();
            let origin = ingress_rx.inner().inner().origin().0;
            drop(ingress_rx);

            emit_worker_report(&QmStreamerIngressReport {
                pid,
                ingress_origin: origin,
                forwarded,
                kernel_slots_clean: slots_clean,
                classic_send_calls: sends,
                classic_inner_zenoh_sends: sends,
                ingress_rx_counters: rx_counters,
                cold_alloc_calls: cold_alloc.alloc_calls,
                refusal,
                inherent_ready_probes,
                refused_op,
                refused_outcome,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
                ..Default::default()
            })
        }
    }
}

pub(crate) fn run_qm_streamer_egress(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: QmStreamerEgressSpec = serde_json::from_str(spec_json)
        .map_err(|err| format!("invalid qm-streamer-egress spec: {err}"))?;
    if spec.egress_origin == 0 {
        return Err("qm-streamer-egress requires non-zero egress_origin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let cancel = Path::new(&spec.cancel_file);
    let pid = std::process::id();
    let topic = spec.topic.to_uri()?;
    let codec: Arc<dyn AttributesCodec> = Arc::new(QmProtobufAttributesCodec::CURRENT);
    let wall = SystemWallClock;
    let mut kernel = build_classic_to_shm_kernel(&topic, spec.encoding_id)?;

    // Open Zenoh listener on an ephemeral loopback TCP port and register `ClassicInboxListener`
    // strictly through `Arc<dyn UTransport>`.
    let zenoh_cfg =
        ZenohTransportConfig::tcp_listener(&spec.zenoh_local_authority, "tcp/127.0.0.1:0");
    let zenoh = Arc::new(
        ZenohTransport::open_with_codec(zenoh_cfg, Arc::clone(&codec))
            .map_err(|err| format!("qm-streamer-egress ZenohTransport open failed: {err}"))?,
    );
    let locators = zenoh
        .listening_locators()
        .map_err(|err| format!("qm-streamer-egress listening_locators failed: {err}"))?;
    let locator = locators
        .first()
        .ok_or_else(|| "qm-streamer-egress Zenoh reported no listening locators".to_owned())?
        .clone();

    let classic_dyn: Arc<dyn UTransport> = Arc::clone(&zenoh) as Arc<dyn UTransport>;
    let inbox = Arc::new(ClassicInboxListener::new(16));
    let listener_dyn: Arc<dyn UListener> = Arc::clone(&inbox) as Arc<dyn UListener>;
    let guard = block_on_timeout(
        classic_dyn.register_listener(&topic, None, listener_dyn),
        timeout,
    )?
    .map_err(|err| format!("qm-streamer-egress register_listener failed: {err}"))?;

    // Open egress SHM publisher once safety-receiver is ready, warm connections, then advertise Zenoh locator.
    let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_receiver_ready), Some(cancel), timeout)?;
    let out_cfg = default_shm_config(&spec.egress_service, &spec.egress_root);
    let mut egress_tx = HotAllocTx::new(CountingTx::new(open_m03_publisher::<4>(
        &out_cfg,
        TransportOrigin(spec.egress_origin),
        "qm-streamer-egress",
    )?));
    let out_route = prepare_publish_tx_route(&mut egress_tx, &topic, "qm-streamer-egress")?;
    let (warm1, cold1) =
        measure_cold_alloc_window(|| egress_tx.inner().inner().update_connections());
    warm1.map_err(|err| format!("qm-streamer-egress warm1 failed: {err}"))?;
    write_ready_file_atomic(
        Path::new(&spec.streamer_egress_ready_file),
        &format!("pid={pid}\n"),
    )?;
    let _ = wait_for_ready_or_cancel(
        Path::new(&spec.wait_egress_connected),
        Some(cancel),
        timeout,
    )?;
    let (warm2, cold2) =
        measure_cold_alloc_window(|| egress_tx.inner().inner().update_connections());
    warm2.map_err(|err| format!("qm-streamer-egress warm2 failed: {err}"))?;

    write_ready_file_atomic(
        Path::new(&spec.zenoh_ready_file),
        &format!("pid={pid}\nlocator={locator}\n"),
    )?;

    let binding = ClassicToShmBinding {
        route_id: QM_ROUTE_ID,
        egress: out_route,
        wire_format: PROTOBUF_WIRE_FORMAT_ID,
        metadata: MetadataEvidence::converted(
            0,
            CoverageChange::Unchanged,
            CoverageChange::Unchanged,
            ProtectionClaim::Unclaimed,
        ),
        native_representation: None,
    };

    let mut total_processed = 0_u32;
    let mut total_forwarded = 0_u32;

    match spec.mode {
        QmEgressMode::Forward { expected_frames } => {
            egress_tx.set_armed(true);
            let deadline = Instant::now() + timeout;
            while (total_forwarded as usize) < expected_frames {
                if cancel.exists() {
                    egress_tx.set_armed(false);
                    return Err("qm-streamer-egress cancelled while draining inbox".to_owned());
                }
                if inbox.queued_len() > 0 {
                    let summary = ClassicToShmDriver::new(&mut kernel, &mut egress_tx)
                        .drain_inbox(binding, codec.as_ref(), &inbox, 4, Some(&wall))
                        .map_err(|err| format!("ClassicToShmDriver::drain_inbox failed: {err}"))?;
                    total_processed = total_processed
                        .saturating_add(u32::try_from(summary.processed).unwrap_or(u32::MAX));
                    total_forwarded = total_forwarded
                        .saturating_add(u32::try_from(summary.forwarded).unwrap_or(u32::MAX));
                } else {
                    if Instant::now() >= deadline {
                        egress_tx.set_armed(false);
                        return Err(format!(
                            "qm-streamer-egress timed out after forwarding {total_forwarded}/{expected_frames} frames (malformed_dropped={})",
                            zenoh.malformed_dropped()
                        ));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
            egress_tx.set_armed(false);
        }
        QmEgressMode::ExpectZero {
            require_malformed_drop,
        } => {
            let _ = wait_for_ready_or_cancel(
                Path::new(&spec.wait_ingress_done),
                Some(cancel),
                timeout,
            )?;
            if require_malformed_drop {
                let deadline = Instant::now() + timeout;
                while zenoh.malformed_dropped() == 0 {
                    if cancel.exists() {
                        return Err(
                            "qm-streamer-egress cancelled waiting for malformed drop".to_owned()
                        );
                    }
                    if Instant::now() >= deadline {
                        return Err(
                            "qm-streamer-egress timed out waiting for Zenoh malformed_dropped >= 1"
                                .to_owned(),
                        );
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            } else {
                // Brief settle to catch any erroneous asynchronous Zenoh delivery.
                thread::sleep(Duration::from_millis(50));
            }
            let summary = ClassicToShmDriver::new(&mut kernel, &mut egress_tx)
                .drain_inbox(binding, codec.as_ref(), &inbox, 4, Some(&wall))
                .map_err(|err| format!("ClassicToShmDriver::drain_inbox(zero) failed: {err}"))?;
            total_processed = u32::try_from(summary.processed).unwrap_or(u32::MAX);
            total_forwarded = u32::try_from(summary.forwarded).unwrap_or(u32::MAX);
        }
    }

    write_ready_file_atomic(Path::new(&spec.forwarded_file), &format!("pid={pid}\n"))?;
    let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_receiver_done), Some(cancel), timeout)?;

    let malformed_dropped = zenoh.malformed_dropped();
    let inbox_dropped_full = inbox.dropped_full();
    let slots_clean = kernel_slots_are_clean(&kernel);

    let _ = block_on_timeout(guard.unregister(), timeout);
    drop(guard);
    drop(classic_dyn);
    close_zenoh_transport(zenoh);

    egress_tx
        .retire_tx(out_route)
        .map_err(|code| format!("qm-streamer-egress Tx::retire_tx failed: {code:?}"))?;
    let tx_counters = egress_tx.inner().counters();
    let shm_hot_alloc_calls = egress_tx.hot_alloc_calls();
    let origin = egress_tx.inner().inner().origin().0;
    drop(egress_tx);

    emit_worker_report(&QmStreamerEgressReport {
        pid,
        egress_origin: origin,
        forwarded: total_forwarded,
        processed: total_processed,
        malformed_dropped,
        inbox_dropped_full,
        kernel_slots_clean: slots_clean,
        egress_tx_counters: tx_counters,
        shm_hot_alloc_calls,
        cold_alloc_calls: cold1.alloc_calls.saturating_add(cold2.alloc_calls),
    })
}
