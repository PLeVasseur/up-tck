// SPDX-License-Identifier: Apache-2.0

//! Generic `up_core::Tx` / `up_core::Rx` transport helpers for `iceoryx2`
//! POSIX shared memory, including `/proc/self/maps` `/dev/shm` canary
//! verification for post-abort volatile whole-slot scrub readback.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use up_core::frame::{
    AdmissionPath, FrameMetaRef, LeaseEvidence, LoanAccessClass, RouteDirection, RouteHandle,
    RouteSetup, RouteSpec, TransportOrigin,
};
use up_core::{Rx, Tx, UAttributesRef, UStatusCode, UUri};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, ShmServiceConfig};
use up_wire_protobuf_core::{PROTOBUF_WIRE_FORMAT_ID, ProtobufAttributesCodec};

use crate::instrumentation::{
    AllocWindowCounts, PointerIdentityObservation, measure_hot_alloc_window,
};
use crate::model::{TraitOp, TraitRefusalOutcome};
use crate::process_harness::PrivateTempDir;

pub(crate) const SHM_MAX_META: usize = 128;
pub(crate) const SHM_MAX_PAYLOAD: usize = 256;

const ABORT_PAYLOAD_LEN: usize = 96;

pub(crate) type M03Publisher<const SLOTS: usize> =
    Iceoryx2ShmPublisher<SLOTS, SHM_MAX_META, 0, 0, ProtobufAttributesCodec<0, 0>>;
pub(crate) type M03Subscriber<const SLOTS: usize> =
    Iceoryx2ShmSubscriber<SLOTS, SHM_MAX_META, 0, 0, ProtobufAttributesCodec<0, 0>>;

pub(crate) struct StackReceivedFrame {
    pub(crate) metadata: [u8; SHM_MAX_META],
    pub(crate) metadata_len: usize,
    pub(crate) payload: [u8; SHM_MAX_PAYLOAD],
    pub(crate) payload_len: usize,
    pub(crate) pointer_identity: PointerIdentityObservation,
}

pub(crate) struct AbortScrubReadback {
    pub(crate) sender_counter_before: u64,
    pub(crate) sender_counter_after: u64,
    pub(crate) slot_bytes_readback: Vec<u8>,
}

pub(crate) fn prepare_shm_subdir(
    tmp: &PrivateTempDir,
    name: &str,
) -> Result<(String, PathBuf), String> {
    let shm_dir = tmp.path().join("shm").join(name);
    let sync_dir = tmp.path().join("sync").join(name);
    fs::create_dir_all(&shm_dir).map_err(|err| format!("create shm dir failed: {err}"))?;
    fs::create_dir_all(&sync_dir).map_err(|err| format!("create sync dir failed: {err}"))?;
    let shm_str = shm_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 temp shm directory path".to_owned())?
        .to_owned();
    Ok((shm_str, sync_dir))
}

pub(crate) fn default_shm_config<'a>(service: &'a str, root: &'a str) -> ShmServiceConfig<'a> {
    ShmServiceConfig::new(service, SHM_MAX_META, SHM_MAX_PAYLOAD)
        .with_root_path(root)
        .with_max_publishers(1)
        .with_max_subscribers(1)
}

pub(crate) fn aligned_shm_config<'a>(
    service: &'a str,
    root: &'a str,
    payload_alignment: usize,
) -> ShmServiceConfig<'a> {
    default_shm_config(service, root).with_payload_alignment(payload_alignment)
}

pub(crate) fn single_slot_shm_config<'a>(service: &'a str, root: &'a str) -> ShmServiceConfig<'a> {
    default_shm_config(service, root)
        .with_max_loaned_samples(1)
        .with_subscriber_max_buffer_size(1)
        .with_subscriber_max_borrowed_samples(1)
}

pub(crate) fn open_m03_publisher<const SLOTS: usize>(
    cfg: &ShmServiceConfig<'_>,
    origin: TransportOrigin,
    label: &str,
) -> Result<M03Publisher<SLOTS>, String> {
    Iceoryx2ShmPublisher::open_or_create(cfg, ProtobufAttributesCodec::<0, 0>::CURRENT, origin)
        .map_err(|err| format!("{label} publisher open failed: {err}"))
}

pub(crate) fn open_m03_subscriber<const SLOTS: usize>(
    cfg: &ShmServiceConfig<'_>,
    origin: TransportOrigin,
    label: &str,
) -> Result<M03Subscriber<SLOTS>, String> {
    Iceoryx2ShmSubscriber::open_or_create(cfg, ProtobufAttributesCodec::<0, 0>::CURRENT, origin)
        .map_err(|err| format!("{label} subscriber open failed: {err}"))
}

pub(crate) fn route_setup_with(
    admission_path: AdmissionPath,
    direction: RouteDirection,
    align: u32,
) -> Result<RouteSetup, String> {
    let max_payload =
        u32::try_from(SHM_MAX_PAYLOAD).map_err(|_| "SHM_MAX_PAYLOAD exceeds u32".to_owned())?;
    let max_meta =
        u32::try_from(SHM_MAX_META).map_err(|_| "SHM_MAX_META exceeds u32".to_owned())?;
    RouteSetup::new(admission_path, direction, align, max_payload)
        .map(|setup| setup.with_max_metadata_len(max_meta))
        .map_err(|code| format!("RouteSetup::new failed: {code:?}"))
}

pub(crate) fn prepare_publish_tx_route<T: Tx>(
    tx: &mut T,
    topic: &UUri,
    label: &str,
) -> Result<RouteHandle, String> {
    prepare_publish_tx_route_with_align(tx, topic, 1, label)
}

pub(crate) fn prepare_publish_tx_route_with_align<T: Tx>(
    tx: &mut T,
    topic: &UUri,
    align: u32,
    label: &str,
) -> Result<RouteHandle, String> {
    let setup = route_setup_with(
        AdmissionPath::DirectTrustedSealed,
        RouteDirection::SendOnly,
        align,
    )?;
    tx.prepare_tx(RouteSpec::new(topic, None, PROTOBUF_WIRE_FORMAT_ID), setup)
        .map_err(|code| format!("{label} Tx::prepare_tx failed: {code:?}"))
}

pub(crate) fn prepare_publish_rx_route<R: Rx>(
    rx: &mut R,
    topic: &UUri,
    label: &str,
) -> Result<RouteHandle, String> {
    prepare_publish_rx_route_with_path(rx, topic, AdmissionPath::DirectTrustedSealed, 1, label)
}

pub(crate) fn prepare_publish_rx_route_with_path<R: Rx>(
    rx: &mut R,
    topic: &UUri,
    admission_path: AdmissionPath,
    align: u32,
    label: &str,
) -> Result<RouteHandle, String> {
    let setup = route_setup_with(admission_path, RouteDirection::ReceiveOnly, align)?;
    rx.prepare_rx(RouteSpec::new(topic, None, PROTOBUF_WIRE_FORMAT_ID), setup)
        .map_err(|code| format!("{label} Rx::prepare_rx failed: {code:?}"))
}

/// Drives a single transmit strictly through generic `up_core::Tx` methods
/// inside an armed connected steady-state `GlobalAlloc` window.
pub(crate) fn publish_over_tx_hot<T: Tx>(
    tx: &mut T,
    route: RouteHandle,
    meta: &FrameMetaRef<'_>,
    encoded_meta: Option<&[u8]>,
    payload: &[u8],
    label: &str,
) -> Result<AllocWindowCounts, String> {
    let payload_len_u32 =
        u32::try_from(payload.len()).map_err(|_| format!("{label} payload length exceeds u32"))?;

    let (res, hot_alloc) =
        measure_hot_alloc_window(|| -> Result<(), (&'static str, UStatusCode)> {
            let reservation = tx
                .reserve(route, meta, encoded_meta)
                .map_err(|code| ("Tx::reserve", code))?;
            let write_res = match tx.slot_mut(&reservation) {
                Ok(slot) => match slot.get_mut(..payload.len()) {
                    Some(dst) => {
                        dst.copy_from_slice(payload);
                        Ok(())
                    }
                    None => Err(("Tx::slot_mut undersized", UStatusCode::RESOURCE_EXHAUSTED)),
                },
                Err(code) => Err(("Tx::slot_mut", code)),
            };
            if let Err(err) = write_res {
                let _ = tx.abort(reservation);
                return Err(err);
            }
            tx.commit(reservation, Some(payload_len_u32))
                .map_err(|err| ("Tx::commit", UStatusCode::from(err)))
        });

    res.map_err(|(step, code)| format!("{label} {step} failed: {code:?}"))?;
    Ok(hot_alloc)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RxHotError {
    pub(crate) op: TraitOp,
    pub(crate) outcome: TraitRefusalOutcome,
    pub(crate) status: UStatusCode,
    pub(crate) detail: &'static str,
}

impl RxHotError {
    const fn new(
        op: TraitOp,
        outcome: TraitRefusalOutcome,
        status: UStatusCode,
        detail: &'static str,
    ) -> Self {
        Self {
            op,
            outcome,
            status,
            detail,
        }
    }
}

/// Drives a single receive strictly through generic `up_core::Rx` methods
/// inside an armed connected steady-state `GlobalAlloc` window, verifying
/// `Held` pointer identity (`Rx::payload().as_ptr().addr() ==
/// LeaseEvidence.payload_base`) and copying into stack buffers before release
/// so zero heap allocations occur inside the hot window.
pub(crate) fn receive_over_rx_hot<R: Rx>(
    rx: &mut R,
    route: RouteHandle,
) -> Result<(StackReceivedFrame, AllocWindowCounts), RxHotError> {
    let (res, hot_alloc) =
        measure_hot_alloc_window(|| -> Result<StackReceivedFrame, RxHotError> {
            let _profile = rx.drain_profile(route).map_err(|code| {
                RxHotError::new(
                    TraitOp::DrainProfile,
                    TraitRefusalOutcome::PrePollError,
                    code,
                    "Rx::drain_profile",
                )
            })?;
            let mark = rx.drain_mark();
            let lease = rx
                .poll(route, mark)
                .map_err(|code| {
                    RxHotError::new(
                        TraitOp::Poll,
                        TraitRefusalOutcome::PollReturnedError,
                        code,
                        "Rx::poll",
                    )
                })?
                .ok_or_else(|| {
                    RxHotError::new(
                        TraitOp::Poll,
                        TraitRefusalOutcome::PollReturnedEmpty,
                        UStatusCode::UNAVAILABLE,
                        "Rx::poll returned None",
                    )
                })?;

            let inspect_res = (|| -> Result<StackReceivedFrame, RxHotError> {
                let _frame_meta = rx.meta(&lease).map_err(|code| {
                    RxHotError::new(
                        TraitOp::Meta,
                        TraitRefusalOutcome::PostPollError,
                        code,
                        "Rx::meta",
                    )
                })?;
                let raw_meta = rx
                    .metadata_bytes(&lease)
                    .map_err(|code| {
                        RxHotError::new(
                            TraitOp::MetadataBytes,
                            TraitRefusalOutcome::PostPollError,
                            code,
                            "Rx::metadata_bytes",
                        )
                    })?
                    .ok_or_else(|| {
                        RxHotError::new(
                            TraitOp::MetadataBytes,
                            TraitRefusalOutcome::PostPollError,
                            UStatusCode::DATA_LOSS,
                            "Rx::metadata_bytes returned None",
                        )
                    })?;
                let evidence = rx.lease_evidence(&lease).map_err(|code| {
                    RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        code,
                        "Rx::lease_evidence",
                    )
                })?;
                if evidence.access_class != LoanAccessClass::Held
                    || !evidence.is_valid()
                    || (evidence.initialized_len > 0 && evidence.payload_base == 0)
                {
                    return Err(RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::FAILED_PRECONDITION,
                        "invalid Held LeaseEvidence",
                    ));
                }
                let payload_slice = rx
                    .payload(&lease)
                    .map_err(|code| {
                        RxHotError::new(
                            TraitOp::Payload,
                            TraitRefusalOutcome::PostPollError,
                            code,
                            "Rx::payload",
                        )
                    })?
                    .ok_or_else(|| {
                        RxHotError::new(
                            TraitOp::Payload,
                            TraitRefusalOutcome::PostPollError,
                            UStatusCode::DATA_LOSS,
                            "Rx::payload returned None",
                        )
                    })?;
                if !payload_slice.is_empty() && evidence.payload_base == 0 {
                    return Err(RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::FAILED_PRECONDITION,
                        "zero payload_base for non-empty payload",
                    ));
                }

                let mut metadata = [0_u8; SHM_MAX_META];
                let Some(meta_dst) = metadata.get_mut(..raw_meta.len()) else {
                    return Err(RxHotError::new(
                        TraitOp::MetadataBytes,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::OUT_OF_RANGE,
                        "metadata exceeds SHM_MAX_META",
                    ));
                };
                meta_dst.copy_from_slice(raw_meta);

                let mut payload = [0_u8; SHM_MAX_PAYLOAD];
                let Some(payload_dst) = payload.get_mut(..payload_slice.len()) else {
                    return Err(RxHotError::new(
                        TraitOp::Payload,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::OUT_OF_RANGE,
                        "payload exceeds SHM_MAX_PAYLOAD",
                    ));
                };
                payload_dst.copy_from_slice(payload_slice);

                Ok(StackReceivedFrame {
                    metadata,
                    metadata_len: raw_meta.len(),
                    payload,
                    payload_len: payload_slice.len(),
                    pointer_identity: PointerIdentityObservation {
                        borrowed_ptr_addr: payload_slice.as_ptr().addr(),
                        evidence_payload_base: evidence.payload_base,
                        evidence_payload_align: evidence.payload_align,
                        evidence_extent: evidence.extent,
                        observed_len: payload_slice.len(),
                        evidence_initialized_len: evidence.initialized_len,
                    },
                })
            })();

            let release_res = rx.release(lease).map_err(|err| {
                RxHotError::new(
                    TraitOp::Release,
                    TraitRefusalOutcome::PostPollError,
                    UStatusCode::from(err),
                    "Rx::release",
                )
            });

            match (inspect_res, release_res) {
                (Ok(frame), Ok(_outcome)) => Ok(frame),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
            }
        });

    res.map(|frame| (frame, hot_alloc))
}

/// Output of [`receive_over_rx_in_place_hot`]: caller's in-place inspection
/// result `outcome`, raw metadata copy for diagnostics, and verified `Held`
/// pointer identity captured directly from `Rx::payload` vs `Rx::lease_evidence`.
pub(crate) struct InPlaceReceivedFrame<T> {
    pub(crate) outcome: T,
    pub(crate) metadata: [u8; SHM_MAX_META],
    pub(crate) metadata_len: usize,
    pub(crate) pointer_identity: PointerIdentityObservation,
    pub(crate) payload_align: u32,
    pub(crate) lease_generation: u64,
}

/// Drives a single zero-copy `Held` receive strictly through generic
/// `up_core::Rx` methods inside an armed connected steady-state `GlobalAlloc`
/// window, passing the borrowed SHM `payload_slice` directly to `inspect`
/// WITHOUT copying the payload beforehand so `up_wire_native::preflight`
/// verifies exact storage-address identity on the real `iceoryx2` loan.
pub(crate) fn receive_over_rx_in_place_hot<R, T, F>(
    rx: &mut R,
    route: RouteHandle,
    required_align: u32,
    inspect: F,
) -> Result<(InPlaceReceivedFrame<T>, AllocWindowCounts), RxHotError>
where
    R: Rx,
    F: FnOnce(&UAttributesRef<'_>, LeaseEvidence, &[u8]) -> T,
{
    let (res, hot_alloc) =
        measure_hot_alloc_window(|| -> Result<InPlaceReceivedFrame<T>, RxHotError> {
            let _profile = rx.drain_profile(route).map_err(|code| {
                RxHotError::new(
                    TraitOp::DrainProfile,
                    TraitRefusalOutcome::PrePollError,
                    code,
                    "Rx::drain_profile",
                )
            })?;
            let mark = rx.drain_mark();
            let lease = rx
                .poll(route, mark)
                .map_err(|code| {
                    RxHotError::new(
                        TraitOp::Poll,
                        TraitRefusalOutcome::PollReturnedError,
                        code,
                        "Rx::poll",
                    )
                })?
                .ok_or_else(|| {
                    RxHotError::new(
                        TraitOp::Poll,
                        TraitRefusalOutcome::PollReturnedEmpty,
                        UStatusCode::UNAVAILABLE,
                        "Rx::poll returned None",
                    )
                })?;

            let inspect_res = (|| -> Result<InPlaceReceivedFrame<T>, RxHotError> {
                let frame_meta = rx.meta(&lease).map_err(|code| {
                    RxHotError::new(
                        TraitOp::Meta,
                        TraitRefusalOutcome::PostPollError,
                        code,
                        "Rx::meta",
                    )
                })?;
                let raw_meta = rx
                    .metadata_bytes(&lease)
                    .map_err(|code| {
                        RxHotError::new(
                            TraitOp::MetadataBytes,
                            TraitRefusalOutcome::PostPollError,
                            code,
                            "Rx::metadata_bytes",
                        )
                    })?
                    .ok_or_else(|| {
                        RxHotError::new(
                            TraitOp::MetadataBytes,
                            TraitRefusalOutcome::PostPollError,
                            UStatusCode::DATA_LOSS,
                            "Rx::metadata_bytes returned None",
                        )
                    })?;
                let evidence = rx.lease_evidence(&lease).map_err(|code| {
                    RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        code,
                        "Rx::lease_evidence",
                    )
                })?;
                if evidence.access_class != LoanAccessClass::Held
                    || evidence.payload_align < required_align
                    || !evidence.is_valid()
                    || (evidence.initialized_len > 0 && evidence.payload_base == 0)
                {
                    return Err(RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::FAILED_PRECONDITION,
                        "expected valid aligned Held LeaseEvidence",
                    ));
                }
                let payload_slice = rx
                    .payload(&lease)
                    .map_err(|code| {
                        RxHotError::new(
                            TraitOp::Payload,
                            TraitRefusalOutcome::PostPollError,
                            code,
                            "Rx::payload",
                        )
                    })?
                    .ok_or_else(|| {
                        RxHotError::new(
                            TraitOp::Payload,
                            TraitRefusalOutcome::PostPollError,
                            UStatusCode::DATA_LOSS,
                            "Rx::payload returned None",
                        )
                    })?;
                if !payload_slice.is_empty() && evidence.payload_base == 0 {
                    return Err(RxHotError::new(
                        TraitOp::LeaseEvidence,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::FAILED_PRECONDITION,
                        "zero payload_base for non-empty payload",
                    ));
                }

                let mut metadata = [0_u8; SHM_MAX_META];
                let Some(meta_dst) = metadata.get_mut(..raw_meta.len()) else {
                    return Err(RxHotError::new(
                        TraitOp::MetadataBytes,
                        TraitRefusalOutcome::PostPollError,
                        UStatusCode::OUT_OF_RANGE,
                        "metadata exceeds SHM_MAX_META",
                    ));
                };
                meta_dst.copy_from_slice(raw_meta);

                let pointer_identity = PointerIdentityObservation {
                    borrowed_ptr_addr: payload_slice.as_ptr().addr(),
                    evidence_payload_base: evidence.payload_base,
                    evidence_payload_align: evidence.payload_align,
                    evidence_extent: evidence.extent,
                    observed_len: payload_slice.len(),
                    evidence_initialized_len: evidence.initialized_len,
                };
                let outcome = inspect(frame_meta.attributes(), evidence, payload_slice);

                Ok(InPlaceReceivedFrame {
                    outcome,
                    metadata,
                    metadata_len: raw_meta.len(),
                    pointer_identity,
                    payload_align: evidence.payload_align,
                    lease_generation: evidence.generation,
                })
            })();

            let release_res = rx.release(lease).map_err(|err| {
                RxHotError::new(
                    TraitOp::Release,
                    TraitRefusalOutcome::PostPollError,
                    UStatusCode::from(err),
                    "Rx::release",
                )
            });

            match (inspect_res, release_res) {
                (Ok(frame), Ok(_outcome)) => Ok(frame),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
            }
        });

    res.map(|frame| (frame, hot_alloc))
}

/// Drains any unexpected samples strictly via generic `up_core::Rx` methods.
pub(crate) fn drain_unexpected_over_rx<R: Rx>(
    rx: &mut R,
    route: RouteHandle,
    label: &str,
) -> Result<(u32, usize), String> {
    let mut unexpected_deliveries = 0_u32;
    let mut unexpected_egress_bytes = 0_usize;
    for _ in 0..3_usize {
        let mark = rx.drain_mark();
        loop {
            match rx.poll(route, mark) {
                Ok(Some(lease)) => {
                    unexpected_deliveries = unexpected_deliveries.saturating_add(1);
                    let meta_len = rx
                        .metadata_bytes(&lease)
                        .ok()
                        .flatten()
                        .map_or(0, <[u8]>::len);
                    let payload_len = rx
                        .lease_evidence(&lease)
                        .ok()
                        .and_then(|ev| usize::try_from(ev.initialized_len).ok())
                        .unwrap_or(0);
                    unexpected_egress_bytes = unexpected_egress_bytes
                        .saturating_add(meta_len)
                        .saturating_add(payload_len);
                    let _ = rx.release(lease);
                }
                Ok(None) => break,
                Err(code) => return Err(format!("{label} post-abort Rx::poll error: {code:?}")),
            }
        }
        thread::yield_now();
    }
    Ok((unexpected_deliveries, unexpected_egress_bytes))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_mapped_shm_data_files() -> Result<Vec<PathBuf>, String> {
    let maps = fs::read_to_string("/proc/self/maps")
        .map_err(|err| format!("read /proc/self/maps failed: {err}"))?;
    let mut paths = BTreeSet::new();
    for line in maps.lines() {
        if let Some(idx) = line.find("/dev/shm/") {
            let raw = line[idx..].trim();
            let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(raw);
            if cleaned.ends_with(".data") {
                paths.insert(PathBuf::from(cleaned));
            }
        }
    }
    Ok(paths.into_iter().collect())
}

fn make_nonzero_abort_payload_canary(nonce: u64) -> [u8; ABORT_PAYLOAD_LEN] {
    let seed = u8::try_from(nonce & 0x7F).unwrap_or(1) | 0x01;
    let mut payload = [0_u8; ABORT_PAYLOAD_LEN];
    for (idx, byte) in payload.iter_mut().enumerate() {
        let tag = if idx < 32 { 0x53_u8 } else { 0xA9_u8 };
        let raw =
            u8::try_from(idx.wrapping_mul(11).wrapping_add(usize::from(tag)) & 0xFF).unwrap_or(1);
        *byte = (raw ^ seed) | 0x01;
    }
    payload
}

pub(crate) struct AbortSlotRequest<'a> {
    pub(crate) route: RouteHandle,
    pub(crate) meta_ref: &'a FrameMetaRef<'a>,
    pub(crate) encoded_meta: &'a [u8],
    pub(crate) nonce: u64,
    pub(crate) timeout: Duration,
}

/// Reserves a single-slot SHM frame strictly through generic `up_core::Tx`,
/// writes a unique nonzero canary visible in this process's mapped
/// `/dev/shm/*.data` segment, invokes `abort_trigger`, calls `Tx::abort`
/// (triggering volatile whole-slot scrub + sender counter `+1`), and
/// immediately reads back the exact `/dev/shm` slot slice before any
/// subsequent reservation.
pub(crate) fn read_aborted_slot_over_tx<T, F>(
    tx: &mut T,
    req: &AbortSlotRequest<'_>,
    read_counter: impl Fn(&T) -> u64,
    abort_trigger: F,
) -> Result<AbortScrubReadback, String>
where
    T: Tx,
    F: FnOnce() -> Result<(), String>,
{
    let canary_payload = make_nonzero_abort_payload_canary(req.nonce);
    let mut full_canary = Vec::with_capacity(req.encoded_meta.len() + canary_payload.len());
    full_canary.extend_from_slice(req.encoded_meta);
    full_canary.extend_from_slice(&canary_payload);

    let sender_counter_before = read_counter(tx);
    let deadline = Instant::now() + req.timeout;
    let reservation = loop {
        match tx.reserve(req.route, req.meta_ref, Some(req.encoded_meta)) {
            Ok(token) => break token,
            Err(code) if code == UStatusCode::RESOURCE_EXHAUSTED && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(code) => return Err(format!("abort Tx::reserve failed: {code:?}")),
        }
    };

    let write_res = match tx.slot_mut(&reservation) {
        Ok(slot) => match slot.get_mut(..canary_payload.len()) {
            Some(dst) => {
                dst.copy_from_slice(&canary_payload);
                Ok(())
            }
            None => Err("abort Tx::slot_mut undersized".to_owned()),
        },
        Err(code) => Err(format!("abort Tx::slot_mut failed: {code:?}")),
    };
    if let Err(err) = write_res {
        let _ = tx.abort(reservation);
        return Err(err);
    }

    let mapped_files = find_mapped_shm_data_files()?;
    let mut located: Option<(PathBuf, usize)> = None;
    for path in &mapped_files {
        if let Ok(bytes) = fs::read(path)
            && let Some(offset) = find_subslice(&bytes, &full_canary)
        {
            located = Some((path.clone(), offset));
            break;
        }
    }
    let Some((shm_path, canary_offset)) = located else {
        let _ = tx.abort(reservation);
        return Err(format!(
            "canary not visible in any mapped /dev/shm/*.data segment ({mapped_files:?}) before Tx::abort"
        ));
    };

    if let Err(err) = abort_trigger() {
        let _ = tx.abort(reservation);
        return Err(err);
    }

    tx.abort(reservation)
        .map_err(|err| format!("Tx::abort failed: {err}"))?;

    let sender_counter_after = read_counter(tx);
    let shm_after = fs::read(&shm_path).map_err(|err| format!("read shm after abort: {err}"))?;
    let slot_bytes_readback = shm_after
        .get(canary_offset..canary_offset.saturating_add(full_canary.len()))
        .ok_or_else(|| "canary_offset out of range after Tx::abort".to_owned())?
        .to_vec();

    Ok(AbortScrubReadback {
        sender_counter_before,
        sender_counter_after,
        slot_bytes_readback,
    })
}

pub(crate) const fn abort_canary_payload_len() -> usize {
    ABORT_PAYLOAD_LEN
}

/// Locates an exact committed frame byte sequence inside one of this process's
/// currently mapped `/dev/shm/*.data` segments (read-only scan via `/proc/self/maps`).
pub(crate) fn locate_committed_frame_in_mapped_shm(
    frame_bytes: &[u8],
) -> Result<(PathBuf, usize), String> {
    if frame_bytes.is_empty() {
        return Err("cannot locate empty frame in /dev/shm".to_owned());
    }
    let mapped_files = find_mapped_shm_data_files()?;
    for path in &mapped_files {
        if let Ok(bytes) = fs::read(path)
            && let Some(offset) = find_subslice(&bytes, frame_bytes)
        {
            return Ok((path.clone(), offset));
        }
    }
    Err(format!(
        "committed frame ({} bytes) not found in mapped /dev/shm/*.data segments ({mapped_files:?})",
        frame_bytes.len()
    ))
}

/// Mutates a single byte at `offset` in a mapped `/dev/shm/*.data` backing file
/// using `mask` (`byte ^= mask`) without `unsafe` code, modifying the live
/// shared-memory page visible to peer `iceoryx2` `SourceAccess` readers.
pub(crate) fn flip_byte_in_shm_file(path: &Path, offset: usize, mask: u8) -> Result<(), String> {
    let offset_u64 = u64::try_from(offset).map_err(|_| "shm offset exceeds u64".to_owned())?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| format!("open shm file '{}' rw failed: {err}", path.display()))?;
    file.seek(SeekFrom::Start(offset_u64))
        .map_err(|err| format!("seek shm file '{}' failed: {err}", path.display()))?;
    let mut byte = [0_u8; 1];
    file.read_exact(&mut byte)
        .map_err(|err| format!("read shm byte '{}' failed: {err}", path.display()))?;
    byte[0] ^= mask;
    file.seek(SeekFrom::Start(offset_u64))
        .map_err(|err| format!("re-seek shm file '{}' failed: {err}", path.display()))?;
    file.write_all(&byte)
        .map_err(|err| format!("write mutated shm byte '{}' failed: {err}", path.display()))?;
    file.flush()
        .map_err(|err| format!("flush mutated shm byte '{}' failed: {err}", path.display()))?;
    Ok(())
}

/// Reads `len` bytes starting at `offset` from a mapped `/dev/shm/*.data`
/// backing file without `unsafe` code, capturing exact source-memory contents
/// after an in-place shared-memory mutation.
pub(crate) fn read_bytes_from_shm_file(
    path: &Path,
    offset: usize,
    len: usize,
) -> Result<Vec<u8>, String> {
    let offset_u64 = u64::try_from(offset).map_err(|_| "shm offset exceeds u64".to_owned())?;
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|err| format!("open shm file '{}' ro failed: {err}", path.display()))?;
    file.seek(SeekFrom::Start(offset_u64))
        .map_err(|err| format!("seek shm file '{}' failed: {err}", path.display()))?;
    let mut buf = vec![0_u8; len];
    file.read_exact(&mut buf)
        .map_err(|err| format!("read {len} shm bytes '{}' failed: {err}", path.display()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::frame::{DrainMark, DrainProfile, LeaseEvidence};
    use up_core::lease::{LeaseError, ReleaseOutcome, RxLease};
    use up_core::loopback::Loopback;
    use up_core::{AuthorityName, EncodingId, EntityId, TopicAddress, UMessage, UUID};

    use crate::instrumentation::{CountingRx, RefusingRx};

    struct PrePollFailingRx<R>(R);

    impl<R: Rx> Rx for PrePollFailingRx<R> {
        fn prepare_rx(
            &mut self,
            spec: RouteSpec<'_>,
            setup: RouteSetup,
        ) -> Result<RouteHandle, UStatusCode> {
            self.0.prepare_rx(spec, setup)
        }

        fn retire_rx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
            self.0.retire_rx(route)
        }

        fn drain_profile(&self, _route: RouteHandle) -> Result<DrainProfile, UStatusCode> {
            Err(UStatusCode::FAILED_PRECONDITION)
        }

        fn drain_mark(&self) -> DrainMark {
            self.0.drain_mark()
        }

        fn poll(
            &mut self,
            route: RouteHandle,
            mark: DrainMark,
        ) -> Result<Option<RxLease>, UStatusCode> {
            self.0.poll(route, mark)
        }

        fn meta(&self, lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
            self.0.meta(lease)
        }

        fn metadata_bytes(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            self.0.metadata_bytes(lease)
        }

        fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
            self.0.lease_evidence(lease)
        }

        fn payload(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            self.0.payload(lease)
        }

        fn copy_payload_into(
            &self,
            lease: &RxLease,
            dst: &mut [u8],
        ) -> Result<Option<usize>, UStatusCode> {
            self.0.copy_payload_into(lease, dst)
        }

        fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
            self.0.release(lease)
        }
    }

    struct PostPollFailingRx<R>(R);

    impl<R: Rx> Rx for PostPollFailingRx<R> {
        fn prepare_rx(
            &mut self,
            spec: RouteSpec<'_>,
            setup: RouteSetup,
        ) -> Result<RouteHandle, UStatusCode> {
            self.0.prepare_rx(spec, setup)
        }

        fn retire_rx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
            self.0.retire_rx(route)
        }

        fn drain_profile(&self, route: RouteHandle) -> Result<DrainProfile, UStatusCode> {
            self.0.drain_profile(route)
        }

        fn drain_mark(&self) -> DrainMark {
            self.0.drain_mark()
        }

        fn poll(
            &mut self,
            route: RouteHandle,
            mark: DrainMark,
        ) -> Result<Option<RxLease>, UStatusCode> {
            self.0.poll(route, mark)
        }

        fn meta(&self, lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
            self.0.meta(lease)
        }

        fn metadata_bytes(&self, _lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            Ok(Some(b"meta"))
        }

        fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
            self.0.lease_evidence(lease)
        }

        fn payload(&self, _lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            Err(UStatusCode::UNAVAILABLE)
        }

        fn copy_payload_into(
            &self,
            lease: &RxLease,
            dst: &mut [u8],
        ) -> Result<Option<usize>, UStatusCode> {
            self.0.copy_payload_into(lease, dst)
        }

        fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
            self.0.release(lease)
        }
    }

    fn seeded_loopback() -> (Loopback<2, 64, 0, 0>, RouteHandle) {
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
        let mut bus = Loopback::<2, 64, 0, 0>::new(TransportOrigin(41));
        let route = bus
            .prepare_tx(RouteSpec::new(&topic, None, PROTOBUF_WIRE_FORMAT_ID), setup)
            .expect("prepare_tx");
        let msg = UMessage::publish(
            UUID::from_words(0x0190_e4c3_1a2b_7000, 0x8000_0000_0000_0001),
            TopicAddress::new(&topic).expect("topic addr"),
        )
        .expect("publish")
        .with_payload(EncodingId(2), b"payload");
        bus.send(route, &msg, PROTOBUF_WIRE_FORMAT_ID)
            .expect("send");
        (bus, route)
    }

    #[test]
    fn receive_over_rx_hot_distinguishes_pre_poll_empty_poll_post_poll_and_armed_poll_error() {
        // 1. Pre-poll failure (`drain_profile` returning FAILED_PRECONDITION) never calls `poll`.
        let (bus1, route1) = seeded_loopback();
        let mut pre = CountingRx::new(PrePollFailingRx(bus1));
        let err_pre = match receive_over_rx_hot(&mut pre, route1) {
            Ok(_) => panic!("pre-poll failure must return Err"),
            Err(err) => err,
        };
        assert_eq!(err_pre.op, TraitOp::DrainProfile);
        assert_eq!(err_pre.outcome, TraitRefusalOutcome::PrePollError);
        assert_eq!(err_pre.status, UStatusCode::FAILED_PRECONDITION);
        assert_eq!(pre.counters().poll_calls, 0);

        // 2. Empty `Rx::poll` (`Ok(None)`) produces PollReturnedEmpty, not PollReturnedError.
        let (mut bus2, route2) = seeded_loopback();
        let drain_mark = bus2.drain_mark();
        let lease = bus2
            .poll(route2, drain_mark)
            .expect("drain")
            .expect("seeded");
        let _ = bus2.release(lease).expect("release");
        let mut empty = CountingRx::new(bus2);
        let err_empty = match receive_over_rx_hot(&mut empty, route2) {
            Ok(_) => panic!("empty poll must return Err"),
            Err(err) => err,
        };
        assert_eq!(err_empty.op, TraitOp::Poll);
        assert_eq!(err_empty.outcome, TraitRefusalOutcome::PollReturnedEmpty);
        assert_eq!(err_empty.status, UStatusCode::UNAVAILABLE);
        assert_eq!(empty.counters().poll_calls, 1);
        assert_eq!(empty.counters().poll_hits, 0);

        // 3. Post-poll failure (`payload` returning Err after `poll` succeeds) produces PostPollError.
        let (bus3, route3) = seeded_loopback();
        let mut post = CountingRx::new(PostPollFailingRx(bus3));
        let err_post = match receive_over_rx_hot(&mut post, route3) {
            Ok(_) => panic!("post-poll failure must return Err"),
            Err(err) => err,
        };
        assert_eq!(err_post.op, TraitOp::Payload);
        assert_eq!(err_post.outcome, TraitRefusalOutcome::PostPollError);
        assert_eq!(err_post.status, UStatusCode::UNAVAILABLE);
        assert_eq!(post.counters().poll_calls, 1);
        assert_eq!(post.counters().poll_hits, 1);

        // 4. Armed `RefusingRx` returns PollReturnedError with poll_calls == 1 and poll_hits == 0.
        let (bus4, route4) = seeded_loopback();
        let mut armed = CountingRx::new(RefusingRx::new(bus4, UStatusCode::UNAVAILABLE));
        let err_armed = match receive_over_rx_hot(&mut armed, route4) {
            Ok(_) => panic!("armed poll refusal must return Err"),
            Err(err) => err,
        };
        assert_eq!(err_armed.op, TraitOp::Poll);
        assert_eq!(err_armed.outcome, TraitRefusalOutcome::PollReturnedError);
        assert_eq!(err_armed.status, UStatusCode::UNAVAILABLE);
        assert_eq!(armed.counters().poll_calls, 1);
        assert_eq!(armed.counters().poll_hits, 0);
    }

    struct InvalidEvidenceRx<R> {
        inner: R,
        zero_extent: bool,
        zero_base: bool,
    }

    impl<R: Rx> Rx for InvalidEvidenceRx<R> {
        fn prepare_rx(
            &mut self,
            spec: RouteSpec<'_>,
            setup: RouteSetup,
        ) -> Result<RouteHandle, UStatusCode> {
            self.inner.prepare_rx(spec, setup)
        }

        fn retire_rx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
            self.inner.retire_rx(route)
        }

        fn drain_profile(&self, route: RouteHandle) -> Result<DrainProfile, UStatusCode> {
            self.inner.drain_profile(route)
        }

        fn drain_mark(&self) -> DrainMark {
            self.inner.drain_mark()
        }

        fn poll(
            &mut self,
            route: RouteHandle,
            mark: DrainMark,
        ) -> Result<Option<RxLease>, UStatusCode> {
            self.inner.poll(route, mark)
        }

        fn meta(&self, lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
            self.inner.meta(lease)
        }

        fn metadata_bytes(&self, _lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            Ok(Some(b"meta"))
        }

        fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
            let mut ev = self.inner.lease_evidence(lease)?;
            if self.zero_extent {
                ev.extent = 0;
            }
            if self.zero_base {
                ev.payload_base = 0;
            }
            Ok(ev)
        }

        fn payload(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
            self.inner.payload(lease)
        }

        fn copy_payload_into(
            &self,
            lease: &RxLease,
            dst: &mut [u8],
        ) -> Result<Option<usize>, UStatusCode> {
            self.inner.copy_payload_into(lease, dst)
        }

        fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
            self.inner.release(lease)
        }
    }

    #[test]
    fn receive_over_rx_hot_rejects_invalid_lease_evidence_extent_and_zero_base() {
        // 1. extent == 0 (< initialized_len) fails `!evidence.is_valid()` and still releases lease.
        let (bus1, route1) = seeded_loopback();
        let mut bad_extent = CountingRx::new(InvalidEvidenceRx {
            inner: bus1,
            zero_extent: true,
            zero_base: false,
        });
        let err_ext = match receive_over_rx_hot(&mut bad_extent, route1) {
            Ok(_) => panic!("extent < initialized_len must fail closed"),
            Err(err) => err,
        };
        assert_eq!(err_ext.op, TraitOp::LeaseEvidence);
        assert_eq!(err_ext.outcome, TraitRefusalOutcome::PostPollError);
        assert_eq!(err_ext.status, UStatusCode::FAILED_PRECONDITION);
        assert_eq!(bad_extent.counters().poll_hits, 1);
        assert_eq!(bad_extent.counters().release_calls, 1);

        // 2. payload_base == 0 for a non-empty payload fails closed and still releases lease.
        let (bus2, route2) = seeded_loopback();
        let mut bad_base = CountingRx::new(InvalidEvidenceRx {
            inner: bus2,
            zero_extent: false,
            zero_base: true,
        });
        let err_base = match receive_over_rx_hot(&mut bad_base, route2) {
            Ok(_) => panic!("zero payload_base on non-empty payload must fail closed"),
            Err(err) => err,
        };
        assert_eq!(err_base.op, TraitOp::LeaseEvidence);
        assert_eq!(err_base.outcome, TraitRefusalOutcome::PostPollError);
        assert_eq!(err_base.status, UStatusCode::FAILED_PRECONDITION);
        assert_eq!(bad_base.counters().poll_hits, 1);
        assert_eq!(bad_base.counters().release_calls, 1);
    }
}
