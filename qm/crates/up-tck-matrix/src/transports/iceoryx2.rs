// SPDX-License-Identifier: Apache-2.0

//! Generic `up_core::Tx` / `up_core::Rx` transport helpers for `iceoryx2`
//! POSIX shared memory, including `/proc/self/maps` `/dev/shm` canary
//! verification for post-abort volatile whole-slot scrub readback.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use up_core::frame::{
    AdmissionPath, FrameMetaRef, LoanAccessClass, RouteDirection, RouteHandle, RouteSetup,
    RouteSpec, TransportOrigin,
};
use up_core::{Rx, Tx, UStatusCode, UUri};
use up_transport_iceoryx2::{Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, ShmServiceConfig};
use up_wire_protobuf_core::{PROTOBUF_WIRE_FORMAT_ID, ProtobufAttributesCodec};

use crate::instrumentation::{
    AllocWindowCounts, PointerIdentityObservation, measure_hot_alloc_window,
};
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

pub(crate) fn held_route_setup(direction: RouteDirection) -> Result<RouteSetup, String> {
    let max_payload =
        u32::try_from(SHM_MAX_PAYLOAD).map_err(|_| "SHM_MAX_PAYLOAD exceeds u32".to_owned())?;
    let max_meta =
        u32::try_from(SHM_MAX_META).map_err(|_| "SHM_MAX_META exceeds u32".to_owned())?;
    RouteSetup::new(
        AdmissionPath::DirectTrustedSealed,
        direction,
        1,
        max_payload,
    )
    .map(|setup| setup.with_max_metadata_len(max_meta))
    .map_err(|code| format!("RouteSetup::new failed: {code:?}"))
}

pub(crate) fn prepare_publish_tx_route<T: Tx>(
    tx: &mut T,
    topic: &UUri,
    label: &str,
) -> Result<RouteHandle, String> {
    let setup = held_route_setup(RouteDirection::SendOnly)?;
    tx.prepare_tx(RouteSpec::new(topic, None, PROTOBUF_WIRE_FORMAT_ID), setup)
        .map_err(|code| format!("{label} Tx::prepare_tx failed: {code:?}"))
}

pub(crate) fn prepare_publish_rx_route<R: Rx>(
    rx: &mut R,
    topic: &UUri,
    label: &str,
) -> Result<RouteHandle, String> {
    let setup = held_route_setup(RouteDirection::ReceiveOnly)?;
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

/// Drives a single receive strictly through generic `up_core::Rx` methods
/// inside an armed connected steady-state `GlobalAlloc` window, verifying
/// `Held` pointer identity (`Rx::payload().as_ptr().addr() ==
/// LeaseEvidence.payload_base`) and copying into stack buffers before release
/// so zero heap allocations occur inside the hot window.
pub(crate) fn receive_over_rx_hot<R: Rx>(
    rx: &mut R,
    route: RouteHandle,
) -> Result<(StackReceivedFrame, AllocWindowCounts), (&'static str, UStatusCode)> {
    let (res, hot_alloc) = measure_hot_alloc_window(
        || -> Result<StackReceivedFrame, (&'static str, UStatusCode)> {
            let _profile = rx
                .drain_profile(route)
                .map_err(|code| ("Rx::drain_profile", code))?;
            let mark = rx.drain_mark();
            let lease = rx
                .poll(route, mark)
                .map_err(|code| ("Rx::poll", code))?
                .ok_or(("Rx::poll returned None", UStatusCode::UNAVAILABLE))?;

            let inspect_res = (|| -> Result<StackReceivedFrame, (&'static str, UStatusCode)> {
                let _frame_meta = rx.meta(&lease).map_err(|code| ("Rx::meta", code))?;
                let raw_meta = rx
                    .metadata_bytes(&lease)
                    .map_err(|code| ("Rx::metadata_bytes", code))?
                    .ok_or(("Rx::metadata_bytes returned None", UStatusCode::DATA_LOSS))?;
                let evidence = rx
                    .lease_evidence(&lease)
                    .map_err(|code| ("Rx::lease_evidence", code))?;
                if evidence.access_class != LoanAccessClass::Held {
                    return Err((
                        "expected Held access class",
                        UStatusCode::FAILED_PRECONDITION,
                    ));
                }
                let payload_slice = rx
                    .payload(&lease)
                    .map_err(|code| ("Rx::payload", code))?
                    .ok_or(("Rx::payload returned None", UStatusCode::DATA_LOSS))?;

                let mut metadata = [0_u8; SHM_MAX_META];
                let Some(meta_dst) = metadata.get_mut(..raw_meta.len()) else {
                    return Err(("metadata exceeds SHM_MAX_META", UStatusCode::OUT_OF_RANGE));
                };
                meta_dst.copy_from_slice(raw_meta);

                let mut payload = [0_u8; SHM_MAX_PAYLOAD];
                let Some(payload_dst) = payload.get_mut(..payload_slice.len()) else {
                    return Err(("payload exceeds SHM_MAX_PAYLOAD", UStatusCode::OUT_OF_RANGE));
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
                        observed_len: payload_slice.len(),
                        evidence_initialized_len: evidence.initialized_len,
                    },
                })
            })();

            let release_res = rx
                .release(lease)
                .map_err(|err| ("Rx::release", UStatusCode::from(err)));

            match (inspect_res, release_res) {
                (Ok(frame), Ok(_outcome)) => Ok(frame),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err),
            }
        },
    );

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
