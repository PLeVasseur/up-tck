// SPDX-License-Identifier: Apache-2.0

//! Reusable `iceoryx2` v0 POSIX shared-memory transport primitives, `/dev/shm`
//! canary placement, and post-abort volatile whole-slot scrub readback.

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use up_transport_iceoryx2::{
    Iceoryx2ShmPublisher, Iceoryx2ShmSubscriber, ShmServiceConfig, TransportError,
};

use crate::process_harness::PrivateTempDir;

pub(crate) const SHM_MAX_META: usize = 128;
pub(crate) const SHM_MAX_PAYLOAD: usize = 256;

const ABORT_META_LEN: usize = 32;
const ABORT_PAYLOAD_LEN: usize = 96;
const ABORT_CANARY_LEN: usize = ABORT_META_LEN + ABORT_PAYLOAD_LEN;

pub(crate) struct ReceivedShmFrame {
    pub(crate) metadata: Vec<u8>,
    pub(crate) payload: Vec<u8>,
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

pub(crate) fn receive_shm_frame(
    subscriber: &Iceoryx2ShmSubscriber,
    timeout: Duration,
    label: &str,
) -> Result<ReceivedShmFrame, String> {
    let deadline = Instant::now() + timeout;
    let sample = loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => break sample,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(format!("{label} timed out waiting for SHM sample"));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("{label} receive failed: {err}")),
        }
    };

    let header = *sample.header();
    if header.version != 0
        || header.reserved != [0_u8; 7]
        || header.alignment != 1
        || header.payload_offset != header.metadata_len
    {
        return Err(format!("{label} invalid v0 header: {header:?}"));
    }

    Ok(ReceivedShmFrame {
        metadata: sample.metadata().to_vec(),
        payload: sample.payload().to_vec(),
    })
}

pub(crate) fn receive_calibration_publisher_id(
    subscriber: &Iceoryx2ShmSubscriber,
    timeout: Duration,
    label: &str,
) -> Result<u128, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let _ = subscriber.update_connections();
        match subscriber.receive() {
            Ok(Some(sample)) => {
                let id = sample.origin_publisher_id();
                drop(sample);
                return Ok(id);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(format!("{label} timed out waiting for calibration sample"));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("{label} calibration receive failed: {err}")),
        }
    }
}

pub(crate) fn drain_unexpected_samples(
    subscriber: &Iceoryx2ShmSubscriber,
    label: &str,
) -> Result<(u32, usize), String> {
    let mut unexpected_deliveries = 0_u32;
    let mut unexpected_egress_bytes = 0_usize;
    for _ in 0..3_usize {
        let _ = subscriber.update_connections();
        loop {
            match subscriber.receive() {
                Ok(Some(sample)) => {
                    unexpected_deliveries = unexpected_deliveries.saturating_add(1);
                    unexpected_egress_bytes =
                        unexpected_egress_bytes.saturating_add(sample.frame_bytes().len());
                }
                Ok(None) => break,
                Err(err) => return Err(format!("{label} post-abort receive error: {err}")),
            }
        }
        thread::yield_now();
    }
    Ok((unexpected_deliveries, unexpected_egress_bytes))
}

pub(crate) fn publish_loaned_frame(
    cfg: &ShmServiceConfig<'_>,
    meta_bytes: &[u8],
    payload_bytes: &[u8],
    label: &str,
) -> Result<(Iceoryx2ShmPublisher, usize, u64), String> {
    let mut publisher =
        Iceoryx2ShmPublisher::open_or_create(cfg).map_err(|err| format!("{label} open: {err}"))?;
    let (delivered, frame_seq) =
        publish_loaned_frame_on(&mut publisher, meta_bytes, payload_bytes, label)?;
    Ok((publisher, delivered, frame_seq))
}

pub(crate) fn publish_loaned_frame_on(
    publisher: &mut Iceoryx2ShmPublisher,
    meta_bytes: &[u8],
    payload_bytes: &[u8],
    label: &str,
) -> Result<(usize, u64), String> {
    publisher
        .update_connections()
        .map_err(|err| format!("{label} update_connections: {err}"))?;

    let mut loan = publisher
        .loan_frame(meta_bytes.len(), payload_bytes.len())
        .map_err(|err| format!("{label} loan_frame: {err}"))?;
    loan.metadata_mut().copy_from_slice(meta_bytes);
    loan.payload_mut().copy_from_slice(payload_bytes);
    let receipt = loan.send().map_err(|err| format!("{label} send: {err}"))?;

    if receipt.header.alignment != 1 || receipt.header.version != 0 {
        return Err(format!(
            "{label} unexpected v0 header: {:?}",
            receipt.header
        ));
    }

    Ok((receipt.delivered_subscribers, receipt.frame_seq))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_publisher_shm_data_file(pub_id: u128) -> Result<PathBuf, String> {
    let suffix = format!("_{pub_id}.data");
    let entries = fs::read_dir("/dev/shm").map_err(|err| format!("read_dir(/dev/shm): {err}"))?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(&suffix)
        {
            return Ok(entry.path());
        }
    }
    Err(format!(
        "publisher data segment ending with '{suffix}' not found in /dev/shm"
    ))
}

fn make_nonzero_abort_canary(
    nonce: u64,
) -> (
    [u8; ABORT_META_LEN],
    [u8; ABORT_PAYLOAD_LEN],
    [u8; ABORT_CANARY_LEN],
) {
    let seed = u8::try_from(nonce & 0x7F).unwrap_or(1) | 0x01;
    let mut meta = [0_u8; ABORT_META_LEN];
    for (idx, byte) in meta.iter_mut().enumerate() {
        let raw = u8::try_from(idx.wrapping_mul(7).wrapping_add(0x29) & 0xFF).unwrap_or(1);
        *byte = (raw ^ seed) | 0x01;
    }
    let mut payload = [0_u8; ABORT_PAYLOAD_LEN];
    for (idx, byte) in payload.iter_mut().enumerate() {
        let tag = if idx < 32 { 0x53_u8 } else { 0xA9_u8 };
        let raw =
            u8::try_from(idx.wrapping_mul(11).wrapping_add(usize::from(tag)) & 0xFF).unwrap_or(1);
        *byte = (raw ^ seed) | 0x01;
    }
    let mut combined = [0_u8; ABORT_CANARY_LEN];
    if let Some((m, p)) = combined.split_at_mut_checked(ABORT_META_LEN) {
        m.copy_from_slice(&meta);
        p.copy_from_slice(&payload);
    }
    (meta, payload, combined)
}

/// Loans a 1-slot SHM frame, writes a verified nonzero canary visible in
/// `/dev/shm/*_<pub_id>.data`, invokes `abort_trigger`, drops the unsent
/// `LoanedFrame` (invoking volatile whole-slot scrub + sender counter `+1`),
/// and immediately reads back the exact `/dev/shm` slot slice before any
/// subsequent loan.
pub(crate) fn read_aborted_slot_after_canary_drop<F>(
    publisher: &mut Iceoryx2ShmPublisher,
    pub_id: u128,
    nonce: u64,
    timeout: Duration,
    abort_trigger: F,
) -> Result<AbortScrubReadback, String>
where
    F: FnOnce() -> Result<(), String>,
{
    let shm_path = find_publisher_shm_data_file(pub_id)?;
    let (canary_meta, canary_payload, full_canary) = make_nonzero_abort_canary(nonce);

    let sender_counter_before = publisher.next_frame_seq();
    let canary_offset: usize;
    {
        let deadline = Instant::now() + timeout;
        let mut unsent = loop {
            let _ = publisher.update_connections();
            match publisher.loan_frame(ABORT_META_LEN, ABORT_PAYLOAD_LEN) {
                Ok(loan) => break loan,
                Err(TransportError::LoanFailed) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(err) => return Err(format!("abort loan_frame failed: {err}")),
            }
        };

        unsent.metadata_mut().copy_from_slice(&canary_meta);
        unsent.payload_mut().copy_from_slice(&canary_payload);

        let shm_before =
            fs::read(&shm_path).map_err(|err| format!("read shm before drop: {err}"))?;
        canary_offset = find_subslice(&shm_before, &full_canary)
            .ok_or_else(|| "canary not visible in /dev/shm before abort drop".to_owned())?;

        abort_trigger()?;
        // `unsent` drops here without `send()`, invoking volatile whole-slot scrub.
    }

    let sender_counter_after = publisher.next_frame_seq();
    let shm_after = fs::read(&shm_path).map_err(|err| format!("read shm after drop: {err}"))?;
    let slot_bytes_readback = shm_after
        .get(canary_offset..canary_offset.saturating_add(ABORT_CANARY_LEN))
        .ok_or_else(|| "canary_offset out of range after abort drop".to_owned())?
        .to_vec();

    Ok(AbortScrubReadback {
        sender_counter_before,
        sender_counter_after,
        slot_bytes_readback,
    })
}
