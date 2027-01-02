// SPDX-License-Identifier: Apache-2.0

//! Real runtime instrumentation for `up-tck-matrix`:
//!
//! - [`CountingSystemAlloc`]: narrow `GlobalAlloc` wrapper around
//!   [`std::alloc::System`] measuring Rust global allocator calls strictly inside
//!   armed connected steady-state (`hot`) and connection-warmup (`cold`) windows.
//! - [`CountingTx`] and [`CountingRx`]: pure pass-through wrappers over
//!   [`up_core::Tx`] and [`up_core::Rx`] recording API-level method calls and
//!   byte counts without introducing inherent bypasses.
//! - [`RefusingTx`] and [`RefusingRx`]: fault-injection wrappers whose SDK
//!   trait data-plane calls refuse while the wrapped shipping transport's
//!   inherent methods remain callable.
//! - [`PointerIdentityObservation`]: raw observed pointer address and length
//!   comparison between `Rx::payload` and `Rx::lease_evidence` on `Held` routes.
//!
//! Scope disclosure: counters measure Rust global allocator calls and API-level
//! wrapper passes, never raw hardware `memcpy` instructions.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use up_core::frame::{
    DrainMark, DrainProfile, FrameMetaRef, LeaseEvidence, LoanAccessClass, RouteHandle, RouteSetup,
    RouteSpec,
};
use up_core::lease::{LeaseError, ReleaseOutcome, RxLease, TxReservation};
use up_core::{Rx, Tx, UStatusCode};

use crate::model::TraitOp;

static WINDOW_LOCK: Mutex<()> = Mutex::new(());
static ALLOCATOR_SEEN: AtomicBool = AtomicBool::new(false);
static HOT_WINDOW_ARMED: AtomicBool = AtomicBool::new(false);
static HOT_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static HOT_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static COLD_WINDOW_ARMED: AtomicBool = AtomicBool::new(false);
static COLD_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static COLD_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Counting wrapper over [`std::alloc::System`] installed as `#[global_allocator]`
/// in worker binaries to measure Rust allocator calls during armed windows.
#[derive(Debug, Default, Clone, Copy)]
pub struct CountingSystemAlloc;

impl CountingSystemAlloc {
    /// Creates a new counting allocator instance suitable for `static` placement.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn record_alloc(bytes: usize) {
        ALLOCATOR_SEEN.store(true, Ordering::Relaxed);
        if HOT_WINDOW_ARMED.load(Ordering::Acquire) {
            HOT_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            HOT_ALLOC_BYTES.fetch_add(bytes, Ordering::Relaxed);
        }
        if COLD_WINDOW_ARMED.load(Ordering::Acquire) {
            COLD_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            COLD_ALLOC_BYTES.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

#[allow(unsafe_code)]
#[deny(unsafe_op_in_unsafe_fn)]
unsafe impl GlobalAlloc for CountingSystemAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::record_alloc(layout.size());
        // SAFETY: Delegates directly to `std::alloc::System::alloc` with the
        // caller-validated `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to `std::alloc::System::dealloc` with the
        // pointer and layout originally returned by `System`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::record_alloc(layout.size());
        // SAFETY: Delegates directly to `std::alloc::System::alloc_zeroed` with
        // the caller-validated `layout`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::record_alloc(new_size);
        // SAFETY: Delegates directly to `std::alloc::System::realloc` with the
        // caller-validated pointer, layout, and new size.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Rust `GlobalAlloc` call and byte counts measured during one armed window.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllocWindowCounts {
    /// Number of Rust `alloc`, `alloc_zeroed`, and `realloc` calls observed.
    pub alloc_calls: usize,
    /// Total requested allocation bytes observed across those calls.
    pub alloc_bytes: usize,
}

struct HotWindowDisarmGuard;

impl Drop for HotWindowDisarmGuard {
    fn drop(&mut self) {
        HOT_WINDOW_ARMED.store(false, Ordering::SeqCst);
    }
}

struct ColdWindowDisarmGuard;

impl Drop for ColdWindowDisarmGuard {
    fn drop(&mut self) {
        COLD_WINDOW_ARMED.store(false, Ordering::SeqCst);
    }
}

/// Verifies fail-closed that [`CountingSystemAlloc`] is actively installed as
/// the current process's `#[global_allocator]` by performing a small probe
/// allocation and confirming at least one call is observed.
///
/// # Errors
///
/// Returns an error if the process is not using [`CountingSystemAlloc`] as its
/// global allocator.
pub fn verify_counting_allocator_installed() -> Result<(), String> {
    let (_probe, counts) = measure_hot_alloc_window(|| std::hint::black_box(vec![0xA5_u8; 32]));
    if !ALLOCATOR_SEEN.load(Ordering::Acquire) || counts.alloc_calls == 0 || counts.alloc_bytes < 32
    {
        return Err(
            "CountingSystemAlloc is not active as #[global_allocator] in this process".to_owned(),
        );
    }
    Ok(())
}

/// Arms the connected steady-state allocator counter strictly around `f`,
/// disarming on normal return or unwind, and returns `(result, counts)`.
pub fn measure_hot_alloc_window<R, F: FnOnce() -> R>(f: F) -> (R, AllocWindowCounts) {
    let _lock = WINDOW_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    HOT_ALLOC_CALLS.store(0, Ordering::SeqCst);
    HOT_ALLOC_BYTES.store(0, Ordering::SeqCst);
    HOT_WINDOW_ARMED.store(true, Ordering::SeqCst);
    let disarm = HotWindowDisarmGuard;
    let out = f();
    drop(disarm);
    let counts = AllocWindowCounts {
        alloc_calls: HOT_ALLOC_CALLS.load(Ordering::SeqCst),
        alloc_bytes: HOT_ALLOC_BYTES.load(Ordering::SeqCst),
    };
    (out, counts)
}

/// Arms the cold connection-warmup allocator counter around `f` and returns
/// `(result, counts)` for visibility without asserting a fixed call count.
pub fn measure_cold_alloc_window<R, F: FnOnce() -> R>(f: F) -> (R, AllocWindowCounts) {
    let _lock = WINDOW_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    COLD_ALLOC_CALLS.store(0, Ordering::SeqCst);
    COLD_ALLOC_BYTES.store(0, Ordering::SeqCst);
    COLD_WINDOW_ARMED.store(true, Ordering::SeqCst);
    let disarm = ColdWindowDisarmGuard;
    let out = f();
    drop(disarm);
    let counts = AllocWindowCounts {
        alloc_calls: COLD_ALLOC_CALLS.load(Ordering::SeqCst),
        alloc_bytes: COLD_ALLOC_BYTES.load(Ordering::SeqCst),
    };
    (out, counts)
}

/// Observed pointer-identity check on a `Held` (`LoanAccessClass::Held`)
/// receive loan comparing `Rx::payload(&lease).as_ptr().addr()` against
/// `Rx::lease_evidence(&lease).payload_base` and validating `LeaseEvidence::is_valid()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerIdentityObservation {
    /// Raw address of the borrowed `&[u8]` slice returned by `Rx::payload`.
    pub borrowed_ptr_addr: usize,
    /// Raw `payload_base` reported by `Rx::lease_evidence`.
    pub evidence_payload_base: usize,
    /// Power-of-two alignment reported by `Rx::lease_evidence`.
    pub evidence_payload_align: u32,
    /// Total loaned payload capacity (`extent`) reported by `Rx::lease_evidence`.
    pub evidence_extent: u32,
    /// Length of the borrowed `&[u8]` slice returned by `Rx::payload`.
    pub observed_len: usize,
    /// Initialized payload length reported by `Rx::lease_evidence`.
    pub evidence_initialized_len: u32,
}

impl PointerIdentityObservation {
    /// Returns `true` when the borrowed payload pointer is non-null, matches
    /// `LeaseEvidence.payload_base`, has nonzero length matching
    /// `LeaseEvidence.initialized_len`, and satisfies `LeaseEvidence::is_valid()`.
    #[must_use]
    pub fn matches_held_loan(&self) -> bool {
        let evidence = LeaseEvidence {
            payload_base: self.evidence_payload_base,
            payload_align: self.evidence_payload_align,
            extent: self.evidence_extent,
            initialized_len: self.evidence_initialized_len,
            generation: 0,
            access_class: LoanAccessClass::Held,
        };
        evidence.is_valid()
            && self.borrowed_ptr_addr != 0
            && self.borrowed_ptr_addr == self.evidence_payload_base
            && self.observed_len > 0
            && usize::try_from(self.evidence_initialized_len).ok() == Some(self.observed_len)
            && self.evidence_extent >= self.evidence_initialized_len
    }

    /// Returns `true` when [`Self::matches_held_loan`] holds and the measured
    /// wire length equals `expected_wire_len`.
    #[must_use]
    pub fn matches_held_loan_extent(&self, expected_wire_len: usize) -> bool {
        self.matches_held_loan() && expected_wire_len > 0 && self.observed_len == expected_wire_len
    }
}

/// API-level call and byte counters recorded by [`CountingTx`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxApiCounters {
    /// Number of successful `Tx::prepare_tx` calls.
    pub prepare_tx_calls: u32,
    /// Number of successful `Tx::retire_tx` calls.
    pub retire_tx_calls: u32,
    /// Total `Tx::reserve` calls attempted (successful + refused).
    pub reserve_attempts: u32,
    /// Number of successful `Tx::reserve` calls.
    pub reserve_calls: u32,
    /// Number of `Tx::reserve` calls that returned `Err(_)`.
    pub reserve_refusals: u32,
    /// Number of successful `Tx::slot_mut` calls.
    pub slot_mut_calls: u32,
    /// Number of `Tx::slot_mut` calls that returned `Err(_)`.
    pub slot_mut_refusals: u32,
    /// Number of successful `Tx::commit` calls.
    pub commit_calls: u32,
    /// Number of `Tx::commit` calls that returned `Err(_)`.
    pub commit_refusals: u32,
    /// Number of failed `Tx::commit` calls that consumed the reservation (not a returned foreign token).
    #[serde(default)]
    pub commit_consumed_failures: u32,
    /// Number of successful `Tx::abort` calls.
    pub abort_calls: u32,
    /// Number of `Tx::abort` calls that returned `Err(_)`.
    #[serde(default)]
    pub abort_refusals: u32,
    /// Number of failed `Tx::abort` calls that consumed the reservation (not a returned foreign token).
    #[serde(default)]
    pub abort_consumed_failures: u32,
    /// Number of `Tx::commit` or `Tx::abort` failures that returned an intact foreign token.
    #[serde(default)]
    pub foreign_token_refusals: u32,
    /// Total committed payload bytes passed to `Tx::commit`.
    pub committed_payload_bytes: usize,
}

impl TxApiCounters {
    /// Computes per-frame deltas from a `before` snapshot while preserving the
    /// cumulative route `prepare_tx_calls` count on the persistent route.
    #[must_use]
    pub const fn delta_since(&self, before: &Self) -> Self {
        Self {
            prepare_tx_calls: self.prepare_tx_calls,
            retire_tx_calls: self.retire_tx_calls.saturating_sub(before.retire_tx_calls),
            reserve_attempts: self
                .reserve_attempts
                .saturating_sub(before.reserve_attempts),
            reserve_calls: self.reserve_calls.saturating_sub(before.reserve_calls),
            reserve_refusals: self
                .reserve_refusals
                .saturating_sub(before.reserve_refusals),
            slot_mut_calls: self.slot_mut_calls.saturating_sub(before.slot_mut_calls),
            slot_mut_refusals: self
                .slot_mut_refusals
                .saturating_sub(before.slot_mut_refusals),
            commit_calls: self.commit_calls.saturating_sub(before.commit_calls),
            commit_refusals: self.commit_refusals.saturating_sub(before.commit_refusals),
            commit_consumed_failures: self
                .commit_consumed_failures
                .saturating_sub(before.commit_consumed_failures),
            abort_calls: self.abort_calls.saturating_sub(before.abort_calls),
            abort_refusals: self.abort_refusals.saturating_sub(before.abort_refusals),
            abort_consumed_failures: self
                .abort_consumed_failures
                .saturating_sub(before.abort_consumed_failures),
            foreign_token_refusals: self
                .foreign_token_refusals
                .saturating_sub(before.foreign_token_refusals),
            committed_payload_bytes: self
                .committed_payload_bytes
                .saturating_sub(before.committed_payload_bytes),
        }
    }
}

/// Pass-through wrapper implementing [`up_core::Tx`] that counts API-level
/// trait calls, refusals, and committed payload bytes while delegating strictly
/// to `inner`.
#[derive(Debug)]
pub struct CountingTx<T> {
    inner: T,
    counters: TxApiCounters,
    last_refused: Option<(TraitOp, UStatusCode)>,
}

impl<T> CountingTx<T> {
    /// Wraps `inner` with zeroed API counters.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            counters: TxApiCounters {
                prepare_tx_calls: 0,
                retire_tx_calls: 0,
                reserve_attempts: 0,
                reserve_calls: 0,
                reserve_refusals: 0,
                slot_mut_calls: 0,
                slot_mut_refusals: 0,
                commit_calls: 0,
                commit_refusals: 0,
                commit_consumed_failures: 0,
                abort_calls: 0,
                abort_refusals: 0,
                abort_consumed_failures: 0,
                foreign_token_refusals: 0,
                committed_payload_bytes: 0,
            },
            last_refused: None,
        }
    }

    /// Borrows the wrapped transport for setup/connection warmup or read-only
    /// metadata queries (never for data-plane bypass).
    #[must_use]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Returns a snapshot of observed API-level `Tx` counters.
    #[must_use]
    pub const fn counters(&self) -> TxApiCounters {
        self.counters
    }

    /// Returns the last observed failing `Tx` data-plane operation (`reserve`,
    /// `slot_mut`, `commit`, or `abort`) and its returned status code, if any.
    #[must_use]
    pub const fn last_refused(&self) -> Option<(TraitOp, UStatusCode)> {
        self.last_refused
    }

    /// Consumes this wrapper and returns the inner transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: Tx> Tx for CountingTx<T> {
    fn prepare_tx(
        &mut self,
        spec: RouteSpec<'_>,
        setup: RouteSetup,
    ) -> Result<RouteHandle, UStatusCode> {
        let handle = self.inner.prepare_tx(spec, setup)?;
        self.counters.prepare_tx_calls = self.counters.prepare_tx_calls.saturating_add(1);
        Ok(handle)
    }

    fn retire_tx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
        self.inner.retire_tx(route)?;
        self.counters.retire_tx_calls = self.counters.retire_tx_calls.saturating_add(1);
        Ok(())
    }

    fn reserve(
        &mut self,
        route: RouteHandle,
        meta: &FrameMetaRef<'_>,
        encoded_meta: Option<&[u8]>,
    ) -> Result<TxReservation, UStatusCode> {
        self.counters.reserve_attempts = self.counters.reserve_attempts.saturating_add(1);
        match self.inner.reserve(route, meta, encoded_meta) {
            Ok(token) => {
                self.counters.reserve_calls = self.counters.reserve_calls.saturating_add(1);
                Ok(token)
            }
            Err(code) => {
                self.counters.reserve_refusals = self.counters.reserve_refusals.saturating_add(1);
                self.last_refused = Some((TraitOp::Reserve, code));
                Err(code)
            }
        }
    }

    fn slot_mut(&mut self, reservation: &TxReservation) -> Result<&mut [u8], UStatusCode> {
        match self.inner.slot_mut(reservation) {
            Ok(slot) => {
                self.counters.slot_mut_calls = self.counters.slot_mut_calls.saturating_add(1);
                Ok(slot)
            }
            Err(code) => {
                self.counters.slot_mut_refusals = self.counters.slot_mut_refusals.saturating_add(1);
                self.last_refused = Some((TraitOp::SlotMut, code));
                Err(code)
            }
        }
    }

    fn commit(
        &mut self,
        reservation: TxReservation,
        written: Option<u32>,
    ) -> Result<(), LeaseError<TxReservation>> {
        match self.inner.commit(reservation, written) {
            Ok(()) => {
                self.counters.commit_calls = self.counters.commit_calls.saturating_add(1);
                if let Some(len) = written {
                    self.counters.committed_payload_bytes = self
                        .counters
                        .committed_payload_bytes
                        .saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
                }
                Ok(())
            }
            Err(err) => {
                self.counters.commit_refusals = self.counters.commit_refusals.saturating_add(1);
                if err.token().is_some() {
                    self.counters.foreign_token_refusals =
                        self.counters.foreign_token_refusals.saturating_add(1);
                } else {
                    self.counters.commit_consumed_failures =
                        self.counters.commit_consumed_failures.saturating_add(1);
                }
                self.last_refused = Some((TraitOp::Commit, err.status()));
                Err(err)
            }
        }
    }

    fn abort(&mut self, reservation: TxReservation) -> Result<(), LeaseError<TxReservation>> {
        match self.inner.abort(reservation) {
            Ok(()) => {
                self.counters.abort_calls = self.counters.abort_calls.saturating_add(1);
                Ok(())
            }
            Err(err) => {
                self.counters.abort_refusals = self.counters.abort_refusals.saturating_add(1);
                if err.token().is_some() {
                    self.counters.foreign_token_refusals =
                        self.counters.foreign_token_refusals.saturating_add(1);
                } else {
                    self.counters.abort_consumed_failures =
                        self.counters.abort_consumed_failures.saturating_add(1);
                }
                self.last_refused = Some((TraitOp::Abort, err.status()));
                Err(err)
            }
        }
    }
}

/// API-level call and byte counters recorded by [`CountingRx`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RxApiCounters {
    /// Number of successful `Rx::prepare_rx` calls.
    pub prepare_rx_calls: u32,
    /// Number of successful `Rx::prepare_rx` calls configured with `LoanAccessClass::Held`.
    pub prepare_rx_held_calls: u32,
    /// Number of successful `Rx::prepare_rx` calls configured with `LoanAccessClass::SourceAccess`.
    pub prepare_rx_source_access_calls: u32,
    /// Number of successful `Rx::retire_rx` calls.
    pub retire_rx_calls: u32,
    /// Number of successful `Rx::drain_profile` calls.
    pub drain_profile_calls: u32,
    /// Number of `Rx::drain_mark` calls.
    pub drain_mark_calls: u32,
    /// Total `Rx::poll` calls attempted.
    pub poll_calls: u32,
    /// Number of `Rx::poll` calls that returned `Ok(Some(RxLease))`.
    pub poll_hits: u32,
    /// Number of successful `Rx::meta` calls.
    pub meta_calls: u32,
    /// Number of successful `Rx::metadata_bytes` calls.
    pub metadata_bytes_calls: u32,
    /// Number of successful `Rx::lease_evidence` calls.
    pub lease_evidence_calls: u32,
    /// Number of successful `Rx::lease_evidence` calls reporting `LoanAccessClass::Held`.
    pub lease_evidence_held_calls: u32,
    /// Number of successful `Rx::lease_evidence` calls reporting `LoanAccessClass::SourceAccess`.
    pub lease_evidence_source_access_calls: u32,
    /// Number of successful `Rx::payload` zero-copy borrow calls.
    pub payload_borrow_calls: u32,
    /// Number of successful `Rx::copy_payload_into` API-level copy-out calls.
    pub copy_payload_into_calls: u32,
    /// Total payload bytes copied out via `Rx::copy_payload_into`.
    pub copied_payload_bytes: usize,
    /// Number of successful `Rx::release` calls.
    pub release_calls: u32,
}

impl RxApiCounters {
    /// Computes per-frame deltas from a `before` snapshot while preserving the
    /// cumulative route `prepare_rx*` counts on the persistent route.
    #[must_use]
    pub const fn delta_since(&self, before: &Self) -> Self {
        Self {
            prepare_rx_calls: self.prepare_rx_calls,
            prepare_rx_held_calls: self.prepare_rx_held_calls,
            prepare_rx_source_access_calls: self.prepare_rx_source_access_calls,
            retire_rx_calls: self.retire_rx_calls.saturating_sub(before.retire_rx_calls),
            drain_profile_calls: self
                .drain_profile_calls
                .saturating_sub(before.drain_profile_calls),
            drain_mark_calls: self
                .drain_mark_calls
                .saturating_sub(before.drain_mark_calls),
            poll_calls: self.poll_calls.saturating_sub(before.poll_calls),
            poll_hits: self.poll_hits.saturating_sub(before.poll_hits),
            meta_calls: self.meta_calls.saturating_sub(before.meta_calls),
            metadata_bytes_calls: self
                .metadata_bytes_calls
                .saturating_sub(before.metadata_bytes_calls),
            lease_evidence_calls: self
                .lease_evidence_calls
                .saturating_sub(before.lease_evidence_calls),
            lease_evidence_held_calls: self
                .lease_evidence_held_calls
                .saturating_sub(before.lease_evidence_held_calls),
            lease_evidence_source_access_calls: self
                .lease_evidence_source_access_calls
                .saturating_sub(before.lease_evidence_source_access_calls),
            payload_borrow_calls: self
                .payload_borrow_calls
                .saturating_sub(before.payload_borrow_calls),
            copy_payload_into_calls: self
                .copy_payload_into_calls
                .saturating_sub(before.copy_payload_into_calls),
            copied_payload_bytes: self
                .copied_payload_bytes
                .saturating_sub(before.copied_payload_bytes),
            release_calls: self.release_calls.saturating_sub(before.release_calls),
        }
    }
}

/// Pass-through wrapper implementing [`up_core::Rx`] with `Cell`-backed counters
/// covering both `&mut self` and `&self` trait methods cleanly.
#[derive(Debug)]
pub struct CountingRx<R> {
    inner: R,
    prepare_rx_calls: std::cell::Cell<u32>,
    prepare_rx_held_calls: std::cell::Cell<u32>,
    prepare_rx_source_access_calls: std::cell::Cell<u32>,
    retire_rx_calls: std::cell::Cell<u32>,
    drain_profile_calls: std::cell::Cell<u32>,
    drain_mark_calls: std::cell::Cell<u32>,
    poll_calls: std::cell::Cell<u32>,
    poll_hits: std::cell::Cell<u32>,
    meta_calls: std::cell::Cell<u32>,
    metadata_bytes_calls: std::cell::Cell<u32>,
    lease_evidence_calls: std::cell::Cell<u32>,
    lease_evidence_held_calls: std::cell::Cell<u32>,
    lease_evidence_source_access_calls: std::cell::Cell<u32>,
    payload_borrow_calls: std::cell::Cell<u32>,
    copy_payload_into_calls: std::cell::Cell<u32>,
    copied_payload_bytes: std::cell::Cell<usize>,
    release_calls: std::cell::Cell<u32>,
}

impl<R> CountingRx<R> {
    /// Wraps `inner` with zeroed API counters covering all `Rx` trait methods.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            prepare_rx_calls: std::cell::Cell::new(0),
            prepare_rx_held_calls: std::cell::Cell::new(0),
            prepare_rx_source_access_calls: std::cell::Cell::new(0),
            retire_rx_calls: std::cell::Cell::new(0),
            drain_profile_calls: std::cell::Cell::new(0),
            drain_mark_calls: std::cell::Cell::new(0),
            poll_calls: std::cell::Cell::new(0),
            poll_hits: std::cell::Cell::new(0),
            meta_calls: std::cell::Cell::new(0),
            metadata_bytes_calls: std::cell::Cell::new(0),
            lease_evidence_calls: std::cell::Cell::new(0),
            lease_evidence_held_calls: std::cell::Cell::new(0),
            lease_evidence_source_access_calls: std::cell::Cell::new(0),
            payload_borrow_calls: std::cell::Cell::new(0),
            copy_payload_into_calls: std::cell::Cell::new(0),
            copied_payload_bytes: std::cell::Cell::new(0),
            release_calls: std::cell::Cell::new(0),
        }
    }

    /// Borrows the wrapped transport for setup/connection warmup or read-only
    /// readiness checks (never for data-plane bypass).
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns a snapshot of all observed API-level `Rx` counters.
    #[must_use]
    pub fn counters(&self) -> RxApiCounters {
        RxApiCounters {
            prepare_rx_calls: self.prepare_rx_calls.get(),
            prepare_rx_held_calls: self.prepare_rx_held_calls.get(),
            prepare_rx_source_access_calls: self.prepare_rx_source_access_calls.get(),
            retire_rx_calls: self.retire_rx_calls.get(),
            drain_profile_calls: self.drain_profile_calls.get(),
            drain_mark_calls: self.drain_mark_calls.get(),
            poll_calls: self.poll_calls.get(),
            poll_hits: self.poll_hits.get(),
            meta_calls: self.meta_calls.get(),
            metadata_bytes_calls: self.metadata_bytes_calls.get(),
            lease_evidence_calls: self.lease_evidence_calls.get(),
            lease_evidence_held_calls: self.lease_evidence_held_calls.get(),
            lease_evidence_source_access_calls: self.lease_evidence_source_access_calls.get(),
            payload_borrow_calls: self.payload_borrow_calls.get(),
            copy_payload_into_calls: self.copy_payload_into_calls.get(),
            copied_payload_bytes: self.copied_payload_bytes.get(),
            release_calls: self.release_calls.get(),
        }
    }
}

fn inc_u32(cell: &std::cell::Cell<u32>) {
    cell.set(cell.get().saturating_add(1));
}

impl<R: Rx> Rx for CountingRx<R> {
    fn prepare_rx(
        &mut self,
        spec: RouteSpec<'_>,
        setup: RouteSetup,
    ) -> Result<RouteHandle, UStatusCode> {
        let access_class = setup.loan_access_class();
        let handle = self.inner.prepare_rx(spec, setup)?;
        inc_u32(&self.prepare_rx_calls);
        match access_class {
            LoanAccessClass::Held => inc_u32(&self.prepare_rx_held_calls),
            LoanAccessClass::SourceAccess => inc_u32(&self.prepare_rx_source_access_calls),
        }
        Ok(handle)
    }

    fn retire_rx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
        self.inner.retire_rx(route)?;
        inc_u32(&self.retire_rx_calls);
        Ok(())
    }

    fn drain_profile(&self, route: RouteHandle) -> Result<DrainProfile, UStatusCode> {
        let profile = self.inner.drain_profile(route)?;
        inc_u32(&self.drain_profile_calls);
        Ok(profile)
    }

    fn drain_mark(&self) -> DrainMark {
        inc_u32(&self.drain_mark_calls);
        self.inner.drain_mark()
    }

    fn poll(
        &mut self,
        route: RouteHandle,
        mark: DrainMark,
    ) -> Result<Option<RxLease>, UStatusCode> {
        inc_u32(&self.poll_calls);
        let maybe_lease = self.inner.poll(route, mark)?;
        if maybe_lease.is_some() {
            inc_u32(&self.poll_hits);
        }
        Ok(maybe_lease)
    }

    fn meta(&self, lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
        let meta = self.inner.meta(lease)?;
        inc_u32(&self.meta_calls);
        Ok(meta)
    }

    fn metadata_bytes(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        let bytes = self.inner.metadata_bytes(lease)?;
        inc_u32(&self.metadata_bytes_calls);
        Ok(bytes)
    }

    fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
        let evidence = self.inner.lease_evidence(lease)?;
        inc_u32(&self.lease_evidence_calls);
        match evidence.access_class {
            LoanAccessClass::Held => inc_u32(&self.lease_evidence_held_calls),
            LoanAccessClass::SourceAccess => inc_u32(&self.lease_evidence_source_access_calls),
        }
        Ok(evidence)
    }

    fn payload(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        let slice = self.inner.payload(lease)?;
        inc_u32(&self.payload_borrow_calls);
        Ok(slice)
    }

    fn copy_payload_into(
        &self,
        lease: &RxLease,
        dst: &mut [u8],
    ) -> Result<Option<usize>, UStatusCode> {
        let copied = self.inner.copy_payload_into(lease, dst)?;
        inc_u32(&self.copy_payload_into_calls);
        if let Some(len) = copied {
            self.copied_payload_bytes
                .set(self.copied_payload_bytes.get().saturating_add(len));
        }
        Ok(copied)
    }

    fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
        let outcome = self.inner.release(lease)?;
        inc_u32(&self.release_calls);
        Ok(outcome)
    }
}

const fn normalize_refusal(code: UStatusCode) -> UStatusCode {
    if code.is_ok() {
        UStatusCode::UNAVAILABLE
    } else {
        code
    }
}

/// Fault-injection wrapper implementing [`up_core::Tx`] whose data-plane
/// `reserve` and `commit` calls refuse with `refusal` even while the wrapped
/// transport's inherent methods remain callable.
#[derive(Debug)]
pub struct RefusingTx<T> {
    inner: T,
    refusal: UStatusCode,
}

impl<T> RefusingTx<T> {
    /// Wraps `inner` so `Tx::reserve` and `Tx::commit` fail with `refusal`
    /// (normalizing `OK` fail-closed to `UNAVAILABLE`).
    #[must_use]
    pub const fn new(inner: T, refusal: UStatusCode) -> Self {
        Self {
            inner,
            refusal: normalize_refusal(refusal),
        }
    }

    /// Borrows the wrapped transport to verify inherent methods still work.
    #[must_use]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Returns the configured non-OK refusal status injected on `Tx` data-plane calls.
    pub const fn refusal(&self) -> UStatusCode {
        self.refusal
    }
}

impl<T: Tx> Tx for RefusingTx<T> {
    fn prepare_tx(
        &mut self,
        spec: RouteSpec<'_>,
        setup: RouteSetup,
    ) -> Result<RouteHandle, UStatusCode> {
        self.inner.prepare_tx(spec, setup)
    }

    fn retire_tx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
        self.inner.retire_tx(route)
    }

    fn reserve(
        &mut self,
        _route: RouteHandle,
        _meta: &FrameMetaRef<'_>,
        _encoded_meta: Option<&[u8]>,
    ) -> Result<TxReservation, UStatusCode> {
        Err(self.refusal)
    }

    fn slot_mut(&mut self, _reservation: &TxReservation) -> Result<&mut [u8], UStatusCode> {
        Err(self.refusal)
    }

    fn commit(
        &mut self,
        reservation: TxReservation,
        _written: Option<u32>,
    ) -> Result<(), LeaseError<TxReservation>> {
        Err(LeaseError::returned(self.refusal, reservation))
    }

    fn abort(&mut self, reservation: TxReservation) -> Result<(), LeaseError<TxReservation>> {
        self.inner.abort(reservation)
    }
}

/// Fault-injection wrapper implementing [`up_core::Rx`] whose `poll` call
/// refuses with `refusal` even while the wrapped transport's inherent methods
/// (such as `update_connections` and `has_samples`) remain callable.
#[derive(Debug)]
pub struct RefusingRx<R> {
    inner: R,
    refusal: UStatusCode,
}

impl<R> RefusingRx<R> {
    /// Wraps `inner` so `Rx::poll` fails with `refusal` (normalizing `OK`
    /// fail-closed to `UNAVAILABLE`).
    #[must_use]
    pub const fn new(inner: R, refusal: UStatusCode) -> Self {
        Self {
            inner,
            refusal: normalize_refusal(refusal),
        }
    }

    /// Borrows the wrapped transport to verify inherent methods still work.
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns the configured non-OK refusal status injected on `Rx::poll`.
    pub const fn refusal(&self) -> UStatusCode {
        self.refusal
    }
}

impl<R: Rx> Rx for RefusingRx<R> {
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
        _route: RouteHandle,
        _mark: DrainMark,
    ) -> Result<Option<RxLease>, UStatusCode> {
        Err(self.refusal)
    }

    fn meta(&self, _lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
        Err(self.refusal)
    }

    fn metadata_bytes(&self, _lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        Err(self.refusal)
    }

    fn lease_evidence(&self, _lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
        Err(self.refusal)
    }

    fn payload(&self, _lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        Err(self.refusal)
    }

    fn copy_payload_into(
        &self,
        _lease: &RxLease,
        _dst: &mut [u8],
    ) -> Result<Option<usize>, UStatusCode> {
        Err(self.refusal)
    }

    fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
        self.inner.release(lease)
    }
}

/// Fault-injection pass-through [`up_core::Rx`] wrapper that invokes a
/// deterministic hook strictly inside [`Rx::copy_payload_into`] on a
/// [`LoanAccessClass::SourceAccess`] lease before delegating the actual atomic
/// copy to `inner`.
///
/// Used by `M06` `MidCopySourceMutation` so the sender process mutates the live
/// `/dev/shm/*.data` source page right as `up_streamer_core::ForwardDriver`
/// executes `SourceAccess` `copy_payload_into`.
pub struct MutatingHookRx<R, F> {
    inner: R,
    on_source_access_copy: F,
    triggered: std::cell::Cell<bool>,
}

impl<R: std::fmt::Debug, F> std::fmt::Debug for MutatingHookRx<R, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutatingHookRx")
            .field("inner", &self.inner)
            .field("triggered", &self.triggered.get())
            .finish_non_exhaustive()
    }
}

impl<R, F> MutatingHookRx<R, F> {
    /// Wraps `inner` with a one-shot hook executed inside `Rx::copy_payload_into`.
    #[must_use]
    pub const fn new(inner: R, on_source_access_copy: F) -> Self {
        Self {
            inner,
            on_source_access_copy,
            triggered: std::cell::Cell::new(false),
        }
    }

    /// Borrows the wrapped transport for connection warmup (never data-plane bypass).
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns `true` once the `SourceAccess` copy hook has fired.
    #[must_use]
    pub fn triggered(&self) -> bool {
        self.triggered.get()
    }
}

impl<R: Rx, F: Fn() -> Result<(), UStatusCode>> Rx for MutatingHookRx<R, F> {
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

    fn metadata_bytes(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        self.inner.metadata_bytes(lease)
    }

    fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
        self.inner.lease_evidence(lease)
    }

    fn payload(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        self.inner.payload(lease)
    }

    fn copy_payload_into(
        &self,
        lease: &RxLease,
        dst: &mut [u8],
    ) -> Result<Option<usize>, UStatusCode> {
        let evidence = self.inner.lease_evidence(lease)?;
        if evidence.access_class != LoanAccessClass::SourceAccess {
            return Err(UStatusCode::FAILED_PRECONDITION);
        }
        if !self.triggered.replace(true) {
            (self.on_source_access_copy)()?;
        }
        self.inner.copy_payload_into(lease, dst)
    }

    fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
        self.inner.release(lease)
    }
}

/// Fault-injection pass-through [`up_core::Rx`] wrapper whose [`Rx::release`]
/// fails closed with `refusal` (returning `LeaseError::consumed`) after
/// relinquishing the underlying SHM sample so `/dev/shm` slots never leak on
/// disk while the caller observes a real release failure.
#[derive(Debug)]
pub struct WithholdingReleaseRx<R> {
    inner: R,
    refusal: UStatusCode,
    withheld_calls: u32,
}

impl<R> WithholdingReleaseRx<R> {
    /// Wraps `inner` so `Rx::release` returns `Err(LeaseError::consumed(refusal))`.
    #[must_use]
    pub const fn new(inner: R, refusal: UStatusCode) -> Self {
        Self {
            inner,
            refusal: normalize_refusal(refusal),
            withheld_calls: 0,
        }
    }

    /// Borrows the wrapped transport for connection warmup.
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Number of `Rx::release` calls intercepted and reported as withheld.
    #[must_use]
    pub const fn withheld_calls(&self) -> u32 {
        self.withheld_calls
    }
}

impl<R: Rx> Rx for WithholdingReleaseRx<R> {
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

    fn metadata_bytes(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        self.inner.metadata_bytes(lease)
    }

    fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
        self.inner.lease_evidence(lease)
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
        self.withheld_calls = self.withheld_calls.saturating_add(1);
        let _ = self.inner.release(lease);
        Err(LeaseError::consumed(self.refusal))
    }
}

/// Pass-through [`up_core::Rx`] wrapper measuring Rust `GlobalAlloc` calls
/// strictly inside each data-plane `Rx` method while armed (used on QM mixed-leg
/// streamer workers to measure SHM `Rx` allocations separately from QM `UMessage`
/// allocations).
#[derive(Debug)]
pub struct HotAllocRx<R> {
    inner: R,
    armed: std::cell::Cell<bool>,
    hot_alloc_calls: std::cell::Cell<usize>,
}

impl<R> HotAllocRx<R> {
    /// Wraps `inner` with hot-window allocation measurement initially disarmed.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            armed: std::cell::Cell::new(false),
            hot_alloc_calls: std::cell::Cell::new(0),
        }
    }

    /// Borrows the wrapped transport.
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Enables or disables per-call `GlobalAlloc` measurement around SHM `Rx` calls.
    pub fn set_armed(&self, armed: bool) {
        self.armed.set(armed);
    }

    /// Total `GlobalAlloc` calls observed inside armed SHM `Rx` calls.
    #[must_use]
    pub fn hot_alloc_calls(&self) -> usize {
        self.hot_alloc_calls.get()
    }

    fn measure<Out>(&self, f: impl FnOnce() -> Out) -> Out {
        if !self.armed.get() {
            return f();
        }
        let (out, counts) = measure_hot_alloc_window(f);
        self.hot_alloc_calls.set(
            self.hot_alloc_calls
                .get()
                .saturating_add(counts.alloc_calls),
        );
        out
    }
}

impl<R: Rx> Rx for HotAllocRx<R> {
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
        self.measure(|| self.inner.drain_profile(route))
    }

    fn drain_mark(&self) -> DrainMark {
        self.measure(|| self.inner.drain_mark())
    }

    fn poll(
        &mut self,
        route: RouteHandle,
        mark: DrainMark,
    ) -> Result<Option<RxLease>, UStatusCode> {
        if !self.armed.get() {
            return self.inner.poll(route, mark);
        }
        let (out, counts) = measure_hot_alloc_window(|| self.inner.poll(route, mark));
        self.hot_alloc_calls.set(
            self.hot_alloc_calls
                .get()
                .saturating_add(counts.alloc_calls),
        );
        out
    }

    fn meta(&self, lease: &RxLease) -> Result<FrameMetaRef<'_>, UStatusCode> {
        self.measure(|| self.inner.meta(lease))
    }

    fn metadata_bytes(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        self.measure(|| self.inner.metadata_bytes(lease))
    }

    fn lease_evidence(&self, lease: &RxLease) -> Result<LeaseEvidence, UStatusCode> {
        self.measure(|| self.inner.lease_evidence(lease))
    }

    fn payload(&self, lease: &RxLease) -> Result<Option<&[u8]>, UStatusCode> {
        self.measure(|| self.inner.payload(lease))
    }

    fn copy_payload_into(
        &self,
        lease: &RxLease,
        dst: &mut [u8],
    ) -> Result<Option<usize>, UStatusCode> {
        self.measure(|| self.inner.copy_payload_into(lease, dst))
    }

    fn release(&mut self, lease: RxLease) -> Result<ReleaseOutcome, LeaseError<RxLease>> {
        if !self.armed.get() {
            return self.inner.release(lease);
        }
        let (out, counts) = measure_hot_alloc_window(|| self.inner.release(lease));
        self.hot_alloc_calls.set(
            self.hot_alloc_calls
                .get()
                .saturating_add(counts.alloc_calls),
        );
        out
    }
}

/// Pass-through [`up_core::Tx`] wrapper measuring Rust `GlobalAlloc` calls
/// strictly inside each data-plane `Tx` method while armed (used on QM mixed-leg
/// streamer workers to measure SHM `Tx` allocations separately from QM metadata
/// encoding allocations).
#[derive(Debug)]
pub struct HotAllocTx<T> {
    inner: T,
    armed: bool,
    hot_alloc_calls: usize,
}

impl<T> HotAllocTx<T> {
    /// Wraps `inner` with hot-window allocation measurement initially disarmed.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            armed: false,
            hot_alloc_calls: 0,
        }
    }

    /// Borrows the wrapped transport.
    #[must_use]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Enables or disables per-call `GlobalAlloc` measurement around SHM `Tx` calls.
    pub fn set_armed(&mut self, armed: bool) {
        self.armed = armed;
    }

    /// Total `GlobalAlloc` calls observed inside armed SHM `Tx` calls.
    #[must_use]
    pub const fn hot_alloc_calls(&self) -> usize {
        self.hot_alloc_calls
    }
}

impl<T: Tx> Tx for HotAllocTx<T> {
    fn prepare_tx(
        &mut self,
        spec: RouteSpec<'_>,
        setup: RouteSetup,
    ) -> Result<RouteHandle, UStatusCode> {
        self.inner.prepare_tx(spec, setup)
    }

    fn retire_tx(&mut self, route: RouteHandle) -> Result<(), UStatusCode> {
        self.inner.retire_tx(route)
    }

    fn reserve(
        &mut self,
        route: RouteHandle,
        meta: &FrameMetaRef<'_>,
        encoded_meta: Option<&[u8]>,
    ) -> Result<TxReservation, UStatusCode> {
        if !self.armed {
            return self.inner.reserve(route, meta, encoded_meta);
        }
        let (out, counts) =
            measure_hot_alloc_window(|| self.inner.reserve(route, meta, encoded_meta));
        self.hot_alloc_calls = self.hot_alloc_calls.saturating_add(counts.alloc_calls);
        out
    }

    fn slot_mut(&mut self, reservation: &TxReservation) -> Result<&mut [u8], UStatusCode> {
        if !self.armed {
            return self.inner.slot_mut(reservation);
        }
        let (out, counts) = measure_hot_alloc_window(|| self.inner.slot_mut(reservation));
        self.hot_alloc_calls = self.hot_alloc_calls.saturating_add(counts.alloc_calls);
        out
    }

    fn commit(
        &mut self,
        reservation: TxReservation,
        written: Option<u32>,
    ) -> Result<(), LeaseError<TxReservation>> {
        if !self.armed {
            return self.inner.commit(reservation, written);
        }
        let (out, counts) = measure_hot_alloc_window(|| self.inner.commit(reservation, written));
        self.hot_alloc_calls = self.hot_alloc_calls.saturating_add(counts.alloc_calls);
        out
    }

    fn abort(&mut self, reservation: TxReservation) -> Result<(), LeaseError<TxReservation>> {
        if !self.armed {
            return self.inner.abort(reservation);
        }
        let (out, counts) = measure_hot_alloc_window(|| self.inner.abort(reservation));
        self.hot_alloc_calls = self.hot_alloc_calls.saturating_add(counts.alloc_calls);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use up_core::frame::{AdmissionPath, RouteDirection, TransportOrigin};
    use up_core::loopback::Loopback;
    use up_core::{
        AuthorityName, EncodingId, EntityId, TopicAddress, UMessage, UUID, UUri, WireFormatId,
    };

    fn test_topic() -> UUri {
        UUri::new(
            AuthorityName::from_utf8_bytes(b"veh.tck").expect("auth"),
            EntityId::from_parts(0x10AB, 1),
            1,
            0x8001,
        )
        .expect("topic")
    }

    #[test]
    fn counting_wrappers_track_api_passes_and_refusing_wrappers_fail_closed() {
        let topic = test_topic();
        let format = WireFormatId(2);
        let setup = RouteSetup::new(
            AdmissionPath::DirectTrustedSealed,
            RouteDirection::Bidirectional,
            1,
            64,
        )
        .expect("setup");
        let id = UUID::from_words(0x0190_e4c3_1a2b_7000, 0x8000_0000_0000_0001);
        let msg = UMessage::publish(id, TopicAddress::new(&topic).expect("topic addr"))
            .expect("publish msg")
            .with_payload(EncodingId(2), b"hello-trait");

        // 1. CountingTx + CountingRx over Loopback record exact API-level pass counts.
        let mut tx = CountingTx::new(Loopback::<2, 64, 0, 0>::new(TransportOrigin(10)));
        let route = tx
            .prepare_tx(RouteSpec::new(&topic, None, format), setup)
            .expect("prepare_tx");
        tx.send(route, &msg, format).expect("Tx::send");
        let tx_counts = tx.counters();
        assert_eq!(tx_counts.prepare_tx_calls, 1);
        assert_eq!(tx_counts.reserve_calls, 1);
        assert_eq!(tx_counts.slot_mut_calls, 1);
        assert_eq!(tx_counts.commit_calls, 1);
        assert_eq!(tx_counts.committed_payload_bytes, b"hello-trait".len());

        let mut rx = CountingRx::new(tx.inner);
        let mark = rx.drain_mark();
        let lease = rx.poll(route, mark).expect("poll").expect("lease");
        let ev = rx.lease_evidence(&lease).expect("lease_evidence");
        let bytes = rx.payload(&lease).expect("payload").expect("some payload");
        let ptr_obs = PointerIdentityObservation {
            borrowed_ptr_addr: bytes.as_ptr().addr(),
            evidence_payload_base: ev.payload_base,
            evidence_payload_align: ev.payload_align,
            evidence_extent: ev.extent,
            observed_len: bytes.len(),
            evidence_initialized_len: ev.initialized_len,
        };
        assert!(ptr_obs.matches_held_loan());
        assert_eq!(bytes, b"hello-trait");
        let _ = rx.release(lease).expect("release");
        let rx_counts = rx.counters();
        assert_eq!(rx_counts.poll_hits, 1);
        assert_eq!(rx_counts.lease_evidence_calls, 1);
        assert_eq!(rx_counts.lease_evidence_held_calls, 1);
        assert_eq!(rx_counts.lease_evidence_source_access_calls, 0);
        assert_eq!(rx_counts.payload_borrow_calls, 1);
        assert_eq!(rx_counts.copy_payload_into_calls, 0);
        assert_eq!(rx_counts.release_calls, 1);

        // 2. Planted pointer-identity mismatch, zero-length slice, invalid extent, and wrong wire extent fail.
        let mut broken_ptr = ptr_obs;
        broken_ptr.borrowed_ptr_addr = broken_ptr.borrowed_ptr_addr.wrapping_add(8);
        assert!(!broken_ptr.matches_held_loan());

        let invalid_extent_ptr = PointerIdentityObservation {
            evidence_extent: 0,
            ..ptr_obs
        };
        assert!(!invalid_extent_ptr.matches_held_loan());
        assert!(!invalid_extent_ptr.matches_held_loan_extent(b"hello-trait".len()));

        let invalid_align_ptr = PointerIdentityObservation {
            evidence_payload_align: 3,
            ..ptr_obs
        };
        assert!(!invalid_align_ptr.matches_held_loan());

        let zero_len_ptr = PointerIdentityObservation {
            borrowed_ptr_addr: ptr_obs.borrowed_ptr_addr,
            evidence_payload_base: ptr_obs.evidence_payload_base,
            evidence_payload_align: ptr_obs.evidence_payload_align,
            evidence_extent: ptr_obs.evidence_extent,
            observed_len: 0,
            evidence_initialized_len: 0,
        };
        assert!(!zero_len_ptr.matches_held_loan());
        assert!(!zero_len_ptr.matches_held_loan_extent(b"hello-trait".len()));
        assert!(ptr_obs.matches_held_loan_extent(b"hello-trait".len()));
        assert!(!ptr_obs.matches_held_loan_extent(b"hello-trait".len() + 1));

        // 3. RefusingTx wrapped in CountingTx records reserve attempt, refusal count, and exact op/status.
        let mut refusing_tx = CountingTx::new(RefusingTx::new(
            Loopback::<2, 64, 0, 0>::new(TransportOrigin(11)),
            UStatusCode::UNAVAILABLE,
        ));
        let r_tx = refusing_tx
            .prepare_tx(RouteSpec::new(&topic, None, format), setup)
            .expect("prepare_tx");
        assert!(refusing_tx.send(r_tx, &msg, format).is_err());
        let refused_counts = refusing_tx.counters();
        assert_eq!(refused_counts.reserve_attempts, 1);
        assert_eq!(refused_counts.reserve_calls, 0);
        assert_eq!(refused_counts.reserve_refusals, 1);
        assert_eq!(refused_counts.slot_mut_calls, 0);
        assert_eq!(refused_counts.commit_calls, 0);
        assert_eq!(
            refusing_tx.last_refused(),
            Some((TraitOp::Reserve, UStatusCode::UNAVAILABLE))
        );

        let mut refusing_rx = RefusingRx::new(
            Loopback::<2, 64, 0, 0>::new(TransportOrigin(12)),
            UStatusCode::UNAVAILABLE,
        );
        let r_rx = refusing_rx
            .prepare_rx(RouteSpec::new(&topic, None, format), setup)
            .expect("prepare_rx");
        let m = refusing_rx.drain_mark();
        assert_eq!(refusing_rx.poll(r_rx, m), Err(UStatusCode::UNAVAILABLE));

        // 4. CountingTx distinguishes foreign-token refusals from consumed failures without inflating commit/abort counts.
        let mut tx_a = CountingTx::new(Loopback::<2, 64, 0, 0>::new(TransportOrigin(21)));
        let mut tx_b = CountingTx::new(Loopback::<2, 64, 0, 0>::new(TransportOrigin(22)));
        let route_a = tx_a
            .prepare_tx(RouteSpec::new(&topic, None, format), setup)
            .expect("prepare_tx a");
        let _route_b = tx_b
            .prepare_tx(RouteSpec::new(&topic, None, format), setup)
            .expect("prepare_tx b");
        let attrs = msg.attributes().expect("attributes");
        let meta = FrameMetaRef::for_len(attrs, Some(11), format).expect("meta");
        let res_a = tx_a.reserve(route_a, &meta, None).expect("reserve a");
        let err_foreign = tx_b
            .commit(res_a, Some(11))
            .expect_err("foreign commit must fail");
        let recovered = err_foreign
            .into_token()
            .expect("foreign token must be returned");
        assert_eq!(tx_b.counters().commit_calls, 0);
        assert_eq!(tx_b.counters().commit_refusals, 1);
        assert_eq!(tx_b.counters().foreign_token_refusals, 1);
        assert_eq!(tx_b.counters().commit_consumed_failures, 0);
        tx_a.abort(recovered)
            .expect("abort recovered token at owner");
        assert_eq!(tx_a.counters().reserve_calls, 1);
        assert_eq!(tx_a.counters().commit_calls, 0);
        assert_eq!(tx_a.counters().abort_calls, 1);
    }
}
