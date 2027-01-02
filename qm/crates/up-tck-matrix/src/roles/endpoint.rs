// SPDX-License-Identifier: Apache-2.0

//! Safety-domain endpoint role executors (`safety-sender`, `safety-receiver`)
//! wired strictly through generic `up_core::Tx` and `up_core::Rx` traits,
//! instrumented with `CountingSystemAlloc`, pass-through `CountingTx` /
//! `CountingRx` API counters, `Held` pointer-identity checks, 1-slot SHM
//! codec-abort scrub verification, and `TraitPathRefusal` fault injection.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use up_core::frame::{AdmissionPath, TransportOrigin};
use up_core::time::EpochMs;
use up_core::{EncodingId, FrameMeta, Rx, Tx, UStatusCode, UUID};
use up_wire_e2e::{DataId, ReplayWindow};
use up_wire_protobuf_core::PROTOBUF_WIRE_FORMAT_ID;

use crate::instrumentation::{
    CountingRx, CountingTx, PointerIdentityObservation, RefusingRx, RxApiCounters, TxApiCounters,
    measure_cold_alloc_window, verify_counting_allocator_installed,
};
use crate::model::{ObservedReplayRefusal, ReplayWindowSnapshot, TraitOp, TraitRefusalOutcome};
use crate::process_harness::{
    encode_hex, is_worker_cancelled, wait_for_ready_or_cancel, write_ready_file_atomic,
};
use crate::roles::emit_worker_report;
use crate::transports::iceoryx2::{
    AbortSlotRequest, abort_canary_payload_len, aligned_shm_config, default_shm_config,
    drain_unexpected_over_rx, flip_byte_in_shm_file, locate_committed_frame_in_mapped_shm,
    open_m03_publisher, open_m03_subscriber, prepare_publish_rx_route,
    prepare_publish_rx_route_with_path, prepare_publish_tx_route,
    prepare_publish_tx_route_with_align, publish_over_tx_hot, read_aborted_slot_over_tx,
    read_bytes_from_shm_file, receive_over_rx_hot, receive_over_rx_in_place_hot,
    single_slot_shm_config,
};
use crate::wires::e2e::{
    ProtectedAdmissionError, ProtectedRouteConfig, SealStatusRequest, SealStatusWithStampRequest,
    admit_protected_publish_frame_at, admit_protected_publish_frame_with_replay_at,
    derive_publish_data_id, e2e_incarnation_for_nonce, e2e_stamp_for_nonce,
    e2e_stamp_for_nonce_and_counter, seal_protected_status_frame,
    seal_protected_status_frame_with_stamp, topic_payload_flip_offset,
};
use crate::wires::native::{
    NATIVE_COVERED_FLIP_WIRE_OFFSET, NATIVE_PROTECTED_OUTER_LEN, NATIVE_TRUNCATED_PLAIN_LEN,
    NATIVE_VALUE_ALIGN, NativeAdmissionError, admit_native_plain_in_place,
    admit_native_protected_in_place, build_native_plain_wire, build_native_protected_wire,
    build_native_value_bytes, seal_native_protected_frame,
};
use crate::wires::protobuf::{
    PlainAdmissionError, PlainRouteExpectation, TopicFields, admit_plain_publish_frame_at,
    build_publish_attributes, current_epoch_ms, encode_attributes_wire, encode_plain_status_wire,
    fresh_uuid_v7, trigger_undersized_attributes_codec_error,
};

/// Post-restart action executed by `safety-sender` in `SenderMode::E2eRestart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestartSenderAction {
    /// Send a fresh valid post-restart E2E frame (`counter = 2`, fresh `uuid2`).
    Valid { second_nonce: u64 },
    /// Re-publish pre-restart Frame 1 verbatim (`counter = 1`, `uuid1`), wait for
    /// `wait_fault_judged`, then send a valid follow-up (`counter = 2`, `uuid3`).
    ReplayThenFollowup {
        followup_nonce: u64,
        wait_fault_judged: String,
        sent_followup_file: String,
    },
    /// Send a validly sealed frame under `wrong_data_id` (`counter = 2`, `uuid2`),
    /// wait for `wait_fault_judged`, then send a valid follow-up (`counter = 2`, `uuid3`).
    WrongDataIdThenFollowup {
        wrong_data_id: u32,
        wrong_payload_nonce: u64,
        followup_nonce: u64,
        wait_fault_judged: String,
        sent_followup_file: String,
    },
}

/// Configuration payload for `SenderMode::E2eRestart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2eRestartSenderConfig {
    pub first_uuid_msb: u64,
    pub first_uuid_lsb: u64,
    pub wait_qm_reaped: String,
    pub detached_file: String,
    pub wait_gen2_ready: String,
    pub gen2_sender_ready_file: String,
    pub wait_gen2_connected: String,
    pub gen2_sent_file: String,
    pub action: RestartSenderAction,
}

/// Operating mode and mode-specific parameters for `safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SenderMode {
    /// Unprotected plain Protobuf frame exchange over `up_core::Tx`.
    Plain { uuid_msb: u64, uuid_lsb: u64 },
    /// E2E Profile 1 protected Protobuf frame exchange over `up_core::Tx`, with optional 1-bit flip.
    E2e {
        uuid_msb: u64,
        uuid_lsb: u64,
        inject_bitflip: bool,
    },
    /// E2E Profile 1 protected Protobuf frame carrying an unknown Protobuf field
    /// appended to raw `encoded_meta` bytes (`M08` `UnknownMetadata`).
    E2eUnknownMetadata { uuid_msb: u64, uuid_lsb: u64 },
    /// Two sequential E2E Profile 1 protected Protobuf frames (`M08` cancel recovery).
    E2eSequence {
        first_uuid_msb: u64,
        first_uuid_lsb: u64,
        second_uuid_msb: u64,
        second_uuid_lsb: u64,
        second_nonce: u64,
        wait_send_second: String,
        sent_second_file: String,
    },
    /// Persistent safety sender operating across a QM worker restart (`M09`).
    E2eRestart(Box<E2eRestartSenderConfig>),
    /// Single-slot SHM codec-abort scrub verification over `up_core::Tx::abort`.
    Abort { abort_done_file: String },
    /// Agreed-layout Native Plain (`M01`) frame exchange over aligned `iceoryx2` `Tx`.
    NativePlain {
        uuid_msb: u64,
        uuid_lsb: u64,
        truncate_extent: bool,
    },
    /// Agreed-layout Native + E2E Profile 1 multi-span (`M02`, `M06`) frame exchange
    /// over aligned `iceoryx2` `Tx`, supporting padding mutation, covered-span bit-flip,
    /// deterministic duplicate replay, and cross-process `/dev/shm` mid-copy mutation.
    NativeE2e {
        uuid_msb: u64,
        uuid_lsb: u64,
        mutate_padding_after_seal: bool,
        flip_covered_span: bool,
        #[serde(default)]
        replay_ack_file: Option<String>,
        #[serde(default)]
        replay_sent2_file: Option<String>,
        #[serde(default)]
        mutate_mid_copy_trigger_file: Option<String>,
        #[serde(default)]
        mutate_mid_copy_done_file: Option<String>,
    },
}

/// Typed invocation spec for `--internal-scenario-worker safety-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySenderSpec {
    /// Mode-specific sender parameters.
    pub mode: SenderMode,
    /// Distinct non-zero `TransportOrigin` for the sender port.
    pub origin: u32,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Receiver ready file waited on before opening publisher and warming connections.
    pub wait_ready: String,
    /// Sender ready file written after publisher connection warmup.
    pub sender_ready_file: String,
    /// Connected file waited on before entering the steady-state hot window.
    pub wait_connected: String,
    /// Sent marker file written after committing the frame in the hot window.
    pub sent_file: String,
    /// Done file waited on before releasing the publisher.
    pub wait_done: String,
    /// Optional cooperative cancellation sentinel file written on peer failure.
    #[serde(default)]
    pub cancel_file: Option<String>,
    /// Per-run 64-bit nonce.
    pub nonce: u64,
    /// Publish source topic fields.
    pub source: TopicFields,
    /// Wire encoding ID written into `UAttributes`.
    pub encoding_id: u16,
    /// Message TTL in milliseconds.
    pub ttl_ms: u32,
    /// Prefix used to build the fresh Protobuf `OwnedStatus` payload.
    pub status_prefix: String,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Per-phase report emitted by `safety-sender` in `SenderMode::E2eRestart`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartSenderReport {
    /// Per-frame `Tx` counters for pre-restart Frame 1.
    pub phase1_tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured during pre-restart Frame 1 hot send.
    pub phase1_hot_alloc_calls: usize,
    /// Hex-encoded outer `UAttributes` metadata bytes of pre-restart Frame 1.
    pub phase1_meta_hex: String,
    /// Hex-encoded SHM payload bytes of pre-restart Frame 1.
    pub phase1_egress_hex: String,
    /// Per-frame `Tx` counters for post-restart Frame 2 (or Frame 2a on faults).
    pub phase2_tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured during post-restart Frame 2 hot send.
    pub phase2_hot_alloc_calls: usize,
    /// Hex-encoded outer `UAttributes` metadata bytes of post-restart Frame 2 (or 2a).
    pub phase2_meta_hex: String,
    /// Hex-encoded SHM payload bytes of post-restart Frame 2 (or 2a).
    pub phase2_egress_hex: String,
    /// Hex-encoded outer `UAttributes` metadata bytes of follow-up Frame 2b (fault modes).
    #[serde(default)]
    pub followup_meta_hex: Option<String>,
    /// Hex-encoded SHM payload bytes of follow-up Frame 2b (fault modes).
    #[serde(default)]
    pub followup_egress_hex: Option<String>,
    /// Per-frame `Tx` counters for follow-up Frame 2b (fault modes).
    #[serde(default)]
    pub followup_tx_counters: Option<TxApiCounters>,
    /// Rust `GlobalAlloc` calls measured during follow-up Frame 2b hot send (fault modes).
    #[serde(default)]
    pub followup_hot_alloc_calls: Option<usize>,
    /// E2E `DataId` sealed into Frame 2 (or 2a).
    pub phase2_data_id: u32,
}

/// Structured stdout report emitted by `safety-sender`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetySenderReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured `TransportOrigin` raw value.
    pub origin: u32,
    /// Frames committed via `up_core::Tx` (`1` on success).
    pub committed: u32,
    /// Wire encoding ID sent.
    pub encoding: u16,
    /// Derived E2E `DataId` when in `e2e` mode.
    pub data_id: Option<u32>,
    /// Hex-encoded outer `UAttributes` metadata bytes sent.
    pub meta_hex: String,
    /// Hex-encoded SHM payload bytes sent.
    pub egress_hex: String,
    /// API-level `up_core::Tx` wrapper counters.
    pub tx_counters: TxApiCounters,
    /// Rust `GlobalAlloc` calls measured inside the connected `Tx` hot window.
    pub hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Sender counter before codec abort (`abort` mode).
    pub counter_before: Option<u64>,
    /// Sender counter after codec abort (`abort` mode).
    pub counter_after: Option<u64>,
    /// Immediate `/dev/shm` slot readback bytes (`abort` mode).
    pub readback_hex: Option<String>,
    /// Hex-encoded outer `UAttributes` metadata bytes of frame 1 (`e2e_sequence` mode).
    #[serde(default)]
    pub first_meta_hex: Option<String>,
    /// Hex-encoded SHM payload bytes of frame 1 (`e2e_sequence` mode).
    #[serde(default)]
    pub first_egress_hex: Option<String>,
    /// Hex-encoded post-mutation `/dev/shm` source wire frame read back
    /// immediately after `MidCopySourceMutation` (`M06`).
    #[serde(default)]
    pub post_mutation_egress_hex: Option<String>,
    /// Per-phase report emitted by `SenderMode::E2eRestart` (`M09`).
    #[serde(default)]
    pub restart: Option<RestartSenderReport>,
}

/// Post-restart action executed by `safety-receiver` in `ReceiverMode::E2eRestart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestartReceiverAction {
    /// Admit a fresh post-restart valid frame (`counter = 2`, `uuid2`) on the persistent `ReplayWindow`.
    Valid,
    /// Judge a replayed Frame 1 (`counter = 1`, `uuid1`) on the persistent `ReplayWindow`,
    /// write `fault_judged_file`, wait `wait_followup_forwarded`, then admit valid follow-up (`counter = 2`, `uuid3`).
    ExpectReplayThenFollowup {
        fault_judged_file: String,
        wait_followup_forwarded: String,
    },
    /// Judge a wrong-Data-ID frame (`counter = 2`, `uuid2`) on the persistent `ReplayWindow`,
    /// write `fault_judged_file`, wait `wait_followup_forwarded`, then admit valid follow-up (`counter = 2`, `uuid3`).
    ExpectWrongDataIdThenFollowup {
        fault_judged_file: String,
        wait_followup_forwarded: String,
    },
}

/// Configuration payload for `ReceiverMode::E2eRestart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2eRestartReceiverConfig {
    pub nonce: u64,
    pub first_uuid_msb: u64,
    pub first_uuid_lsb: u64,
    pub declared: TopicFields,
    pub expected_encoding: u16,
    pub declared_data_id: Option<u32>,
    pub phase1_done_file: String,
    pub wait_qm_reaped: String,
    pub detached_file: String,
    pub wait_gen2_egress_ready: String,
    pub gen2_connected_file: String,
    pub wait_gen2_forwarded: String,
    pub action: RestartReceiverAction,
}

/// Operating mode and mode-specific parameters for `safety-receiver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReceiverMode {
    /// Unprotected plain Protobuf frame reception over `up_core::Rx`.
    Plain {
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
    },
    /// E2E Profile 1 protected frame admission bound to an independent route over `up_core::Rx`.
    E2e {
        nonce: u64,
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
        declared_data_id: Option<u32>,
        expect_bitflip: bool,
    },
    /// E2E Profile 1 zero-delivery drain check (used by `M08` zero-delivery faults).
    E2eDrainZero { declared: TopicFields },
    /// Two-frame E2E Profile 1 sequence verifier (`M08` cancel before/after exposure).
    E2eSequence {
        first_nonce: u64,
        first_uuid_msb: u64,
        first_uuid_lsb: u64,
        second_nonce: u64,
        second_uuid_msb: u64,
        second_uuid_lsb: u64,
        declared: TopicFields,
        expected_encoding: u16,
        declared_data_id: Option<u32>,
        expect_first_frame: bool,
    },
    /// Persistent safety receiver maintaining one `ReplayWindow` across a QM worker restart (`M09`).
    E2eRestart(Box<E2eRestartReceiverConfig>),
    /// Single-slot SHM codec-abort zero-delivery verification over `up_core::Rx`.
    Abort {
        declared: TopicFields,
        abort_done_file: String,
    },
    /// `TraitPathRefusal` break-test: wraps the live `Iceoryx2ShmSubscriber` in
    /// `RefusingRx` after confirming inherent readiness (`update_connections`
    /// and `has_samples == true`), then invokes the generic `Rx` receive path.
    TraitRefusal { declared: TopicFields },
    /// In-place zero-copy Native Plain (`M01`) reception over aligned `Held` `Rx`.
    NativePlain {
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        expect_extent_mismatch: bool,
        expect_expired_ttl: bool,
    },
    /// `M01` `TraitPathRefusal` break-test over aligned `Held` `Rx` + `NativeWire`.
    NativePlainTraitRefusal { declared: TopicFields },
    /// In-place zero-copy Native + E2E Profile 1 multi-span (`M02`, `M06`) reception
    /// over aligned `Held` `Rx` + `ProtectedLease` + `ReplayWindow`.
    NativeE2e {
        nonce: u64,
        uuid_msb: u64,
        uuid_lsb: u64,
        declared: TopicFields,
        declared_data_id: Option<u32>,
        expect_bitflip: bool,
        #[serde(default)]
        replay_ack_file: Option<String>,
        #[serde(default)]
        replay_wait_sent2_file: Option<String>,
    },
    /// Aligned `Held` zero-delivery drain check (used by `M06` refusal paths).
    NativeE2eDrainZero { declared: TopicFields },
}

/// Typed invocation spec for `--internal-scenario-worker safety-receiver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyReceiverSpec {
    /// Mode-specific receiver parameters.
    pub mode: ReceiverMode,
    /// Distinct non-zero `TransportOrigin` for the receiver port.
    pub origin: u32,
    /// Isolated `iceoryx2` SHM root directory path.
    pub root: String,
    /// Target SHM service name.
    pub service: String,
    /// Ready file published once the SHM subscriber is open.
    pub ready_file: String,
    /// Sender ready file waited on before calling subscriber `update_connections`.
    pub wait_sender_ready: String,
    /// Connected file published after subscriber connection warmup completes.
    pub connected_file: String,
    /// Sent marker file waited on before entering the connected `Rx` hot window.
    pub wait_sent: String,
    /// Done file published on completion or error.
    pub done_file: String,
    /// Optional cooperative cancellation sentinel file written on peer failure.
    #[serde(default)]
    pub cancel_file: Option<String>,
    /// Worker timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Per-phase report emitted by `safety-receiver` in `ReceiverMode::E2eRestart`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartReceiverReport {
    /// Per-frame `Rx` counters for pre-restart Frame 1.
    pub phase1_rx_counters: RxApiCounters,
    /// Rust `GlobalAlloc` calls measured during pre-restart Frame 1 hot receive.
    pub phase1_hot_alloc_calls: usize,
    /// Observed `Held` pointer identity for pre-restart Frame 1.
    pub phase1_held_pointer_identity: Option<PointerIdentityObservation>,
    /// Hex-encoded outer `UAttributes` metadata bytes observed for Frame 1.
    pub phase1_meta_hex: String,
    /// Hex-encoded SHM wire payload bytes observed for Frame 1.
    pub phase1_ingress_hex: String,
    /// Hex-encoded admitted inner Protobuf payload bytes for Frame 1.
    pub phase1_inner_hex: String,
    /// Admitted encoding ID for Frame 1.
    pub phase1_encoding: Option<u16>,
    /// Admitted E2E `DataId` for Frame 1.
    pub phase1_data_id: Option<u32>,
    /// Wall-clock timestamp (ms) when the persistent safety receiver judged Frame 1.
    pub phase1_judged_at_ms: u64,
    /// Persistent `ReplayWindow::floor()` after pre-restart Frame 1 admission.
    pub pre_restart_window_floor: u64,
    /// Persistent `ReplayWindow::high()` after pre-restart Frame 1 admission.
    pub pre_restart_window_high: u64,
    /// Persistent `ReplayWindow::seen_mask()` after pre-restart Frame 1 admission.
    pub pre_restart_window_bitmap: u64,
    /// Persistent `ReplayWindow::floor()` immediately before judging post-restart Frame 2 (or 2a).
    pub pre_judgment_window_floor: u64,
    /// Persistent `ReplayWindow::high()` immediately before judging post-restart Frame 2 (or 2a).
    pub pre_judgment_window_high: u64,
    /// Persistent `ReplayWindow::seen_mask()` immediately before judging post-restart Frame 2 (or 2a).
    pub pre_judgment_window_bitmap: u64,
    /// Per-frame `Rx` counters for post-restart Frame 2 (or Frame 2a on faults).
    pub phase2_rx_counters: RxApiCounters,
    /// Rust `GlobalAlloc` calls measured during post-restart Frame 2 (or 2a) hot receive.
    pub phase2_hot_alloc_calls: usize,
    /// Observed `Held` pointer identity for post-restart Frame 2 (or 2a).
    pub phase2_held_pointer_identity: Option<PointerIdentityObservation>,
    /// Accepted delivery count for post-restart Frame 2 (or 2a).
    pub phase2_delivered: u32,
    /// Refusal tag for post-restart Frame 2 (or 2a).
    pub phase2_refusal: String,
    /// Exact `ReplayRefusal` variant observed for Frame 2a when replay was refused.
    #[serde(default)]
    pub phase2_replay_refusal: Option<ObservedReplayRefusal>,
    /// Hex-encoded outer `UAttributes` metadata bytes observed for post-restart Frame 2 (or 2a).
    pub phase2_meta_hex: String,
    /// Hex-encoded SHM wire payload bytes observed for post-restart Frame 2 (or 2a).
    pub phase2_ingress_hex: String,
    /// Hex-encoded admitted inner Protobuf payload bytes for post-restart Frame 2.
    pub phase2_inner_hex: String,
    /// Admitted encoding ID for post-restart Frame 2, if accepted.
    pub phase2_encoding: Option<u16>,
    /// Admitted E2E `DataId` for post-restart Frame 2, if accepted.
    pub phase2_data_id: Option<u32>,
    /// Wall-clock timestamp (ms) when the persistent safety receiver judged Frame 2 (or 2a).
    pub phase2_judged_at_ms: u64,
    /// Persistent `ReplayWindow::floor()` immediately after judging post-restart Frame 2 (or 2a).
    pub post_restart_window_floor: u64,
    /// Persistent `ReplayWindow::high()` immediately after judging post-restart Frame 2 (or 2a).
    pub post_restart_window_high: u64,
    /// Persistent `ReplayWindow::seen_mask()` immediately after judging post-restart Frame 2 (or 2a).
    pub post_restart_window_bitmap: u64,
    /// Whether a subsequent valid follow-up frame (Frame 2b) was cleanly admitted on the persistent window.
    pub followup_valid_admitted: bool,
    /// Per-frame `Rx` counters for follow-up Frame 2b (fault modes).
    #[serde(default)]
    pub followup_rx_counters: Option<RxApiCounters>,
    /// Rust `GlobalAlloc` calls measured during follow-up Frame 2b hot receive (fault modes).
    #[serde(default)]
    pub followup_hot_alloc_calls: Option<usize>,
    /// Observed `Held` pointer identity for follow-up Frame 2b (fault modes).
    #[serde(default)]
    pub followup_held_pointer_identity: Option<PointerIdentityObservation>,
    /// Hex-encoded outer `UAttributes` metadata bytes observed for follow-up Frame 2b.
    #[serde(default)]
    pub followup_meta_hex: Option<String>,
    /// Hex-encoded SHM wire payload bytes observed for follow-up Frame 2b.
    #[serde(default)]
    pub followup_ingress_hex: Option<String>,
    /// Admitted encoding ID for follow-up Frame 2b, if accepted.
    #[serde(default)]
    pub followup_encoding: Option<u16>,
    /// Admitted E2E `DataId` for follow-up Frame 2b, if accepted.
    #[serde(default)]
    pub followup_data_id: Option<u32>,
    /// Wall-clock timestamp (ms) when the persistent safety receiver judged follow-up Frame 2b.
    #[serde(default)]
    pub followup_judged_at_ms: Option<u64>,
    /// Persistent `ReplayWindow::floor()` after admitting valid follow-up Frame 2b.
    pub followup_after_window_floor: u64,
    /// Persistent `ReplayWindow::high()` after admitting valid follow-up Frame 2b.
    pub followup_after_high_water: u64,
    /// Persistent `ReplayWindow::seen_mask()` after admitting valid follow-up Frame 2b.
    pub followup_after_window_bitmap: u64,
    /// Hex-encoded admitted inner Protobuf payload bytes for follow-up Frame 2b.
    #[serde(default)]
    pub followup_inner_hex: Option<String>,
}

/// Structured stdout report emitted by `safety-receiver`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyReceiverReport {
    /// Child OS process ID.
    pub pid: u32,
    /// Configured `TransportOrigin` raw value.
    pub origin: u32,
    /// Accepted delivery count (`1` on success, `0` on refusal).
    pub delivered: u32,
    /// Refusal tag (`"none"`, `"invalid_e2e_integrity"`, `"trait_path_refused"`, etc.).
    pub refusal: String,
    /// Admitted encoding ID, if accepted.
    pub encoding: Option<u16>,
    /// Admitted E2E `DataId`, if accepted.
    pub data_id: Option<u32>,
    /// Hex-encoded outer `UAttributes` metadata bytes observed.
    pub meta_hex: String,
    /// Hex-encoded SHM payload bytes observed.
    pub ingress_hex: String,
    /// Hex-encoded inner Protobuf payload bytes observed.
    pub inner_hex: String,
    /// API-level `up_core::Rx` wrapper counters.
    pub rx_counters: RxApiCounters,
    /// Rust `GlobalAlloc` calls measured inside the connected `Rx` hot window.
    pub hot_alloc_calls: usize,
    /// Rust `GlobalAlloc` calls measured during cold connection warmup.
    pub cold_alloc_calls: usize,
    /// Observed `Held` pointer identity (`Rx::payload` vs `Rx::lease_evidence`).
    pub held_pointer_identity: Option<PointerIdentityObservation>,
    /// Unexpected post-abort delivery count (`abort` mode).
    pub unexpected_deliveries: u32,
    /// Unexpected post-abort egress bytes (`abort` mode).
    pub unexpected_egress_bytes: usize,
    /// Count of successful inherent readiness checks (`trait_refusal` mode).
    pub inherent_ready_probes: u32,
    /// Exact `up_core::Rx` trait operation that failed (`trait_refusal` mode).
    pub refused_op: Option<TraitOp>,
    /// Typed refusal outcome observed on the generic `Rx` hot path (`trait_refusal` mode).
    pub refused_outcome: Option<TraitRefusalOutcome>,
    /// Configured non-OK raw `UStatusCode` injected on `Rx::poll` (`trait_refusal` mode).
    pub expected_refusal_status_code: i32,
    /// Raw non-OK `UStatusCode` returned by the refusing trait call (`trait_refusal` mode).
    pub refused_status_code: i32,
    /// Observed loan alignment from `LeaseEvidence` on native routes (`M01`, `M02`, `M06`).
    #[serde(default)]
    pub payload_align: Option<u32>,
    /// Observed loan storage generation from `LeaseEvidence` on native routes.
    #[serde(default)]
    pub lease_generation: Option<u64>,
    /// Verified Profile 1 span count from `ProtectedLease` (`M02`, `M06`).
    #[serde(default)]
    pub verified_span_count: Option<usize>,
    /// Before/after replay-window snapshot on `Replay` fault checks (`M02`).
    #[serde(default)]
    pub replay_window: Option<ReplayWindowSnapshot>,
    /// Observed count of frame 1 deliveries on two-frame cancel-recovery checks (`M08`).
    #[serde(default)]
    pub first_frame_observations: u32,
    /// Hex-encoded inner Protobuf payload bytes of frame 1 on two-frame cancel-recovery checks (`M08`).
    #[serde(default)]
    pub first_inner_hex: Option<String>,
    /// Hex-encoded outer `UAttributes` metadata bytes of frame 1 on two-frame cancel-recovery checks (`M08`).
    #[serde(default)]
    pub first_meta_hex: Option<String>,
    /// Hex-encoded SHM wire payload bytes of frame 1 on two-frame cancel-recovery checks (`M08`).
    #[serde(default)]
    pub first_ingress_hex: Option<String>,
    /// Per-phase report emitted by `ReceiverMode::E2eRestart` (`M09`).
    #[serde(default)]
    pub restart: Option<RestartReceiverReport>,
}

fn parse_u64_key(text: &str, key: &str) -> Result<u64, String> {
    let prefix = format!("{key}=");
    let raw = text
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(str::trim)
        .ok_or_else(|| format!("missing '{key}=' in restart barrier file"))?;
    raw.parse::<u64>()
        .map_err(|err| format!("invalid u64 for '{key}' ('{raw}'): {err}"))
}

fn parse_uuid_from_barrier(text: &str, prefix: &str) -> Result<UUID, String> {
    let msb = parse_u64_key(text, &format!("{prefix}_msb"))?;
    let lsb = parse_u64_key(text, &format!("{prefix}_lsb"))?;
    Ok(UUID::from_words(msb, lsb))
}

struct DoneFileGuard<'a> {
    path: &'a Path,
    pid: u32,
    written: bool,
}

impl<'a> DoneFileGuard<'a> {
    const fn new(path: &'a Path, pid: u32) -> Self {
        Self {
            path,
            pid,
            written: false,
        }
    }

    fn finish(mut self) -> Result<(), String> {
        self.written = true;
        write_ready_file_atomic(self.path, &format!("pid={}\n", self.pid))
    }
}

impl Drop for DoneFileGuard<'_> {
    fn drop(&mut self) {
        if !self.written {
            let _ = write_ready_file_atomic(self.path, &format!("pid={}\n", self.pid));
        }
    }
}

pub(crate) fn run_safety_sender(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: SafetySenderSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid sender spec: {err}"))?;
    if spec.origin == 0 {
        return Err("safety-sender requires non-zero TransportOrigin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let cancel = spec.cancel_file.as_deref().map(Path::new);
    let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_ready), cancel, timeout)?;
    let pid = std::process::id();
    let topic = spec.source.to_uri()?;
    let encoding = EncodingId(spec.encoding_id);

    match &spec.mode {
        SenderMode::Plain { uuid_msb, uuid_lsb } => {
            let attrs = build_publish_attributes(
                UUID::from_words(*uuid_msb, *uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let meta = encode_attributes_wire(&attrs)?;
            let payload = encode_plain_status_wire(&spec.status_prefix, spec.nonce)?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(plain) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &meta,
                &payload,
                None,
                1,
                cancel,
                timeout,
            )
        }
        SenderMode::E2e {
            uuid_msb,
            uuid_lsb,
            inject_bitflip,
        } => {
            let mut sealed = seal_protected_status_frame(
                &SealStatusRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: UUID::from_words(*uuid_msb, *uuid_lsb),
                    nonce: spec.nonce,
                    status_prefix: &spec.status_prefix,
                },
                "safety-sender-e2e",
            )?;
            if *inject_bitflip {
                let target = sealed
                    .framed_payload
                    .get_mut(topic_payload_flip_offset())
                    .ok_or("bitflip offset out of bounds")?;
                *target ^= 0x01;
            }
            let attrs = build_publish_attributes(
                UUID::from_words(*uuid_msb, *uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&sealed.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(e2e) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &sealed.meta_bytes,
                &sealed.framed_payload,
                Some(sealed.data_id.raw),
                1,
                cancel,
                timeout,
            )
        }
        SenderMode::E2eUnknownMetadata { uuid_msb, uuid_lsb } => {
            let mut sealed = seal_protected_status_frame(
                &SealStatusRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: UUID::from_words(*uuid_msb, *uuid_lsb),
                    nonce: spec.nonce,
                    status_prefix: &spec.status_prefix,
                },
                "safety-sender-e2e-unknown-meta",
            )?;
            // Append unknown Protobuf field #99 (wire type 0 varint = 1):
            // tag = (99 << 3) | 0 = 0x318 -> LEB128 [0x98, 0x06], value [0x01].
            // Valid per Protobuf forward-compatibility (decoded cleanly by
            // `iceoryx2`'s `ProtobufAttributesCodec`), caught by `up-streamer`'s
            // exact `encode(decode(bytes)) == bytes` round-trip check.
            sealed.meta_bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
            let attrs = build_publish_attributes(
                UUID::from_words(*uuid_msb, *uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&sealed.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(e2e-unknown-meta) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &sealed.meta_bytes,
                &sealed.framed_payload,
                Some(sealed.data_id.raw),
                1,
                cancel,
                timeout,
            )
        }
        SenderMode::E2eSequence {
            first_uuid_msb,
            first_uuid_lsb,
            second_uuid_msb,
            second_uuid_lsb,
            second_nonce,
            wait_send_second,
            sent_second_file,
        } => {
            let sealed1 = seal_protected_status_frame(
                &SealStatusRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: UUID::from_words(*first_uuid_msb, *first_uuid_lsb),
                    nonce: spec.nonce,
                    status_prefix: &spec.status_prefix,
                },
                "safety-sender-e2e-seq-1",
            )?;
            let attrs1 = build_publish_attributes(
                UUID::from_words(*first_uuid_msb, *first_uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let frame_meta1 = FrameMeta::<0, 0>::describe(
                &attrs1.as_attributes_ref(),
                Some(&sealed1.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(seq1) failed: {code:?}"))?;

            let sealed2 = seal_protected_status_frame(
                &SealStatusRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: UUID::from_words(*second_uuid_msb, *second_uuid_lsb),
                    nonce: *second_nonce,
                    status_prefix: &spec.status_prefix,
                },
                "safety-sender-e2e-seq-2",
            )?;
            let attrs2 = build_publish_attributes(
                UUID::from_words(*second_uuid_msb, *second_uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let frame_meta2 = FrameMeta::<0, 0>::describe(
                &attrs2.as_attributes_ref(),
                Some(&sealed2.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(seq2) failed: {code:?}"))?;

            let cfg = default_shm_config(&spec.service, &spec.root);
            let mut tx = CountingTx::new(open_m03_publisher::<4>(
                &cfg,
                TransportOrigin(spec.origin),
                "safety-sender-e2e-seq",
            )?);
            let route = prepare_publish_tx_route(&mut tx, &topic, "safety-sender-e2e-seq")?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| tx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-sender-e2e-seq warmup: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_connected), cancel, timeout)?;

            let meta_ref1 = frame_meta1.as_frame_ref();
            let hot1 = publish_over_tx_hot(
                &mut tx,
                route,
                &meta_ref1,
                Some(&sealed1.meta_bytes),
                &sealed1.framed_payload,
                "safety-sender-e2e-seq-1",
            )?;
            write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(wait_send_second), cancel, timeout)?;
            let meta_ref2 = frame_meta2.as_frame_ref();
            let hot2 = publish_over_tx_hot(
                &mut tx,
                route,
                &meta_ref2,
                Some(&sealed2.meta_bytes),
                &sealed2.framed_payload,
                "safety-sender-e2e-seq-2",
            )?;
            write_ready_file_atomic(Path::new(sent_second_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_done), cancel, timeout)?;
            tx.retire_tx(route)
                .map_err(|code| format!("safety-sender-e2e-seq Tx::retire_tx failed: {code:?}"))?;

            emit_worker_report(&SafetySenderReport {
                pid,
                origin: tx.inner().origin().0,
                committed: 2,
                encoding: spec.encoding_id,
                data_id: Some(sealed2.data_id.raw),
                meta_hex: encode_hex(&sealed2.meta_bytes),
                egress_hex: encode_hex(&sealed2.framed_payload),
                tx_counters: tx.counters(),
                hot_alloc_calls: hot1.alloc_calls.saturating_add(hot2.alloc_calls),
                cold_alloc_calls: cold_alloc.alloc_calls,
                first_meta_hex: Some(encode_hex(&sealed1.meta_bytes)),
                first_egress_hex: Some(encode_hex(&sealed1.framed_payload)),
                ..Default::default()
            })?;
            drop(tx);
            Ok(())
        }
        SenderMode::E2eRestart(restart_cfg) => {
            let E2eRestartSenderConfig {
                first_uuid_msb,
                first_uuid_lsb,
                wait_qm_reaped,
                detached_file,
                wait_gen2_ready,
                gen2_sender_ready_file,
                wait_gen2_connected,
                gen2_sent_file,
                action,
            } = restart_cfg.as_ref();
            let first_uuid = UUID::from_words(*first_uuid_msb, *first_uuid_lsb);
            let stamp1 = e2e_stamp_for_nonce_and_counter(spec.nonce, 1)?;
            let sealed1 = seal_protected_status_frame_with_stamp(
                &SealStatusWithStampRequest {
                    source_topic: &topic,
                    encoding,
                    ttl_ms: spec.ttl_ms,
                    uuid: first_uuid,
                    nonce: spec.nonce,
                    status_prefix: &spec.status_prefix,
                    stamp: stamp1,
                    seal_data_id_override: None,
                },
                "safety-sender-e2e-restart-1",
            )?;
            let attrs1 = build_publish_attributes(first_uuid, &topic, encoding, spec.ttl_ms)?;
            let frame_meta1 = FrameMeta::<0, 0>::describe(
                &attrs1.as_attributes_ref(),
                Some(&sealed1.framed_payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(restart-1) failed: {code:?}"))?;

            let cfg = default_shm_config(&spec.service, &spec.root);
            let mut tx = CountingTx::new(open_m03_publisher::<4>(
                &cfg,
                TransportOrigin(spec.origin),
                "safety-sender-e2e-restart",
            )?);
            let route = prepare_publish_tx_route(&mut tx, &topic, "safety-sender-e2e-restart")?;
            let (warm1, cold1) = measure_cold_alloc_window(|| tx.inner().update_connections());
            warm1.map_err(|err| format!("safety-sender-e2e-restart warm1: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_connected), cancel, timeout)?;

            let tx_before_p1 = tx.counters();
            let meta_ref1 = frame_meta1.as_frame_ref();
            let hot1 = publish_over_tx_hot(
                &mut tx,
                route,
                &meta_ref1,
                Some(&sealed1.meta_bytes),
                &sealed1.framed_payload,
                "safety-sender-e2e-restart-1",
            )?;
            let tx_after_p1 = tx.counters();
            let phase1_tx_counters = tx_after_p1.delta_since(&tx_before_p1);
            let phase1_meta_hex = encode_hex(&sealed1.meta_bytes);
            let phase1_egress_hex = encode_hex(&sealed1.framed_payload);
            write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;

            // Wait for parent harness to reap pre-restart QM workers and mint post-restart UUIDs.
            let barrier_text =
                wait_for_ready_or_cancel(Path::new(wait_qm_reaped), cancel, timeout)?;
            let (detach_res, cold2) = measure_cold_alloc_window(|| tx.inner().update_connections());
            detach_res.map_err(|err| format!("safety-sender-e2e-restart detach: {err}"))?;
            write_ready_file_atomic(Path::new(detached_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(wait_gen2_ready), cancel, timeout)?;
            let (warm2, cold3) = measure_cold_alloc_window(|| tx.inner().update_connections());
            warm2.map_err(|err| format!("safety-sender-e2e-restart warm2: {err}"))?;
            write_ready_file_atomic(Path::new(gen2_sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(wait_gen2_connected), cancel, timeout)?;

            let stamp2 = e2e_stamp_for_nonce_and_counter(spec.nonce, 2)?;
            let (
                committed,
                phase2_tx_counters,
                phase2_hot_alloc_calls,
                phase2_meta_hex,
                phase2_egress_hex,
                phase2_data_id,
                followup_meta_hex,
                followup_egress_hex,
                followup_tx_counters,
                followup_hot_alloc_calls,
            ) = match action {
                RestartSenderAction::Valid { second_nonce } => {
                    let uuid2 = parse_uuid_from_barrier(&barrier_text, "uuid2")?;
                    let sealed2 = seal_protected_status_frame_with_stamp(
                        &SealStatusWithStampRequest {
                            source_topic: &topic,
                            encoding,
                            ttl_ms: spec.ttl_ms,
                            uuid: uuid2,
                            nonce: *second_nonce,
                            status_prefix: &spec.status_prefix,
                            stamp: stamp2,
                            seal_data_id_override: None,
                        },
                        "safety-sender-e2e-restart-2",
                    )?;
                    let attrs2 = build_publish_attributes(uuid2, &topic, encoding, spec.ttl_ms)?;
                    let frame_meta2 = FrameMeta::<0, 0>::describe(
                        &attrs2.as_attributes_ref(),
                        Some(&sealed2.framed_payload),
                        PROTOBUF_WIRE_FORMAT_ID,
                    )
                    .map_err(|code| format!("FrameMeta::describe(restart-2) failed: {code:?}"))?;
                    let tx_before_p2 = tx.counters();
                    let meta_ref2 = frame_meta2.as_frame_ref();
                    let hot2 = publish_over_tx_hot(
                        &mut tx,
                        route,
                        &meta_ref2,
                        Some(&sealed2.meta_bytes),
                        &sealed2.framed_payload,
                        "safety-sender-e2e-restart-2",
                    )?;
                    let tx_after_p2 = tx.counters();
                    write_ready_file_atomic(Path::new(gen2_sent_file), &format!("pid={pid}\n"))?;
                    (
                        2_u32,
                        tx_after_p2.delta_since(&tx_before_p2),
                        hot2.alloc_calls,
                        encode_hex(&sealed2.meta_bytes),
                        encode_hex(&sealed2.framed_payload),
                        sealed2.data_id.raw,
                        None,
                        None,
                        None,
                        None,
                    )
                }
                RestartSenderAction::ReplayThenFollowup {
                    followup_nonce,
                    wait_fault_judged,
                    sent_followup_file,
                } => {
                    let uuid3 = parse_uuid_from_barrier(&barrier_text, "uuid3")?;
                    // Replay exact Frame 1 bytes and metadata immediately post-restart before any counter-2 frame.
                    let tx_before_p2 = tx.counters();
                    let hot2 = publish_over_tx_hot(
                        &mut tx,
                        route,
                        &meta_ref1,
                        Some(&sealed1.meta_bytes),
                        &sealed1.framed_payload,
                        "safety-sender-e2e-restart-replay",
                    )?;
                    let tx_after_p2 = tx.counters();
                    write_ready_file_atomic(Path::new(gen2_sent_file), &format!("pid={pid}\n"))?;

                    let _ =
                        wait_for_ready_or_cancel(Path::new(wait_fault_judged), cancel, timeout)?;
                    let sealed3 = seal_protected_status_frame_with_stamp(
                        &SealStatusWithStampRequest {
                            source_topic: &topic,
                            encoding,
                            ttl_ms: spec.ttl_ms,
                            uuid: uuid3,
                            nonce: *followup_nonce,
                            status_prefix: &spec.status_prefix,
                            stamp: stamp2,
                            seal_data_id_override: None,
                        },
                        "safety-sender-e2e-restart-replay-followup",
                    )?;
                    let attrs3 = build_publish_attributes(uuid3, &topic, encoding, spec.ttl_ms)?;
                    let frame_meta3 = FrameMeta::<0, 0>::describe(
                        &attrs3.as_attributes_ref(),
                        Some(&sealed3.framed_payload),
                        PROTOBUF_WIRE_FORMAT_ID,
                    )
                    .map_err(|code| {
                        format!("FrameMeta::describe(replay-followup) failed: {code:?}")
                    })?;
                    let tx_before_fu = tx.counters();
                    let meta_ref3 = frame_meta3.as_frame_ref();
                    let hot3 = publish_over_tx_hot(
                        &mut tx,
                        route,
                        &meta_ref3,
                        Some(&sealed3.meta_bytes),
                        &sealed3.framed_payload,
                        "safety-sender-e2e-restart-replay-followup",
                    )?;
                    let tx_after_fu = tx.counters();
                    write_ready_file_atomic(
                        Path::new(sent_followup_file),
                        &format!("pid={pid}\n"),
                    )?;
                    (
                        3_u32,
                        tx_after_p2.delta_since(&tx_before_p2),
                        hot2.alloc_calls,
                        phase1_meta_hex.clone(),
                        phase1_egress_hex.clone(),
                        sealed1.data_id.raw,
                        Some(encode_hex(&sealed3.meta_bytes)),
                        Some(encode_hex(&sealed3.framed_payload)),
                        Some(tx_after_fu.delta_since(&tx_before_fu)),
                        Some(hot3.alloc_calls),
                    )
                }
                RestartSenderAction::WrongDataIdThenFollowup {
                    wrong_data_id,
                    wrong_payload_nonce,
                    followup_nonce,
                    wait_fault_judged,
                    sent_followup_file,
                } => {
                    let uuid2 = parse_uuid_from_barrier(&barrier_text, "uuid2")?;
                    let uuid3 = parse_uuid_from_barrier(&barrier_text, "uuid3")?;
                    let sealed_wrong = seal_protected_status_frame_with_stamp(
                        &SealStatusWithStampRequest {
                            source_topic: &topic,
                            encoding,
                            ttl_ms: spec.ttl_ms,
                            uuid: uuid2,
                            nonce: *wrong_payload_nonce,
                            status_prefix: &spec.status_prefix,
                            stamp: stamp2,
                            seal_data_id_override: Some(DataId::new(*wrong_data_id)),
                        },
                        "safety-sender-e2e-restart-wrong-did",
                    )?;
                    let attrs2 = build_publish_attributes(uuid2, &topic, encoding, spec.ttl_ms)?;
                    let frame_meta2 = FrameMeta::<0, 0>::describe(
                        &attrs2.as_attributes_ref(),
                        Some(&sealed_wrong.framed_payload),
                        PROTOBUF_WIRE_FORMAT_ID,
                    )
                    .map_err(|code| format!("FrameMeta::describe(wrong-did) failed: {code:?}"))?;
                    let tx_before_p2 = tx.counters();
                    let meta_ref2 = frame_meta2.as_frame_ref();
                    let hot2 = publish_over_tx_hot(
                        &mut tx,
                        route,
                        &meta_ref2,
                        Some(&sealed_wrong.meta_bytes),
                        &sealed_wrong.framed_payload,
                        "safety-sender-e2e-restart-wrong-did",
                    )?;
                    let tx_after_p2 = tx.counters();
                    write_ready_file_atomic(Path::new(gen2_sent_file), &format!("pid={pid}\n"))?;

                    let _ =
                        wait_for_ready_or_cancel(Path::new(wait_fault_judged), cancel, timeout)?;
                    let sealed3 = seal_protected_status_frame_with_stamp(
                        &SealStatusWithStampRequest {
                            source_topic: &topic,
                            encoding,
                            ttl_ms: spec.ttl_ms,
                            uuid: uuid3,
                            nonce: *followup_nonce,
                            status_prefix: &spec.status_prefix,
                            stamp: stamp2,
                            seal_data_id_override: None,
                        },
                        "safety-sender-e2e-restart-wrong-did-followup",
                    )?;
                    let attrs3 = build_publish_attributes(uuid3, &topic, encoding, spec.ttl_ms)?;
                    let frame_meta3 = FrameMeta::<0, 0>::describe(
                        &attrs3.as_attributes_ref(),
                        Some(&sealed3.framed_payload),
                        PROTOBUF_WIRE_FORMAT_ID,
                    )
                    .map_err(|code| {
                        format!("FrameMeta::describe(wrong-did-followup) failed: {code:?}")
                    })?;
                    let tx_before_fu = tx.counters();
                    let meta_ref3 = frame_meta3.as_frame_ref();
                    let hot3 = publish_over_tx_hot(
                        &mut tx,
                        route,
                        &meta_ref3,
                        Some(&sealed3.meta_bytes),
                        &sealed3.framed_payload,
                        "safety-sender-e2e-restart-wrong-did-followup",
                    )?;
                    let tx_after_fu = tx.counters();
                    write_ready_file_atomic(
                        Path::new(sent_followup_file),
                        &format!("pid={pid}\n"),
                    )?;
                    (
                        3_u32,
                        tx_after_p2.delta_since(&tx_before_p2),
                        hot2.alloc_calls,
                        encode_hex(&sealed_wrong.meta_bytes),
                        encode_hex(&sealed_wrong.framed_payload),
                        sealed_wrong.data_id.raw,
                        Some(encode_hex(&sealed3.meta_bytes)),
                        Some(encode_hex(&sealed3.framed_payload)),
                        Some(tx_after_fu.delta_since(&tx_before_fu)),
                        Some(hot3.alloc_calls),
                    )
                }
            };

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_done), cancel, timeout)?;
            tx.retire_tx(route).map_err(|code| {
                format!("safety-sender-e2e-restart Tx::retire_tx failed: {code:?}")
            })?;

            emit_worker_report(&SafetySenderReport {
                pid,
                origin: tx.inner().origin().0,
                committed,
                encoding: spec.encoding_id,
                data_id: Some(sealed1.data_id.raw),
                meta_hex: phase2_meta_hex.clone(),
                egress_hex: phase2_egress_hex.clone(),
                tx_counters: tx.counters(),
                hot_alloc_calls: hot1
                    .alloc_calls
                    .max(phase2_hot_alloc_calls)
                    .max(followup_hot_alloc_calls.unwrap_or(0)),
                cold_alloc_calls: cold1
                    .alloc_calls
                    .saturating_add(cold2.alloc_calls)
                    .saturating_add(cold3.alloc_calls),
                restart: Some(RestartSenderReport {
                    phase1_tx_counters,
                    phase1_hot_alloc_calls: hot1.alloc_calls,
                    phase1_meta_hex,
                    phase1_egress_hex,
                    phase2_tx_counters,
                    phase2_hot_alloc_calls,
                    phase2_meta_hex,
                    phase2_egress_hex,
                    followup_meta_hex,
                    followup_egress_hex,
                    followup_tx_counters,
                    followup_hot_alloc_calls,
                    phase2_data_id,
                }),
                ..Default::default()
            })?;
            drop(tx);
            Ok(())
        }
        SenderMode::Abort { abort_done_file } => {
            let cfg = single_slot_shm_config(&spec.service, &spec.root);
            let mut tx = CountingTx::new(open_m03_publisher::<1>(
                &cfg,
                TransportOrigin(spec.origin),
                "safety-sender-abort",
            )?);
            let route = prepare_publish_tx_route(&mut tx, &topic, "safety-sender-abort")?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| tx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-sender-abort update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_connected), cancel, timeout)?;

            let abort_attrs = build_publish_attributes(
                fresh_uuid_v7(spec.nonce ^ 0xCAFE)?,
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let encoded_meta = encode_attributes_wire(&abort_attrs)?;
            let frame_meta = FrameMeta::<0, 0>::for_len(
                &abort_attrs.as_attributes_ref(),
                Some(abort_canary_payload_len()),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::for_len(abort) failed: {code:?}"))?;
            let frame_meta_ref = frame_meta.as_frame_ref();

            let scrub = read_aborted_slot_over_tx(
                &mut tx,
                &AbortSlotRequest {
                    route,
                    meta_ref: &frame_meta_ref,
                    encoded_meta: &encoded_meta,
                    nonce: spec.nonce,
                    timeout,
                },
                |port| port.inner().next_frame_seq(),
                || trigger_undersized_attributes_codec_error(&abort_attrs),
            )?;
            tx.retire_tx(route)
                .map_err(|code| format!("safety-sender-abort Tx::retire_tx failed: {code:?}"))?;

            write_ready_file_atomic(Path::new(abort_done_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_done), cancel, timeout)?;
            emit_worker_report(&SafetySenderReport {
                pid,
                origin: tx.inner().origin().0,
                encoding: spec.encoding_id,
                tx_counters: tx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                counter_before: Some(scrub.sender_counter_before),
                counter_after: Some(scrub.sender_counter_after),
                readback_hex: Some(encode_hex(&scrub.slot_bytes_readback)),
                ..Default::default()
            })?;
            drop(tx);
            Ok(())
        }
        SenderMode::NativePlain {
            uuid_msb,
            uuid_lsb,
            truncate_extent,
        } => {
            let attrs = build_publish_attributes(
                UUID::from_words(*uuid_msb, *uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let meta = encode_attributes_wire(&attrs)?;
            let full_value = build_native_value_bytes(spec.nonce);
            let payload: &[u8] = if *truncate_extent {
                &full_value[..NATIVE_TRUNCATED_PLAIN_LEN]
            } else {
                &full_value
            };
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(native-plain) failed: {code:?}"))?;
            publish_and_report_sender(
                &spec,
                pid,
                &topic,
                &frame_meta,
                &meta,
                payload,
                None,
                NATIVE_VALUE_ALIGN,
                cancel,
                timeout,
            )
        }
        SenderMode::NativeE2e {
            uuid_msb,
            uuid_lsb,
            mutate_padding_after_seal,
            flip_covered_span,
            replay_ack_file,
            replay_sent2_file,
            mutate_mid_copy_trigger_file,
            mutate_mid_copy_done_file,
        } => {
            let data_id = derive_publish_data_id(&topic, topic.resource_id())?;
            let declared = [data_id];
            let wire = build_native_protected_wire(&declared)?;
            let stamp = e2e_stamp_for_nonce(spec.nonce)?;
            let payload = seal_native_protected_frame(
                &wire,
                data_id,
                stamp,
                spec.nonce,
                *mutate_padding_after_seal,
                *flip_covered_span,
            )?;
            let attrs = build_publish_attributes(
                UUID::from_words(*uuid_msb, *uuid_lsb),
                &topic,
                encoding,
                spec.ttl_ms,
            )?;
            let meta = encode_attributes_wire(&attrs)?;
            let frame_meta = FrameMeta::<0, 0>::describe(
                &attrs.as_attributes_ref(),
                Some(&payload),
                PROTOBUF_WIRE_FORMAT_ID,
            )
            .map_err(|code| format!("FrameMeta::describe(native-e2e) failed: {code:?}"))?;

            let align_u32 = u32::try_from(NATIVE_VALUE_ALIGN)
                .map_err(|_| "NATIVE_VALUE_ALIGN exceeds u32".to_owned())?;
            let cfg = aligned_shm_config(&spec.service, &spec.root, NATIVE_VALUE_ALIGN);
            let mut tx = CountingTx::new(open_m03_publisher::<4>(
                &cfg,
                TransportOrigin(spec.origin),
                "safety-sender-native-e2e",
            )?);
            let route = prepare_publish_tx_route_with_align(
                &mut tx,
                &topic,
                align_u32,
                "safety-sender-native-e2e",
            )?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| tx.inner().update_connections());
            warm_res
                .map_err(|err| format!("safety-sender-native-e2e update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_connected), cancel, timeout)?;

            let frame_meta_ref = frame_meta.as_frame_ref();
            let hot_alloc = publish_over_tx_hot(
                &mut tx,
                route,
                &frame_meta_ref,
                Some(&meta),
                &payload,
                "safety-sender-native-e2e",
            )?;
            let mut committed = 1_u32;
            let mut post_mutation_egress_hex: Option<String> = None;

            if let (Some(trigger_file), Some(done_file)) =
                (mutate_mid_copy_trigger_file, mutate_mid_copy_done_file)
            {
                let (shm_path, frame_offset) = locate_committed_frame_in_mapped_shm(&payload)?;
                write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;
                let _ = wait_for_ready_or_cancel(Path::new(trigger_file), cancel, timeout)?;
                let flip_pos = frame_offset
                    .checked_add(NATIVE_COVERED_FLIP_WIRE_OFFSET)
                    .ok_or("mid-copy flip offset overflow")?;
                flip_byte_in_shm_file(&shm_path, flip_pos, 0x01)?;
                let post_mutation =
                    read_bytes_from_shm_file(&shm_path, frame_offset, payload.len())?;
                post_mutation_egress_hex = Some(encode_hex(&post_mutation));
                write_ready_file_atomic(Path::new(done_file), &format!("pid={pid}\n"))?;
            } else if let (Some(ack_file), Some(sent2_file)) = (replay_ack_file, replay_sent2_file)
            {
                write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;
                let _ = wait_for_ready_or_cancel(Path::new(ack_file), cancel, timeout)?;
                let _ = publish_over_tx_hot(
                    &mut tx,
                    route,
                    &frame_meta_ref,
                    Some(&meta),
                    &payload,
                    "safety-sender-native-e2e-replay",
                )?;
                committed = committed.saturating_add(1);
                write_ready_file_atomic(Path::new(sent2_file), &format!("pid={pid}\n"))?;
            } else {
                write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;
            }

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_done), cancel, timeout)?;
            tx.retire_tx(route).map_err(|code| {
                format!("safety-sender-native-e2e Tx::retire_tx failed: {code:?}")
            })?;

            emit_worker_report(&SafetySenderReport {
                pid,
                origin: tx.inner().origin().0,
                committed,
                encoding: spec.encoding_id,
                data_id: Some(data_id.raw),
                meta_hex: encode_hex(&meta),
                egress_hex: encode_hex(&payload),
                tx_counters: tx.counters(),
                hot_alloc_calls: hot_alloc.alloc_calls,
                cold_alloc_calls: cold_alloc.alloc_calls,
                post_mutation_egress_hex,
                ..Default::default()
            })?;
            drop(tx);
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_and_report_sender(
    spec: &SafetySenderSpec,
    pid: u32,
    topic: &up_core::UUri,
    frame_meta: &FrameMeta<0, 0>,
    meta: &[u8],
    payload: &[u8],
    data_id: Option<u32>,
    payload_alignment: usize,
    cancel: Option<&Path>,
    timeout: Duration,
) -> Result<(), String> {
    let align_u32 =
        u32::try_from(payload_alignment).map_err(|_| "payload_alignment exceeds u32".to_owned())?;
    let cfg = if payload_alignment > 1 {
        aligned_shm_config(&spec.service, &spec.root, payload_alignment)
    } else {
        default_shm_config(&spec.service, &spec.root)
    };
    let mut tx = CountingTx::new(open_m03_publisher::<4>(
        &cfg,
        TransportOrigin(spec.origin),
        "safety-sender",
    )?);
    let route = prepare_publish_tx_route_with_align(&mut tx, topic, align_u32, "safety-sender")?;
    let (warm_res, cold_alloc) = measure_cold_alloc_window(|| tx.inner().update_connections());
    warm_res.map_err(|err| format!("safety-sender update_connections: {err}"))?;

    write_ready_file_atomic(Path::new(&spec.sender_ready_file), &format!("pid={pid}\n"))?;
    let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_connected), cancel, timeout)?;

    let frame_meta_ref = frame_meta.as_frame_ref();
    let hot_alloc = publish_over_tx_hot(
        &mut tx,
        route,
        &frame_meta_ref,
        Some(meta),
        payload,
        "safety-sender",
    )?;
    write_ready_file_atomic(Path::new(&spec.sent_file), &format!("pid={pid}\n"))?;

    let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_done), cancel, timeout)?;
    tx.retire_tx(route)
        .map_err(|code| format!("safety-sender Tx::retire_tx failed: {code:?}"))?;

    emit_worker_report(&SafetySenderReport {
        pid,
        origin: tx.inner().origin().0,
        committed: 1,
        encoding: spec.encoding_id,
        data_id,
        meta_hex: encode_hex(meta),
        egress_hex: encode_hex(payload),
        tx_counters: tx.counters(),
        hot_alloc_calls: hot_alloc.alloc_calls,
        cold_alloc_calls: cold_alloc.alloc_calls,
        ..Default::default()
    })?;
    drop(tx);
    Ok(())
}

pub(crate) fn run_safety_receiver(spec_json: &str) -> Result<(), String> {
    verify_counting_allocator_installed()?;
    let spec: SafetyReceiverSpec =
        serde_json::from_str(spec_json).map_err(|err| format!("invalid receiver spec: {err}"))?;
    if spec.origin == 0 {
        return Err("safety-receiver requires non-zero TransportOrigin".to_owned());
    }
    let timeout = Duration::from_millis(spec.timeout_ms);
    let cancel = spec.cancel_file.as_deref().map(Path::new);
    let pid = std::process::id();
    let done_guard = DoneFileGuard::new(Path::new(&spec.done_file), pid);

    match spec.mode {
        ReceiverMode::Plain {
            uuid_msb,
            uuid_lsb,
            declared,
            expected_encoding,
        } => {
            let expected_topic = declared.to_uri()?;
            let expected_enc = EncodingId(expected_encoding);
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-plain",
            )?);
            let route =
                prepare_publish_rx_route(&mut rx, &expected_topic, "safety-receiver-plain")?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-plain update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let (frame, hot_alloc) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-plain {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-plain Rx::retire_rx failed: {code:?}"))?;

            let meta_slice = &frame.metadata[..frame.metadata_len];
            let payload_slice = &frame.payload[..frame.payload_len];
            let now = current_epoch_ms()?;
            let admission = admit_plain_publish_frame_at(
                &PlainRouteExpectation {
                    expected_uuid: UUID::from_words(uuid_msb, uuid_lsb),
                    expected_topic: &expected_topic,
                    expected_encoding: expected_enc,
                },
                meta_slice,
                payload_slice,
                now,
                "safety-receiver-plain",
            );
            let meta_hex = encode_hex(meta_slice);
            let payload_hex = encode_hex(payload_slice);
            match admission {
                Ok(()) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 1,
                        refusal: "none".to_owned(),
                        encoding: Some(expected_encoding),
                        meta_hex,
                        ingress_hex: payload_hex.clone(),
                        inner_hex: payload_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(PlainAdmissionError::ExpiredTtl { .. }) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: "expired_ttl".to_owned(),
                        encoding: None,
                        meta_hex,
                        ingress_hex: payload_hex,
                        inner_hex: String::new(),
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err) => Err(format!("safety-receiver-plain admission refused: {err}")),
            }
        }
        ReceiverMode::E2e {
            nonce,
            uuid_msb,
            uuid_lsb,
            declared,
            expected_encoding,
            declared_data_id,
            expect_bitflip,
        } => {
            let route_cfg = ProtectedRouteConfig::for_publish_topic(
                declared.to_uri()?,
                EncodingId(expected_encoding),
            )?;
            if let Some(expected_id) = declared_data_id
                && route_cfg.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route_cfg.declared_data_id.raw
                ));
            }
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-e2e",
            )?);
            let route = prepare_publish_rx_route(
                &mut rx,
                &route_cfg.declared_source,
                "safety-receiver-e2e",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-e2e update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let (frame, hot_alloc) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-e2e {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-e2e Rx::retire_rx failed: {code:?}"))?;

            let meta_slice = &frame.metadata[..frame.metadata_len];
            let payload_slice = &frame.payload[..frame.payload_len];
            let meta_hex = encode_hex(meta_slice);
            let ingress_hex = encode_hex(payload_slice);
            let now = current_epoch_ms()?;
            let admission = admit_protected_publish_frame_at(
                &route_cfg,
                UUID::from_words(uuid_msb, uuid_lsb),
                e2e_stamp_for_nonce(nonce)?,
                meta_slice,
                payload_slice,
                now,
            );
            if expect_bitflip {
                let (delivered, refusal) = match admission {
                    Err(ProtectedAdmissionError::E2eVerify(code))
                        if code == UStatusCode::DATA_LOSS =>
                    {
                        (0_u32, "invalid_e2e_integrity".to_owned())
                    }
                    Err(ProtectedAdmissionError::E2eVerify(other)) => {
                        (0_u32, format!("unexpected_status_{}", other.raw_code()))
                    }
                    Err(err) => (0_u32, err.tag().to_owned()),
                    Ok(_) => (1_u32, "none".to_owned()),
                };
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered,
                    refusal,
                    meta_hex,
                    ingress_hex,
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame.pointer_identity),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            if let Err(ProtectedAdmissionError::ExpiredTtl { .. }) = admission {
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered: 0,
                    refusal: "expired_ttl".to_owned(),
                    encoding: None,
                    data_id: None,
                    meta_hex,
                    ingress_hex,
                    inner_hex: String::new(),
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame.pointer_identity),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            let admitted = admission.map_err(|err| {
                format!("safety-receiver admission refused ({}): {err}", err.tag())
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                delivered: 1,
                refusal: "none".to_owned(),
                encoding: Some(admitted.encoding.0),
                data_id: Some(admitted.data_id.raw),
                meta_hex,
                ingress_hex,
                inner_hex: encode_hex(&admitted.inner_bytes),
                rx_counters: rx.counters(),
                hot_alloc_calls: hot_alloc.alloc_calls,
                cold_alloc_calls: cold_alloc.alloc_calls,
                held_pointer_identity: Some(frame.pointer_identity),
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::E2eDrainZero { declared } => {
            let expected_topic = declared.to_uri()?;
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-e2e-drain-zero",
            )?);
            let route = prepare_publish_rx_route(
                &mut rx,
                &expected_topic,
                "safety-receiver-e2e-drain-zero",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("e2e-drain-zero update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let (unexpected_deliveries, unexpected_egress_bytes) =
                drain_unexpected_over_rx(&mut rx, route, "safety-receiver-e2e-drain-zero")?;
            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-e2e-drain-zero Rx::retire_rx failed: {code:?}")
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                refusal: "none".to_owned(),
                rx_counters: rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                unexpected_deliveries,
                unexpected_egress_bytes,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::E2eSequence {
            first_nonce,
            first_uuid_msb,
            first_uuid_lsb,
            second_nonce,
            second_uuid_msb,
            second_uuid_lsb,
            declared,
            expected_encoding,
            declared_data_id,
            expect_first_frame,
        } => {
            let route_cfg = ProtectedRouteConfig::for_publish_topic(
                declared.to_uri()?,
                EncodingId(expected_encoding),
            )?;
            if let Some(expected_id) = declared_data_id
                && route_cfg.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route_cfg.declared_data_id.raw
                ));
            }
            let first_uuid = UUID::from_words(first_uuid_msb, first_uuid_lsb);
            let second_uuid = UUID::from_words(second_uuid_msb, second_uuid_lsb);
            let first_stamp = e2e_stamp_for_nonce(first_nonce)?;
            let second_stamp = e2e_stamp_for_nonce(second_nonce)?;

            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-e2e-seq",
            )?);
            let route = prepare_publish_rx_route(
                &mut rx,
                &route_cfg.declared_source,
                "safety-receiver-e2e-seq",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("e2e-seq update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let mut first_seen = 0_u32;
            let mut second_seen = 0_u32;
            let mut unexpected_deliveries = 0_u32;
            let mut first_inner_hex: Option<String> = None;
            let mut first_meta_hex: Option<String> = None;
            let mut first_ingress_hex: Option<String> = None;
            let mut second_inner_hex = String::new();
            let mut second_meta_hex = String::new();
            let mut second_ingress_hex = String::new();
            let mut hot_alloc_total = 0_usize;
            let mut last_ptr = None;

            let deadline = Instant::now() + timeout;
            while second_seen == 0 && Instant::now() < deadline {
                if is_worker_cancelled(cancel) {
                    return Err("e2e-seq receiver cancelled".to_owned());
                }
                match receive_over_rx_hot(&mut rx, route) {
                    Ok((frame, hot)) => {
                        hot_alloc_total = hot_alloc_total.saturating_add(hot.alloc_calls);
                        last_ptr = Some(frame.pointer_identity);
                        let meta_slice = &frame.metadata[..frame.metadata_len];
                        let payload_slice = &frame.payload[..frame.payload_len];
                        let now = current_epoch_ms()?;
                        if admit_protected_publish_frame_at(
                            &route_cfg,
                            second_uuid,
                            second_stamp,
                            meta_slice,
                            payload_slice,
                            now,
                        )
                        .is_ok_and(|admitted| {
                            second_inner_hex = encode_hex(&admitted.inner_bytes);
                            second_meta_hex = encode_hex(meta_slice);
                            second_ingress_hex = encode_hex(payload_slice);
                            true
                        }) {
                            second_seen = second_seen.saturating_add(1);
                        } else if let Ok(admitted1) = admit_protected_publish_frame_at(
                            &route_cfg,
                            first_uuid,
                            first_stamp,
                            meta_slice,
                            payload_slice,
                            now,
                        ) {
                            first_seen = first_seen.saturating_add(1);
                            if first_inner_hex.is_none() {
                                first_inner_hex = Some(encode_hex(&admitted1.inner_bytes));
                                first_meta_hex = Some(encode_hex(meta_slice));
                                first_ingress_hex = Some(encode_hex(payload_slice));
                            }
                            if !expect_first_frame || first_seen > 1 {
                                unexpected_deliveries = unexpected_deliveries.saturating_add(1);
                            }
                        } else {
                            unexpected_deliveries = unexpected_deliveries.saturating_add(1);
                        }
                    }
                    Err(err) if err.outcome == TraitRefusalOutcome::PollReturnedEmpty => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(err) => {
                        return Err(format!(
                            "safety-receiver-e2e-seq {} failed: {:?}",
                            err.detail, err.status
                        ));
                    }
                }
            }

            // Drain any stray duplicate frame right after frame 2 arrives.
            let (extra_deliv, extra_bytes) =
                drain_unexpected_over_rx(&mut rx, route, "safety-receiver-e2e-seq-tail")?;
            unexpected_deliveries = unexpected_deliveries.saturating_add(extra_deliv);

            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-e2e-seq Rx::retire_rx failed: {code:?}")
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                delivered: second_seen,
                refusal: if second_seen == 1 && unexpected_deliveries == 0 {
                    "none".to_owned()
                } else {
                    format!(
                        "seq_mismatch_f1={first_seen}_f2={second_seen}_unexp={unexpected_deliveries}"
                    )
                },
                encoding: (second_seen == 1).then_some(expected_encoding),
                data_id: (second_seen == 1).then_some(route_cfg.declared_data_id.raw),
                meta_hex: second_meta_hex,
                ingress_hex: second_ingress_hex,
                inner_hex: second_inner_hex,
                rx_counters: rx.counters(),
                hot_alloc_calls: hot_alloc_total,
                cold_alloc_calls: cold_alloc.alloc_calls,
                held_pointer_identity: last_ptr,
                unexpected_deliveries,
                unexpected_egress_bytes: extra_bytes,
                first_frame_observations: first_seen,
                first_inner_hex,
                first_meta_hex,
                first_ingress_hex,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::E2eRestart(restart_cfg) => {
            let E2eRestartReceiverConfig {
                nonce,
                first_uuid_msb,
                first_uuid_lsb,
                declared,
                expected_encoding,
                declared_data_id,
                phase1_done_file,
                wait_qm_reaped,
                detached_file,
                wait_gen2_egress_ready,
                gen2_connected_file,
                wait_gen2_forwarded,
                action,
            } = *restart_cfg;
            let route_cfg = ProtectedRouteConfig::for_publish_topic(
                declared.to_uri()?,
                EncodingId(expected_encoding),
            )?;
            if let Some(expected_id) = declared_data_id
                && route_cfg.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route_cfg.declared_data_id.raw
                ));
            }
            let expected_incarnation = e2e_incarnation_for_nonce(nonce)?;
            let first_uuid = UUID::from_words(first_uuid_msb, first_uuid_lsb);

            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-e2e-restart",
            )?);
            let route = prepare_publish_rx_route(
                &mut rx,
                &route_cfg.declared_source,
                "safety-receiver-e2e-restart",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm1, cold1) = measure_cold_alloc_window(|| rx.inner().update_connections());
            warm1.map_err(|err| format!("safety-receiver-e2e-restart warm1: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            // Persistent ReplayWindow owned by this single safety-receiver process across QM restart.
            let mut window: Option<ReplayWindow> = None;

            let rx_before_p1 = rx.counters();
            let (frame1, hot1) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-e2e-restart phase1 {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            let rx_after_p1 = rx.counters();
            let phase1_rx_counters = rx_after_p1.delta_since(&rx_before_p1);
            let meta1_slice = &frame1.metadata[..frame1.metadata_len];
            let payload1_slice = &frame1.payload[..frame1.payload_len];
            let phase1_meta_hex = encode_hex(meta1_slice);
            let phase1_ingress_hex = encode_hex(payload1_slice);
            let now1 = current_epoch_ms()?;
            let phase1_judged_at_ms = now1.as_millis();
            let admitted1 = admit_protected_publish_frame_with_replay_at(
                &route_cfg,
                first_uuid,
                expected_incarnation,
                &mut window,
                meta1_slice,
                payload1_slice,
                now1,
            )
            .map_err(|err| {
                format!(
                    "safety-receiver-e2e-restart phase1 admission refused ({}): {err}",
                    err.tag()
                )
            })?;
            let win1 = window
                .as_ref()
                .ok_or("persistent ReplayWindow was not initialized after phase1 admission")?;
            let pre_restart_window_floor = win1.floor().get();
            let pre_restart_window_high = win1.high().get();
            let pre_restart_window_bitmap = win1.seen_mask();

            // Signal Gen 1 QM workers to retire cleanly and wait for parent reap barrier.
            write_ready_file_atomic(Path::new(&phase1_done_file), &format!("pid={pid}\n"))?;
            let barrier_text =
                wait_for_ready_or_cancel(Path::new(&wait_qm_reaped), cancel, timeout)?;
            let (detach_res, cold2) = measure_cold_alloc_window(|| rx.inner().update_connections());
            detach_res.map_err(|err| format!("safety-receiver-e2e-restart detach: {err}"))?;
            write_ready_file_atomic(Path::new(&detached_file), &format!("pid={pid}\n"))?;

            // Reconnect the SAME persistent SHM subscriber to replacement Gen 2 QM egress publisher.
            let _ = wait_for_ready_or_cancel(Path::new(&wait_gen2_egress_ready), cancel, timeout)?;
            let (warm2, cold3) = measure_cold_alloc_window(|| rx.inner().update_connections());
            warm2.map_err(|err| format!("safety-receiver-e2e-restart warm2: {err}"))?;
            write_ready_file_atomic(Path::new(&gen2_connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&wait_gen2_forwarded), cancel, timeout)?;

            let rx_before_p2 = rx.counters();
            let (frame2, hot2) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                format!(
                    "safety-receiver-e2e-restart phase2 {} failed: {:?}",
                    err.detail, err.status
                )
            })?;
            let rx_after_p2 = rx.counters();
            let phase2_rx_counters = rx_after_p2.delta_since(&rx_before_p2);
            let meta2_slice = &frame2.metadata[..frame2.metadata_len];
            let payload2_slice = &frame2.payload[..frame2.payload_len];
            let phase2_meta_hex = encode_hex(meta2_slice);
            let phase2_ingress_hex = encode_hex(payload2_slice);
            let phase2_judged_at_ms = current_epoch_ms()?.as_millis();
            let now2 = EpochMs::from_millis(phase2_judged_at_ms);

            struct FollowupReceiveResult {
                admitted: bool,
                rx_counters: RxApiCounters,
                hot_alloc_calls: usize,
                held_pointer_identity: PointerIdentityObservation,
                meta_hex: String,
                ingress_hex: String,
                encoding: Option<u16>,
                data_id: Option<u32>,
                judged_at_ms: u64,
                after_floor: u64,
                after_high: u64,
                after_bitmap: u64,
                inner_hex: Option<String>,
            }

            let (pre_judgment_window_floor, pre_judgment_window_high, pre_judgment_window_bitmap) =
                window.as_ref().map_or((0, 0, 0), |w| {
                    (w.floor().get(), w.high().get(), w.seen_mask())
                });

            let (
                phase2_delivered,
                phase2_refusal,
                phase2_replay_refusal,
                phase2_encoding,
                phase2_data_id,
                phase2_inner_hex,
                post_restart_window_floor,
                post_restart_window_high,
                post_restart_window_bitmap,
                replay_window_snap,
                followup,
            ) = match action {
                RestartReceiverAction::Valid => {
                    let uuid2 = parse_uuid_from_barrier(&barrier_text, "uuid2")?;
                    let adm2 = admit_protected_publish_frame_with_replay_at(
                        &route_cfg,
                        uuid2,
                        expected_incarnation,
                        &mut window,
                        meta2_slice,
                        payload2_slice,
                        now2,
                    );
                    let (p2_floor, p2_high, p2_mask) = window.as_ref().map_or((0, 0, 0), |w| {
                        (w.floor().get(), w.high().get(), w.seen_mask())
                    });
                    match adm2 {
                        Ok(admitted2) => (
                            1_u32,
                            "none".to_owned(),
                            None,
                            Some(admitted2.encoding.0),
                            Some(admitted2.data_id.raw),
                            encode_hex(&admitted2.inner_bytes),
                            p2_floor,
                            p2_high,
                            p2_mask,
                            None,
                            None,
                        ),
                        Err(err) => {
                            let rr_kind = match err {
                                ProtectedAdmissionError::ReplayViolation(refusal) => {
                                    Some(ObservedReplayRefusal::from_replay_refusal(refusal))
                                }
                                _ => None,
                            };
                            (
                                0_u32,
                                err.tag().to_owned(),
                                rr_kind,
                                None,
                                None,
                                String::new(),
                                p2_floor,
                                p2_high,
                                p2_mask,
                                None,
                                None,
                            )
                        }
                    }
                }
                RestartReceiverAction::ExpectReplayThenFollowup {
                    fault_judged_file,
                    wait_followup_forwarded,
                } => {
                    let uuid3 = parse_uuid_from_barrier(&barrier_text, "uuid3")?;
                    let adm2 = admit_protected_publish_frame_with_replay_at(
                        &route_cfg,
                        first_uuid,
                        expected_incarnation,
                        &mut window,
                        meta2_slice,
                        payload2_slice,
                        now2,
                    );
                    let (p2_floor, p2_high, p2_mask) = window.as_ref().map_or((0, 0, 0), |w| {
                        (w.floor().get(), w.high().get(), w.seen_mask())
                    });
                    let (p2_deliv, p2_refusal, p2_rr, p2_enc, p2_did, p2_inner) = match adm2 {
                        Ok(a) => (
                            1_u32,
                            "none".to_owned(),
                            None,
                            Some(a.encoding.0),
                            Some(a.data_id.raw),
                            encode_hex(&a.inner_bytes),
                        ),
                        Err(ref err @ ProtectedAdmissionError::ReplayViolation(refusal)) => (
                            0_u32,
                            err.tag().to_owned(),
                            Some(ObservedReplayRefusal::from_replay_refusal(refusal)),
                            None,
                            None,
                            String::new(),
                        ),
                        Err(other) => (
                            0_u32,
                            other.tag().to_owned(),
                            None,
                            None,
                            None,
                            String::new(),
                        ),
                    };
                    let snap = ReplayWindowSnapshot {
                        before_high_water: pre_judgment_window_high,
                        after_high_water: p2_high,
                        before_bitmap: pre_judgment_window_bitmap,
                        after_bitmap: p2_mask,
                    };
                    write_ready_file_atomic(
                        Path::new(&fault_judged_file),
                        &format!("pid={pid}\n"),
                    )?;
                    let _ = wait_for_ready_or_cancel(
                        Path::new(&wait_followup_forwarded),
                        cancel,
                        timeout,
                    )?;
                    let rx_before_fu = rx.counters();
                    let (frame3, hot3) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                        format!(
                            "safety-receiver-e2e-restart replay-followup {} failed: {:?}",
                            err.detail, err.status
                        )
                    })?;
                    let rx_after_fu = rx.counters();
                    let fu_rx_counters = rx_after_fu.delta_since(&rx_before_fu);
                    let meta3_slice = &frame3.metadata[..frame3.metadata_len];
                    let payload3_slice = &frame3.payload[..frame3.payload_len];
                    let now3 = current_epoch_ms()?;
                    let (fu_ok, fu_enc, fu_did, fu_inner) =
                        match admit_protected_publish_frame_with_replay_at(
                            &route_cfg,
                            uuid3,
                            expected_incarnation,
                            &mut window,
                            meta3_slice,
                            payload3_slice,
                            now3,
                        ) {
                            Ok(a3) => (
                                true,
                                Some(a3.encoding.0),
                                Some(a3.data_id.raw),
                                Some(encode_hex(&a3.inner_bytes)),
                            ),
                            Err(_) => (false, None, None, None),
                        };
                    let (fu_floor, fu_high, fu_mask) = window.as_ref().map_or((0, 0, 0), |w| {
                        (w.floor().get(), w.high().get(), w.seen_mask())
                    });
                    (
                        p2_deliv,
                        p2_refusal,
                        p2_rr,
                        p2_enc,
                        p2_did,
                        p2_inner,
                        p2_floor,
                        p2_high,
                        p2_mask,
                        Some(snap),
                        Some(FollowupReceiveResult {
                            admitted: fu_ok,
                            rx_counters: fu_rx_counters,
                            hot_alloc_calls: hot3.alloc_calls,
                            held_pointer_identity: frame3.pointer_identity,
                            meta_hex: encode_hex(meta3_slice),
                            ingress_hex: encode_hex(payload3_slice),
                            encoding: fu_enc,
                            data_id: fu_did,
                            judged_at_ms: now3.as_millis(),
                            after_floor: fu_floor,
                            after_high: fu_high,
                            after_bitmap: fu_mask,
                            inner_hex: fu_inner,
                        }),
                    )
                }
                RestartReceiverAction::ExpectWrongDataIdThenFollowup {
                    fault_judged_file,
                    wait_followup_forwarded,
                } => {
                    let uuid2 = parse_uuid_from_barrier(&barrier_text, "uuid2")?;
                    let uuid3 = parse_uuid_from_barrier(&barrier_text, "uuid3")?;
                    let adm2 = admit_protected_publish_frame_with_replay_at(
                        &route_cfg,
                        uuid2,
                        expected_incarnation,
                        &mut window,
                        meta2_slice,
                        payload2_slice,
                        now2,
                    );
                    let (p2_floor, p2_high, p2_mask) = window.as_ref().map_or((0, 0, 0), |w| {
                        (w.floor().get(), w.high().get(), w.seen_mask())
                    });
                    let (p2_deliv, p2_refusal, p2_rr, p2_enc, p2_did, p2_inner) = match adm2 {
                        Ok(a) => (
                            1_u32,
                            "none".to_owned(),
                            None,
                            Some(a.encoding.0),
                            Some(a.data_id.raw),
                            encode_hex(&a.inner_bytes),
                        ),
                        Err(ProtectedAdmissionError::WrongDataId(_)) => (
                            0_u32,
                            "wrong_data_id".to_owned(),
                            None,
                            None,
                            None,
                            String::new(),
                        ),
                        Err(ref err @ ProtectedAdmissionError::ReplayViolation(refusal)) => (
                            0_u32,
                            err.tag().to_owned(),
                            Some(ObservedReplayRefusal::from_replay_refusal(refusal)),
                            None,
                            None,
                            String::new(),
                        ),
                        Err(other) => (
                            0_u32,
                            other.tag().to_owned(),
                            None,
                            None,
                            None,
                            String::new(),
                        ),
                    };
                    let snap = ReplayWindowSnapshot {
                        before_high_water: pre_judgment_window_high,
                        after_high_water: p2_high,
                        before_bitmap: pre_judgment_window_bitmap,
                        after_bitmap: p2_mask,
                    };
                    write_ready_file_atomic(
                        Path::new(&fault_judged_file),
                        &format!("pid={pid}\n"),
                    )?;
                    let _ = wait_for_ready_or_cancel(
                        Path::new(&wait_followup_forwarded),
                        cancel,
                        timeout,
                    )?;
                    let rx_before_fu = rx.counters();
                    let (frame3, hot3) = receive_over_rx_hot(&mut rx, route).map_err(|err| {
                        format!(
                            "safety-receiver-e2e-restart wrong-did-followup {} failed: {:?}",
                            err.detail, err.status
                        )
                    })?;
                    let rx_after_fu = rx.counters();
                    let fu_rx_counters = rx_after_fu.delta_since(&rx_before_fu);
                    let meta3_slice = &frame3.metadata[..frame3.metadata_len];
                    let payload3_slice = &frame3.payload[..frame3.payload_len];
                    let now3 = current_epoch_ms()?;
                    let (fu_ok, fu_enc, fu_did, fu_inner) =
                        match admit_protected_publish_frame_with_replay_at(
                            &route_cfg,
                            uuid3,
                            expected_incarnation,
                            &mut window,
                            meta3_slice,
                            payload3_slice,
                            now3,
                        ) {
                            Ok(a3) => (
                                true,
                                Some(a3.encoding.0),
                                Some(a3.data_id.raw),
                                Some(encode_hex(&a3.inner_bytes)),
                            ),
                            Err(_) => (false, None, None, None),
                        };
                    let (fu_floor, fu_high, fu_mask) = window.as_ref().map_or((0, 0, 0), |w| {
                        (w.floor().get(), w.high().get(), w.seen_mask())
                    });
                    (
                        p2_deliv,
                        p2_refusal,
                        p2_rr,
                        p2_enc,
                        p2_did,
                        p2_inner,
                        p2_floor,
                        p2_high,
                        p2_mask,
                        Some(snap),
                        Some(FollowupReceiveResult {
                            admitted: fu_ok,
                            rx_counters: fu_rx_counters,
                            hot_alloc_calls: hot3.alloc_calls,
                            held_pointer_identity: frame3.pointer_identity,
                            meta_hex: encode_hex(meta3_slice),
                            ingress_hex: encode_hex(payload3_slice),
                            encoding: fu_enc,
                            data_id: fu_did,
                            judged_at_ms: now3.as_millis(),
                            after_floor: fu_floor,
                            after_high: fu_high,
                            after_bitmap: fu_mask,
                            inner_hex: fu_inner,
                        }),
                    )
                }
            };

            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-e2e-restart Rx::retire_rx failed: {code:?}")
            })?;

            let followup_hot = followup.as_ref().map_or(0, |f| f.hot_alloc_calls);
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                delivered: phase2_delivered,
                refusal: phase2_refusal.clone(),
                encoding: phase2_encoding,
                data_id: phase2_data_id,
                meta_hex: phase2_meta_hex.clone(),
                ingress_hex: phase2_ingress_hex.clone(),
                inner_hex: phase2_inner_hex.clone(),
                rx_counters: rx.counters(),
                hot_alloc_calls: hot1.alloc_calls.max(hot2.alloc_calls).max(followup_hot),
                cold_alloc_calls: cold1
                    .alloc_calls
                    .saturating_add(cold2.alloc_calls)
                    .saturating_add(cold3.alloc_calls),
                held_pointer_identity: Some(frame2.pointer_identity),
                replay_window: replay_window_snap,
                restart: Some(RestartReceiverReport {
                    phase1_rx_counters,
                    phase1_hot_alloc_calls: hot1.alloc_calls,
                    phase1_held_pointer_identity: Some(frame1.pointer_identity),
                    phase1_meta_hex,
                    phase1_ingress_hex,
                    phase1_inner_hex: encode_hex(&admitted1.inner_bytes),
                    phase1_encoding: Some(admitted1.encoding.0),
                    phase1_data_id: Some(admitted1.data_id.raw),
                    phase1_judged_at_ms,
                    pre_restart_window_floor,
                    pre_restart_window_high,
                    pre_restart_window_bitmap,
                    pre_judgment_window_floor,
                    pre_judgment_window_high,
                    pre_judgment_window_bitmap,
                    phase2_rx_counters,
                    phase2_hot_alloc_calls: hot2.alloc_calls,
                    phase2_held_pointer_identity: Some(frame2.pointer_identity),
                    phase2_delivered,
                    phase2_refusal,
                    phase2_replay_refusal,
                    phase2_meta_hex,
                    phase2_ingress_hex,
                    phase2_inner_hex,
                    phase2_encoding,
                    phase2_data_id,
                    phase2_judged_at_ms,
                    post_restart_window_floor,
                    post_restart_window_high,
                    post_restart_window_bitmap,
                    followup_valid_admitted: followup.as_ref().is_some_and(|f| f.admitted),
                    followup_rx_counters: followup.as_ref().map(|f| f.rx_counters),
                    followup_hot_alloc_calls: followup.as_ref().map(|f| f.hot_alloc_calls),
                    followup_held_pointer_identity: followup
                        .as_ref()
                        .map(|f| f.held_pointer_identity),
                    followup_meta_hex: followup.as_ref().map(|f| f.meta_hex.clone()),
                    followup_ingress_hex: followup.as_ref().map(|f| f.ingress_hex.clone()),
                    followup_encoding: followup.as_ref().and_then(|f| f.encoding),
                    followup_data_id: followup.as_ref().and_then(|f| f.data_id),
                    followup_judged_at_ms: followup.as_ref().map(|f| f.judged_at_ms),
                    followup_after_window_floor: followup.as_ref().map_or(0, |f| f.after_floor),
                    followup_after_high_water: followup.as_ref().map_or(0, |f| f.after_high),
                    followup_after_window_bitmap: followup.as_ref().map_or(0, |f| f.after_bitmap),
                    followup_inner_hex: followup.and_then(|f| f.inner_hex),
                }),
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::Abort {
            declared,
            abort_done_file,
        } => {
            let expected_topic = declared.to_uri()?;
            let mut rx = CountingRx::new(open_m03_subscriber::<1>(
                &single_slot_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-abort",
            )?);
            let route =
                prepare_publish_rx_route(&mut rx, &expected_topic, "safety-receiver-abort")?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("safety-receiver-abort update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&abort_done_file), cancel, timeout)?;
            let (unexpected_deliveries, unexpected_egress_bytes) =
                drain_unexpected_over_rx(&mut rx, route, "safety-receiver-abort")?;
            rx.retire_rx(route)
                .map_err(|code| format!("safety-receiver-abort Rx::retire_rx failed: {code:?}"))?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                refusal: "none".to_owned(),
                rx_counters: rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                unexpected_deliveries,
                unexpected_egress_bytes,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::TraitRefusal { declared } => {
            let expected_topic = declared.to_uri()?;
            let subscriber = open_m03_subscriber::<4>(
                &default_shm_config(&spec.service, &spec.root),
                TransportOrigin(spec.origin),
                "safety-receiver-trait-refusal",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut refusing_rx = CountingRx::new(RefusingRx::new(subscriber, injected_status));
            let route = prepare_publish_rx_route(
                &mut refusing_rx,
                &expected_topic,
                "safety-receiver-trait-refusal",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| refusing_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("trait-refusal update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            // Verify the shipping port's inherent readiness methods still work
            // and observe the live transmitted SHM frame waiting in the buffer.
            let deadline = Instant::now() + timeout;
            let mut inherent_ready_probes = 0_u32;
            while Instant::now() < deadline {
                let _ = refusing_rx.inner().inner().update_connections();
                if refusing_rx
                    .inner()
                    .inner()
                    .has_samples()
                    .map_err(|err| format!("trait-refusal has_samples failed: {err}"))?
                {
                    inherent_ready_probes = inherent_ready_probes.saturating_add(1);
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            if inherent_ready_probes == 0 {
                return Err(
                    "trait-refusal expected inherent has_samples() == true before invoking refusing Rx"
                        .to_owned(),
                );
            }

            // Invoke the exact same generic `receive_over_rx_hot<R: Rx>` path;
            // only an armed `Rx::poll` returning the injected error satisfies
            // `TraitPathRefusal` (pre-poll, empty-poll, and post-poll failures
            // are preserved with their exact op and outcome and fail closed).
            let expected_refusal = refusing_rx.inner().refusal();
            let (delivered, refusal, refused_op, refused_outcome, refused_status_code) =
                match receive_over_rx_hot(&mut refusing_rx, route) {
                    Ok(_) => (
                        1_u32,
                        "none".to_owned(),
                        None,
                        Some(TraitRefusalOutcome::UnexpectedDelivery),
                        0_i32,
                    ),
                    Err(err) => {
                        let tag = if err.op == TraitOp::Poll
                            && err.outcome == TraitRefusalOutcome::PollReturnedError
                            && err.status == expected_refusal
                        {
                            "trait_path_refused"
                        } else {
                            "trait_path_wrong_failure"
                        };
                        (
                            0_u32,
                            tag.to_owned(),
                            Some(err.op),
                            Some(err.outcome),
                            err.status.raw_code(),
                        )
                    }
                };
            let _ = refusing_rx.retire_rx(route);

            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: refusing_rx.inner().inner().origin().0,
                delivered,
                refusal,
                rx_counters: refusing_rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                inherent_ready_probes,
                refused_op,
                refused_outcome,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::NativePlain {
            uuid_msb,
            uuid_lsb,
            declared,
            expect_extent_mismatch,
            expect_expired_ttl,
        } => {
            let expected_topic = declared.to_uri()?;
            let expected_uuid = UUID::from_words(uuid_msb, uuid_lsb);
            let wire = build_native_plain_wire()?;
            let align_u32 = u32::try_from(NATIVE_VALUE_ALIGN)
                .map_err(|_| "NATIVE_VALUE_ALIGN exceeds u32".to_owned())?;
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &aligned_shm_config(&spec.service, &spec.root, NATIVE_VALUE_ALIGN),
                TransportOrigin(spec.origin),
                "safety-receiver-native-plain",
            )?);
            let route = prepare_publish_rx_route_with_path(
                &mut rx,
                &expected_topic,
                AdmissionPath::DirectTrustedSealed,
                align_u32,
                "safety-receiver-native-plain",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res
                .map_err(|err| format!("safety-receiver-native-plain update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let now = current_epoch_ms()?;
            let (frame, hot_alloc) =
                receive_over_rx_in_place_hot(&mut rx, route, align_u32, |attrs, ev, payload| {
                    admit_native_plain_in_place(
                        &wire,
                        expected_uuid,
                        &expected_topic,
                        attrs,
                        ev,
                        payload,
                        now,
                    )
                })
                .map_err(|err| {
                    format!(
                        "safety-receiver-native-plain {} failed: {:?}",
                        err.detail, err.status
                    )
                })?;
            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-native-plain Rx::retire_rx failed: {code:?}")
            })?;

            let meta_hex = encode_hex(&frame.metadata[..frame.metadata_len]);
            match frame.outcome {
                Ok(admitted) => {
                    let value_hex = encode_hex(&admitted.observed_value);
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 1,
                        refusal: "none".to_owned(),
                        encoding: Some(crate::wires::native::NATIVE_PLAIN_ENCODING.0),
                        meta_hex,
                        ingress_hex: value_hex.clone(),
                        inner_hex: value_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        payload_align: Some(admitted.payload_align),
                        lease_generation: Some(admitted.lease_generation),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err @ NativeAdmissionError::ExtentOrAbiMismatch(_))
                    if expect_extent_mismatch =>
                {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: err.tag().to_owned(),
                        meta_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        payload_align: Some(frame.payload_align),
                        lease_generation: Some(frame.lease_generation),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err @ NativeAdmissionError::ExpiredTtl) if expect_expired_ttl => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: err.tag().to_owned(),
                        meta_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        payload_align: Some(frame.payload_align),
                        lease_generation: Some(frame.lease_generation),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err @ NativeAdmissionError::ExpiredTtl) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: err.tag().to_owned(),
                        meta_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame.pointer_identity),
                        payload_align: Some(frame.payload_align),
                        lease_generation: Some(frame.lease_generation),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err) => Err(format!("safety-receiver-native-plain refused: {err}")),
            }
        }
        ReceiverMode::NativePlainTraitRefusal { declared } => {
            let expected_topic = declared.to_uri()?;
            let align_u32 = u32::try_from(NATIVE_VALUE_ALIGN)
                .map_err(|_| "NATIVE_VALUE_ALIGN exceeds u32".to_owned())?;
            let subscriber = open_m03_subscriber::<4>(
                &aligned_shm_config(&spec.service, &spec.root, NATIVE_VALUE_ALIGN),
                TransportOrigin(spec.origin),
                "safety-receiver-native-refusal",
            )?;
            let injected_status = UStatusCode::UNAVAILABLE;
            let mut refusing_rx = CountingRx::new(RefusingRx::new(subscriber, injected_status));
            let route = prepare_publish_rx_route_with_path(
                &mut refusing_rx,
                &expected_topic,
                AdmissionPath::DirectTrustedSealed,
                align_u32,
                "safety-receiver-native-refusal",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| refusing_rx.inner().inner().update_connections());
            warm_res.map_err(|err| format!("native-refusal update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let deadline = Instant::now() + timeout;
            let mut inherent_ready_probes = 0_u32;
            while Instant::now() < deadline {
                if is_worker_cancelled(cancel) {
                    return Err("native-refusal cancelled waiting for sample".to_owned());
                }
                let _ = refusing_rx.inner().inner().update_connections();
                if refusing_rx
                    .inner()
                    .inner()
                    .has_samples()
                    .map_err(|err| format!("native-refusal has_samples failed: {err}"))?
                {
                    inherent_ready_probes = inherent_ready_probes.saturating_add(1);
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            if inherent_ready_probes == 0 {
                return Err(
                    "native-refusal expected inherent has_samples() == true before invoking Rx"
                        .to_owned(),
                );
            }

            let expected_refusal = refusing_rx.inner().refusal();
            let (delivered, refusal, refused_op, refused_outcome, refused_status_code) =
                match receive_over_rx_in_place_hot(&mut refusing_rx, route, align_u32, |_, _, _| ())
                {
                    Ok(_) => (
                        1_u32,
                        "none".to_owned(),
                        None,
                        Some(TraitRefusalOutcome::UnexpectedDelivery),
                        0_i32,
                    ),
                    Err(err) => {
                        let tag = if err.op == TraitOp::Poll
                            && err.outcome == TraitRefusalOutcome::PollReturnedError
                            && err.status == expected_refusal
                        {
                            "trait_path_refused"
                        } else {
                            "trait_path_wrong_failure"
                        };
                        (
                            0_u32,
                            tag.to_owned(),
                            Some(err.op),
                            Some(err.outcome),
                            err.status.raw_code(),
                        )
                    }
                };
            let _ = refusing_rx.retire_rx(route);

            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: refusing_rx.inner().inner().origin().0,
                delivered,
                refusal,
                rx_counters: refusing_rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                inherent_ready_probes,
                refused_op,
                refused_outcome,
                expected_refusal_status_code: expected_refusal.raw_code(),
                refused_status_code,
                ..Default::default()
            })?;
            done_guard.finish()
        }
        ReceiverMode::NativeE2e {
            nonce,
            uuid_msb,
            uuid_lsb,
            declared,
            declared_data_id,
            expect_bitflip,
            replay_ack_file,
            replay_wait_sent2_file,
        } => {
            let expected_topic = declared.to_uri()?;
            let expected_uuid = UUID::from_words(uuid_msb, uuid_lsb);
            let route_cfg = ProtectedRouteConfig::for_publish_topic(
                expected_topic.clone(),
                crate::wires::native::NATIVE_E2E_PROFILE1_ENCODING,
            )?;
            if let Some(expected_id) = declared_data_id
                && route_cfg.declared_data_id.raw != expected_id
            {
                return Err(format!(
                    "configured declared_data_id 0x{expected_id:08x} disagrees with derived 0x{:08x}",
                    route_cfg.declared_data_id.raw
                ));
            }
            let declared_senders = [route_cfg.declared_data_id];
            let wire = build_native_protected_wire(&declared_senders)?;
            let expected_stamp = e2e_stamp_for_nonce(nonce)?;
            let align_u32 = u32::try_from(NATIVE_VALUE_ALIGN)
                .map_err(|_| "NATIVE_VALUE_ALIGN exceeds u32".to_owned())?;
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &aligned_shm_config(&spec.service, &spec.root, NATIVE_VALUE_ALIGN),
                TransportOrigin(spec.origin),
                "safety-receiver-native-e2e",
            )?);
            let route = prepare_publish_rx_route_with_path(
                &mut rx,
                &expected_topic,
                AdmissionPath::DirectTrustedSealed,
                align_u32,
                "safety-receiver-native-e2e",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res
                .map_err(|err| format!("safety-receiver-native-e2e update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let now1 = current_epoch_ms()?;
            let mut raw_frame1 = [0_u8; NATIVE_PROTECTED_OUTER_LEN];
            let mut raw_frame1_len = 0_usize;
            let (frame1, hot_alloc) =
                receive_over_rx_in_place_hot(&mut rx, route, align_u32, |attrs, ev, payload| {
                    if payload.len() <= raw_frame1.len() {
                        raw_frame1[..payload.len()].copy_from_slice(payload);
                        raw_frame1_len = payload.len();
                    }
                    admit_native_protected_in_place(
                        &wire,
                        &route_cfg,
                        expected_uuid,
                        expected_stamp,
                        None,
                        attrs,
                        ev,
                        payload,
                        now1,
                    )
                })
                .map_err(|err| {
                    format!(
                        "safety-receiver-native-e2e {} failed: {:?}",
                        err.detail, err.status
                    )
                })?;

            let meta_hex = encode_hex(&frame1.metadata[..frame1.metadata_len]);
            if let (Some(ack_file), Some(wait_sent2_file)) =
                (replay_ack_file, replay_wait_sent2_file)
            {
                let seed = frame1.outcome.map_err(|err| {
                    format!("replay seed frame unexpectedly failed admission: {err}")
                })?;
                let mut window = ReplayWindow::start(seed.stamp.counter);
                let before_high_water = window.high().get();
                let before_bitmap = window.seen_mask();
                write_ready_file_atomic(Path::new(&ack_file), &format!("pid={pid}\n"))?;
                let _ = wait_for_ready_or_cancel(Path::new(&wait_sent2_file), cancel, timeout)?;

                let now2 = current_epoch_ms()?;
                let (frame2, _hot2) = receive_over_rx_in_place_hot(
                    &mut rx,
                    route,
                    align_u32,
                    |attrs, ev, payload| {
                        admit_native_protected_in_place(
                            &wire,
                            &route_cfg,
                            expected_uuid,
                            expected_stamp,
                            Some(&mut window),
                            attrs,
                            ev,
                            payload,
                            now2,
                        )
                    },
                )
                .map_err(|err| {
                    format!(
                        "safety-receiver-native-e2e replay frame2 {} failed: {:?}",
                        err.detail, err.status
                    )
                })?;
                rx.retire_rx(route).map_err(|code| {
                    format!("safety-receiver-native-e2e replay Rx::retire_rx failed: {code:?}")
                })?;
                let after_high_water = window.high().get();
                let after_bitmap = window.seen_mask();
                let (delivered, refusal) = match frame2.outcome {
                    Err(NativeAdmissionError::ReplayViolation) => {
                        (0_u32, "replay_violation".to_owned())
                    }
                    Err(other) => (0_u32, other.refusal_tag()),
                    Ok(_) => (1_u32, "none".to_owned()),
                };
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered,
                    refusal,
                    meta_hex,
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame2.pointer_identity),
                    payload_align: Some(frame2.payload_align),
                    lease_generation: Some(frame2.lease_generation),
                    replay_window: Some(ReplayWindowSnapshot {
                        before_high_water,
                        after_high_water,
                        before_bitmap,
                        after_bitmap,
                    }),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-native-e2e Rx::retire_rx failed: {code:?}")
            })?;

            if expect_bitflip {
                let (delivered, refusal) = match frame1.outcome {
                    Err(NativeAdmissionError::InvalidE2eIntegrity(_)) => {
                        (0_u32, "invalid_e2e_integrity".to_owned())
                    }
                    Err(other) => (0_u32, other.refusal_tag()),
                    Ok(_) => (1_u32, "none".to_owned()),
                };
                emit_worker_report(&SafetyReceiverReport {
                    pid,
                    origin: rx.inner().origin().0,
                    delivered,
                    refusal,
                    meta_hex,
                    ingress_hex: encode_hex(&raw_frame1[..raw_frame1_len]),
                    rx_counters: rx.counters(),
                    hot_alloc_calls: hot_alloc.alloc_calls,
                    cold_alloc_calls: cold_alloc.alloc_calls,
                    held_pointer_identity: Some(frame1.pointer_identity),
                    payload_align: Some(frame1.payload_align),
                    lease_generation: Some(frame1.lease_generation),
                    ..Default::default()
                })?;
                return done_guard.finish();
            }

            match frame1.outcome {
                Ok(admitted) => {
                    let _window = ReplayWindow::start(admitted.stamp.counter);
                    let covered_hex = encode_hex(&admitted.observed_covered);
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 1,
                        refusal: "none".to_owned(),
                        encoding: Some(admitted.encoding.0),
                        data_id: Some(admitted.data_id.raw),
                        meta_hex,
                        ingress_hex: covered_hex.clone(),
                        inner_hex: covered_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame1.pointer_identity),
                        payload_align: Some(admitted.payload_align),
                        lease_generation: Some(admitted.lease_generation),
                        verified_span_count: Some(admitted.span_count),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(NativeAdmissionError::ExpiredTtl) => {
                    emit_worker_report(&SafetyReceiverReport {
                        pid,
                        origin: rx.inner().origin().0,
                        delivered: 0,
                        refusal: "expired_ttl".to_owned(),
                        meta_hex,
                        rx_counters: rx.counters(),
                        hot_alloc_calls: hot_alloc.alloc_calls,
                        cold_alloc_calls: cold_alloc.alloc_calls,
                        held_pointer_identity: Some(frame1.pointer_identity),
                        payload_align: Some(frame1.payload_align),
                        lease_generation: Some(frame1.lease_generation),
                        ..Default::default()
                    })?;
                    done_guard.finish()
                }
                Err(err) => Err(format!("safety-receiver-native-e2e refused: {err}")),
            }
        }
        ReceiverMode::NativeE2eDrainZero { declared } => {
            let expected_topic = declared.to_uri()?;
            let align_u32 = u32::try_from(NATIVE_VALUE_ALIGN)
                .map_err(|_| "NATIVE_VALUE_ALIGN exceeds u32".to_owned())?;
            let mut rx = CountingRx::new(open_m03_subscriber::<4>(
                &aligned_shm_config(&spec.service, &spec.root, NATIVE_VALUE_ALIGN),
                TransportOrigin(spec.origin),
                "safety-receiver-native-drain-zero",
            )?);
            let route = prepare_publish_rx_route_with_path(
                &mut rx,
                &expected_topic,
                AdmissionPath::DirectTrustedSealed,
                align_u32,
                "safety-receiver-native-drain-zero",
            )?;
            write_ready_file_atomic(Path::new(&spec.ready_file), &format!("pid={pid}\n"))?;

            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sender_ready), cancel, timeout)?;
            let (warm_res, cold_alloc) =
                measure_cold_alloc_window(|| rx.inner().update_connections());
            warm_res.map_err(|err| format!("native-drain-zero update_connections: {err}"))?;
            write_ready_file_atomic(Path::new(&spec.connected_file), &format!("pid={pid}\n"))?;
            let _ = wait_for_ready_or_cancel(Path::new(&spec.wait_sent), cancel, timeout)?;

            let (unexpected_deliveries, unexpected_egress_bytes) =
                drain_unexpected_over_rx(&mut rx, route, "safety-receiver-native-drain-zero")?;
            rx.retire_rx(route).map_err(|code| {
                format!("safety-receiver-native-drain-zero Rx::retire_rx failed: {code:?}")
            })?;
            emit_worker_report(&SafetyReceiverReport {
                pid,
                origin: rx.inner().origin().0,
                refusal: "none".to_owned(),
                rx_counters: rx.counters(),
                cold_alloc_calls: cold_alloc.alloc_calls,
                unexpected_deliveries,
                unexpected_egress_bytes,
                ..Default::default()
            })?;
            done_guard.finish()
        }
    }
}
