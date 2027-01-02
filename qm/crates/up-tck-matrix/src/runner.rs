// SPDX-License-Identifier: Apache-2.0

//! Generic multi-process scenario runner supporting `DirectTwoProcess` (`M01`,
//! `M02`, `M03`), `SafetyStreamerThreeProcess` (`M06`), and
//! `BlackChannelFourProcess` (`M08`) topologies from declarative
//! [`ScenarioConfig`] definitions, enforcing pairwise distinct OS PIDs and
//! `TransportOrigin` assignments, cooperative shutdown on failure for
//! `DEV_SHM_DELTA=0`, honest `TwoProc` credit only when workers actually start,
//! and assembling real `up_core::{Tx, Rx}` API-level / `GlobalAlloc` /
//! pointer-identity instrumentation.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use up_core::frame::LoanAccessClass;
use up_core::time::EpochMs;
use up_core::{EncodingId, UMessageType, UPriority, UUID, UUri};
use up_rust::{WireDecoder, WireEncoder};
use up_transport_zenoh::build_publish_key_expr;
use up_wire_e2e::{DataId, E2eError, E2eProfile1, FrameKind, SequenceStamp};
use up_wire_protobuf::ProtobufAttributesCodec as QmProtobufAttributesCodec;

use crate::catalog::matrix_catalog;
use crate::evaluator::evaluate_row;
use crate::instrumentation::RxApiCounters;
use crate::model::{
    AbortScrubEvidence, BitFlipEvidence, BlackChannelFrameEvidence, CancelRecoveryEvidence,
    DeliveryObservation, FaultCheckEvidence, FaultInjectionKind, HopInstrumentation,
    KeyMutationEvidence, MatrixRowResult, MatrixRowSpec, MidCopySourceMutationEvidence,
    PreFaultE2eFrameEvidence, ProbeEvidence, ProbeOutcome, RefusalCause, SubcaseKind,
    SubcaseObservation, SubcaseProtection, TraitOp, TraitPathRefusalEvidence, TraitRefusalOutcome,
    VerificationTool,
};
use crate::process_harness::{
    ChildKillGuard, PrivateTempDir, WORKER_STDIN_SHUTDOWN_ENV, decode_hex, next_fresh_nonce,
    resolve_self_matrix_binary, shutdown_remaining_workers, wait_group_bounded_with_cancel,
};
use crate::roles::WORKER_REPORT_PREFIX;
use crate::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use crate::roles::qm_streamer::{
    ObservedExposure, QmEgressMode, QmIngressMode, QmStreamerEgressReport, QmStreamerEgressSpec,
    QmStreamerIngressReport, QmStreamerIngressSpec,
};
use crate::roles::streamer::{SafetyStreamerReport, SafetyStreamerSpec, StreamerMode};
use crate::scenario::{
    ProtectionKind, ScenarioConfig, ScenarioFault, ScenarioFaultKind, ScenarioSubcase,
    TopologyKind, WireKind, load_scenario_file,
};
use crate::transports::iceoryx2::prepare_shm_subdir;
use crate::wires::e2e::{
    ProtectedRouteConfig, admit_protected_publish_frame_at, e2e_stamp_for_nonce,
    topic_payload_flip_offset,
};
use crate::wires::native::{
    NATIVE_COVERED_FLIP_WIRE_OFFSET, NATIVE_COVERED_SPANS, NATIVE_E2E_PROFILE1_ENCODING,
    NATIVE_PLAIN_ENCODING, NATIVE_PROTECTED_OUTER_LEN, NATIVE_VALUE_ALIGN, NATIVE_VALUE_SIZE,
    build_native_protected_wire, build_native_value_bytes, expected_covered_span_bytes,
};
use crate::wires::protobuf::{
    PROTOBUF_ENCODING, TopicFields, current_epoch_ms, encode_plain_status_wire, fresh_uuid_v7,
    uuid_v7_at_ms, verify_unknown_uattributes_suffix,
};

const DIRECT_TIMEOUT: Duration = Duration::from_secs(10);
const STREAMER_TIMEOUT: Duration = Duration::from_secs(12);
const BLACK_CHANNEL_TIMEOUT: Duration = Duration::from_secs(18);
const DIRECT_WORKER_MS: u64 = 8_000;
const STREAMER_WORKER_MS: u64 = 10_000;
const BLACK_CHANNEL_WORKER_MS: u64 = 15_000;

const SENDER_ORIGIN: u32 = 1;
const RECEIVER_ORIGIN: u32 = 2;
const STREAMER_INGRESS_ORIGIN: u32 = 2;
const STREAMER_EGRESS_ORIGIN: u32 = 3;
const STREAMER_RECEIVER_ORIGIN: u32 = 4;

fn spawn_role_json(bin: &Path, role: &str, json: &str) -> Result<ChildKillGuard, String> {
    let child = Command::new(bin)
        .args(["--internal-scenario-worker", role, json])
        .env(WORKER_STDIN_SHUTDOWN_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn '{role}': {e}"))?;
    Ok(ChildKillGuard::new(child))
}

/// Spawns a complete multi-process worker cohort atomically with respect to
/// `VerificationTool::TwoProc` credit and cooperative SHM cleanup:
/// - If any worker fails to spawn partway through (for example `EMFILE` after
///   the first worker already started), every already-spawned sibling is routed
///   through cooperative shutdown (stdin EOF + cancel file before `SIGKILL`) and
///   `any_complete_cohort_launched` is NOT set.
/// - Only once ALL required workers have spawned with pairwise distinct OS PIDs
///   distinct from the harness PID is `any_complete_cohort_launched` set to `true`.
fn spawn_cohort(
    bin: &Path,
    cancel_path: &Path,
    specs: &[(&'static str, &str, String)],
    any_complete_cohort_launched: &mut bool,
) -> Result<Vec<(&'static str, ChildKillGuard)>, String> {
    let mut spawned: Vec<(&'static str, ChildKillGuard)> = Vec::with_capacity(specs.len());
    let mut seen_pids = BTreeSet::from([std::process::id()]);
    for (label, role, json) in specs {
        match spawn_role_json(bin, role, json) {
            Ok(guard) => {
                let pid = guard.pid();
                spawned.push((*label, guard));
                if !seen_pids.insert(pid) {
                    shutdown_remaining_workers(&mut spawned, &[], Some(cancel_path));
                    return Err(format!(
                        "distinct OS PID invariant violated while launching cohort: duplicate pid={pid} on '{label}'"
                    ));
                }
            }
            Err(err) => {
                if !spawned.is_empty() {
                    shutdown_remaining_workers(&mut spawned, &[], Some(cancel_path));
                }
                return Err(err);
            }
        }
    }
    if spawned.len() == specs.len() && !spawned.is_empty() {
        *any_complete_cohort_launched = true;
    }
    Ok(spawned)
}

fn serialize_role_spec<S: Serialize>(role: &str, spec: &S) -> Result<String, String> {
    serde_json::to_string(spec).map_err(|e| format!("serialize {role}: {e}"))
}

fn requested_ingress_access_class_from_counters(
    counters: &RxApiCounters,
) -> Option<LoanAccessClass> {
    match (
        counters.prepare_rx_held_calls,
        counters.prepare_rx_source_access_calls,
    ) {
        (h, 0) if h >= 1 => Some(LoanAccessClass::Held),
        (0, s) if s >= 1 => Some(LoanAccessClass::SourceAccess),
        _ => None,
    }
}

fn parse_report<T: DeserializeOwned>(stdout: &str, label: &str) -> Result<T, String> {
    let line = stdout
        .lines()
        .find_map(|l| l.strip_prefix(WORKER_REPORT_PREFIX))
        .ok_or_else(|| format!("missing report from {label}"))?;
    serde_json::from_str(line).map_err(|e| format!("invalid report JSON from {label}: {e}"))
}

fn verify_distinct_pids(entries: &[(&str, u32, u32)]) -> Result<(), String> {
    let mut distinct = BTreeSet::from([std::process::id()]);
    for &(label, spawned, reported) in entries {
        if spawned != reported || !distinct.insert(reported) {
            return Err(format!("PID mismatch on {label} ({spawned} vs {reported})"));
        }
    }
    if distinct.len() != entries.len().saturating_add(1) {
        return Err("distinct OS PID cohort cardinality mismatch".to_owned());
    }
    Ok(())
}

fn verify_distinct_origins(entries: &[(&str, u32, u32)]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for &(label, expected, observed) in entries {
        if expected == 0 || observed != expected || !seen.insert(observed) {
            return Err(format!(
                "invalid or duplicate TransportOrigin on {label} (expected={expected}, observed={observed})"
            ));
        }
    }
    Ok(())
}

fn run_direct_pair(
    bin: &Path,
    cancel_path: &Path,
    rx_spec: &SafetyReceiverSpec,
    tx_spec: &SafetySenderSpec,
    any_complete_cohort_launched: &mut bool,
) -> Result<(SafetyReceiverReport, SafetySenderReport), String> {
    verify_distinct_origins(&[
        ("safety-sender(config)", tx_spec.origin, tx_spec.origin),
        ("safety-receiver(config)", rx_spec.origin, rx_spec.origin),
    ])?;

    let specs = [
        (
            "safety-receiver",
            "safety-receiver",
            serialize_role_spec("safety-receiver", rx_spec)?,
        ),
        (
            "safety-sender",
            "safety-sender",
            serialize_role_spec("safety-sender", tx_spec)?,
        ),
    ];
    let cohort = spawn_cohort(bin, cancel_path, &specs, any_complete_cohort_launched)?;
    let outs = wait_group_bounded_with_cancel(cohort, Some(cancel_path), DIRECT_TIMEOUT)?;
    let [rx_out, tx_out]: [_; 2] = outs.try_into().map_err(|_| "expected 2 outputs")?;
    let rx: SafetyReceiverReport = parse_report(&rx_out.stdout, "safety-receiver")?;
    let tx: SafetySenderReport = parse_report(&tx_out.stdout, "safety-sender")?;
    verify_distinct_pids(&[
        ("safety-receiver", rx_out.pid, rx.pid),
        ("safety-sender", tx_out.pid, tx.pid),
    ])?;
    verify_distinct_origins(&[
        ("safety-sender", tx_spec.origin, tx.origin),
        ("safety-receiver", rx_spec.origin, rx.origin),
    ])?;
    Ok((rx, tx))
}

fn run_streamer_triple(
    bin: &Path,
    cancel_path: &Path,
    rx_spec: &SafetyReceiverSpec,
    streamer_spec: &SafetyStreamerSpec,
    tx_spec: &SafetySenderSpec,
    any_complete_cohort_launched: &mut bool,
) -> Result<
    (
        SafetyReceiverReport,
        SafetyStreamerReport,
        SafetySenderReport,
    ),
    String,
> {
    verify_distinct_origins(&[
        ("safety-sender(config)", tx_spec.origin, tx_spec.origin),
        (
            "safety-streamer-ingress(config)",
            streamer_spec.ingress_origin,
            streamer_spec.ingress_origin,
        ),
        (
            "safety-streamer-egress(config)",
            streamer_spec.egress_origin,
            streamer_spec.egress_origin,
        ),
        ("safety-receiver(config)", rx_spec.origin, rx_spec.origin),
    ])?;

    let specs = [
        (
            "safety-receiver",
            "safety-receiver",
            serialize_role_spec("safety-receiver", rx_spec)?,
        ),
        (
            "safety-streamer",
            "safety-streamer",
            serialize_role_spec("safety-streamer", streamer_spec)?,
        ),
        (
            "safety-sender",
            "safety-sender",
            serialize_role_spec("safety-sender", tx_spec)?,
        ),
    ];
    let cohort = spawn_cohort(bin, cancel_path, &specs, any_complete_cohort_launched)?;
    let outs = wait_group_bounded_with_cancel(cohort, Some(cancel_path), STREAMER_TIMEOUT)?;
    let [rx_out, st_out, tx_out]: [_; 3] = outs.try_into().map_err(|_| "expected 3 outputs")?;
    let rx: SafetyReceiverReport = parse_report(&rx_out.stdout, "safety-receiver")?;
    let st: SafetyStreamerReport = parse_report(&st_out.stdout, "safety-streamer")?;
    let tx: SafetySenderReport = parse_report(&tx_out.stdout, "safety-sender")?;
    verify_distinct_pids(&[
        ("safety-receiver", rx_out.pid, rx.pid),
        ("safety-streamer", st_out.pid, st.pid),
        ("safety-sender", tx_out.pid, tx.pid),
    ])?;
    verify_distinct_origins(&[
        ("safety-sender", tx_spec.origin, tx.origin),
        (
            "safety-streamer-ingress",
            streamer_spec.ingress_origin,
            st.ingress_origin,
        ),
        (
            "safety-streamer-egress",
            streamer_spec.egress_origin,
            st.egress_origin,
        ),
        ("safety-receiver", rx_spec.origin, rx.origin),
    ])?;
    Ok((rx, st, tx))
}

struct BlackChannelSpecs<'a> {
    rx: &'a SafetyReceiverSpec,
    egress: &'a QmStreamerEgressSpec,
    ingress: &'a QmStreamerIngressSpec,
    tx: &'a SafetySenderSpec,
}

fn run_black_channel_quad(
    bin: &Path,
    cancel_path: &Path,
    specs: BlackChannelSpecs<'_>,
    any_complete_cohort_launched: &mut bool,
) -> Result<
    (
        SafetyReceiverReport,
        QmStreamerEgressReport,
        QmStreamerIngressReport,
        SafetySenderReport,
    ),
    String,
> {
    let BlackChannelSpecs {
        rx: rx_spec,
        egress: egress_spec,
        ingress: ingress_spec,
        tx: tx_spec,
    } = specs;
    verify_distinct_origins(&[
        ("safety-sender(config)", tx_spec.origin, tx_spec.origin),
        (
            "qm-streamer-ingress(config)",
            ingress_spec.ingress_origin,
            ingress_spec.ingress_origin,
        ),
        (
            "qm-streamer-egress(config)",
            egress_spec.egress_origin,
            egress_spec.egress_origin,
        ),
        ("safety-receiver(config)", rx_spec.origin, rx_spec.origin),
    ])?;

    let role_specs = [
        (
            "safety-receiver",
            "safety-receiver",
            serialize_role_spec("safety-receiver", rx_spec)?,
        ),
        (
            "qm-streamer-egress",
            "qm-streamer-egress",
            serialize_role_spec("qm-streamer-egress", egress_spec)?,
        ),
        (
            "qm-streamer-ingress",
            "qm-streamer-ingress",
            serialize_role_spec("qm-streamer-ingress", ingress_spec)?,
        ),
        (
            "safety-sender",
            "safety-sender",
            serialize_role_spec("safety-sender", tx_spec)?,
        ),
    ];
    let cohort = spawn_cohort(bin, cancel_path, &role_specs, any_complete_cohort_launched)?;
    let outs = wait_group_bounded_with_cancel(cohort, Some(cancel_path), BLACK_CHANNEL_TIMEOUT)?;
    let [rx_out, eg_out, in_out, tx_out]: [_; 4] =
        outs.try_into().map_err(|_| "expected 4 outputs")?;
    let rx: SafetyReceiverReport = parse_report(&rx_out.stdout, "safety-receiver")?;
    let eg: QmStreamerEgressReport = parse_report(&eg_out.stdout, "qm-streamer-egress")?;
    let ing: QmStreamerIngressReport = parse_report(&in_out.stdout, "qm-streamer-ingress")?;
    let tx: SafetySenderReport = parse_report(&tx_out.stdout, "safety-sender")?;
    verify_distinct_pids(&[
        ("safety-receiver", rx_out.pid, rx.pid),
        ("qm-streamer-egress", eg_out.pid, eg.pid),
        ("qm-streamer-ingress", in_out.pid, ing.pid),
        ("safety-sender", tx_out.pid, tx.pid),
    ])?;
    verify_distinct_origins(&[
        ("safety-sender", tx_spec.origin, tx.origin),
        (
            "qm-streamer-ingress",
            ingress_spec.ingress_origin,
            ing.ingress_origin,
        ),
        (
            "qm-streamer-egress",
            egress_spec.egress_origin,
            eg.egress_origin,
        ),
        ("safety-receiver", rx_spec.origin, rx.origin),
    ])?;
    Ok((rx, eg, ing, tx))
}

fn empty_evidence() -> ProbeOutcome {
    ProbeOutcome::Executed(ProbeEvidence {
        subcases: Vec::new(),
        planted_fault_checks: Vec::new(),
        executed_tools: Vec::new(),
    })
}

fn failed_subcase(id: &str) -> SubcaseObservation {
    SubcaseObservation {
        subcase_id: id.to_owned(),
        observed_sent: 1,
        expected_payload_bytes: Vec::new(),
        deliveries: Vec::new(),
        hop_instrumentation: Vec::new(),
        frame_observations: Vec::new(),
        qm_restart: None,
        observed_egress_bytes: 0,
        observed_encoding_id: None,
        expected_data_id: None,
        observed_data_id: None,
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    }
}

fn failed_fault(fault: FaultInjectionKind, err: String) -> FaultCheckEvidence {
    FaultCheckEvidence {
        fault,
        injected_events: 1,
        observed_deliveries: 0,
        observed_egress_bytes: 0,
        observed_refusal_cause: None,
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: err.replace('!', ""),
    }
}

fn build_single_hop_instrumentation(
    hop_id: String,
    tx: &SafetySenderReport,
    rx: &SafetyReceiverReport,
) -> HopInstrumentation {
    HopInstrumentation {
        hop_id,
        sender_origin: tx.origin,
        receiver_origin: rx.origin,
        tx_prepare_calls: tx.tx_counters.prepare_tx_calls,
        tx_reserve_calls: tx.tx_counters.reserve_calls,
        tx_slot_mut_calls: tx.tx_counters.slot_mut_calls,
        tx_commit_calls: tx.tx_counters.commit_calls,
        tx_abort_calls: tx.tx_counters.abort_calls,
        rx_prepare_calls: rx.rx_counters.prepare_rx_calls,
        rx_poll_hits: rx.rx_counters.poll_hits,
        rx_payload_borrow_calls: rx.rx_counters.payload_borrow_calls,
        rx_copy_payload_into_calls: rx.rx_counters.copy_payload_into_calls,
        rx_held_evidence_calls: rx.rx_counters.lease_evidence_held_calls,
        rx_source_access_evidence_calls: rx.rx_counters.lease_evidence_source_access_calls,
        rx_release_calls: rx.rx_counters.release_calls,
        tx_hot_alloc_calls: tx.hot_alloc_calls,
        rx_hot_alloc_calls: rx.hot_alloc_calls,
        tx_cold_alloc_calls: tx.cold_alloc_calls,
        rx_cold_alloc_calls: rx.cold_alloc_calls,
        held_pointer_identity: rx.held_pointer_identity,
    }
}

struct DirectExchange {
    nonce: u64,
    encoding_id: u16,
    expected_data_id: Option<u32>,
    rx: SafetyReceiverReport,
    tx: SafetySenderReport,
}

fn run_direct_protobuf_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    mode: (SubcaseProtection, &str, bool),
    any_worker_started: &mut bool,
) -> Result<DirectExchange, String> {
    let (protection, status_prefix, bitflip) = mode;
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done, cancel) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce)?;
    let service = format!("uprotocol/v0/tck/scenario/{subdir}_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);

    let (encoding_id, expected_data_id, rx_mode, tx_mode) = match protection {
        SubcaseProtection::Plain => {
            let enc = scenario
                .route
                .plain_encoding_id
                .unwrap_or(PROTOBUF_ENCODING.0);
            (
                enc,
                None,
                ReceiverMode::Plain {
                    uuid_msb: uuid.msb(),
                    uuid_lsb: uuid.lsb(),
                    declared: topic.clone(),
                    expected_encoding: enc,
                },
                SenderMode::Plain {
                    uuid_msb: uuid.msb(),
                    uuid_lsb: uuid.lsb(),
                },
            )
        }
        SubcaseProtection::E2eProfile1 => {
            let route = scenario.protected_route()?;
            let (enc, data_id) = (route.protected_encoding.0, Some(route.declared_data_id.raw));
            (
                enc,
                data_id,
                ReceiverMode::E2e {
                    nonce,
                    uuid_msb: uuid.msb(),
                    uuid_lsb: uuid.lsb(),
                    declared: topic.clone(),
                    expected_encoding: enc,
                    declared_data_id: data_id,
                    expect_bitflip: bitflip,
                },
                SenderMode::E2e {
                    uuid_msb: uuid.msb(),
                    uuid_lsb: uuid.lsb(),
                    inject_bitflip: bitflip,
                },
            )
        }
    };

    let rx_spec = SafetyReceiverSpec {
        mode: rx_mode,
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: sent.clone(),
        done_file: done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: tx_mode,
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: sent,
        wait_done: done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec, any_worker_started)?;
    Ok(DirectExchange {
        nonce,
        encoding_id,
        expected_data_id,
        rx,
        tx,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_direct_native_plain_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    status_prefix: &str,
    truncate_extent: bool,
    force_expired: bool,
    any_worker_started: &mut bool,
) -> Result<DirectExchange, String> {
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done, cancel) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let nonce = next_fresh_nonce();
    let (uuid, ttl_ms) = if force_expired {
        let past_ms = current_epoch_ms()?.as_millis().saturating_sub(10_000);
        (uuid_v7_at_ms(past_ms, nonce), 500_u32)
    } else {
        (fresh_uuid_v7(nonce)?, scenario.route.ttl_ms)
    };
    let service = format!("uprotocol/v0/tck/scenario/{subdir}_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let encoding_id = scenario
        .route
        .plain_encoding_id
        .unwrap_or(NATIVE_PLAIN_ENCODING.0);

    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::NativePlain {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            declared: topic.clone(),
            expect_extent_mismatch: truncate_extent,
            expect_expired_ttl: force_expired,
        },
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: sent.clone(),
        done_file: done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: SenderMode::NativePlain {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            truncate_extent,
        },
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: sent,
        wait_done: done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id,
        ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec, any_worker_started)?;
    Ok(DirectExchange {
        nonce,
        encoding_id,
        expected_data_id: None,
        rx,
        tx,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_direct_native_e2e_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    status_prefix: &str,
    flip_covered_span: bool,
    replay_duplicate: bool,
    any_worker_started: &mut bool,
) -> Result<DirectExchange, String> {
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done, cancel) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let (replay_ack, replay_sent2) = if replay_duplicate {
        (Some(f("replay.ack1")), Some(f("replay.sent2")))
    } else {
        (None, None)
    };
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce)?;
    let service = format!("uprotocol/v0/tck/scenario/{subdir}_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let route = scenario.protected_route()?;
    let encoding_id = route.protected_encoding.0;
    let data_id = Some(route.declared_data_id.raw);

    // Happy path mutates interior padding after sealing to prove padding is excluded from CRC.
    // Bit-flip fault leaves padding untouched and corrupts a covered octet in Span 2.
    let mutate_padding_after_seal = !flip_covered_span && !replay_duplicate;

    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::NativeE2e {
            nonce,
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            declared: topic.clone(),
            declared_data_id: data_id,
            expect_bitflip: flip_covered_span,
            replay_ack_file: replay_ack.clone(),
            replay_wait_sent2_file: replay_sent2.clone(),
        },
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: sent.clone(),
        done_file: done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: SenderMode::NativeE2e {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            mutate_padding_after_seal,
            flip_covered_span,
            replay_ack_file: replay_ack,
            replay_sent2_file: replay_sent2,
            mutate_mid_copy_trigger_file: None,
            mutate_mid_copy_done_file: None,
        },
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: sent,
        wait_done: done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec, any_worker_started)?;
    Ok(DirectExchange {
        nonce,
        encoding_id,
        expected_data_id: data_id,
        rx,
        tx,
    })
}

fn run_direct_subcase(
    bin: &Path,
    tmp: &PrivateTempDir,
    spec: &MatrixRowSpec,
    scenario: &ScenarioConfig,
    sub: &ScenarioSubcase,
    any_worker_started: &mut bool,
) -> Result<SubcaseObservation, String> {
    let catalog_sub = spec
        .required_subcases
        .iter()
        .find(|req| req.id == sub.id)
        .ok_or_else(|| format!("subcase '{}' not found in catalog row {}", sub.id, spec.id))?;
    let SubcaseKind::PositiveDelivery {
        protection: catalog_protection,
        expected_encoding_id: catalog_encoding,
        expected_wire_extent,
        ..
    } = catalog_sub.kind
    else {
        return Err(format!(
            "subcase '{}' is not a positive delivery subcase in catalog row {}",
            sub.id, spec.id
        ));
    };
    if sub.protection.to_catalog_protection() != catalog_protection {
        return Err(format!(
            "subcase '{}' protection '{}' violates catalog requirement '{}'",
            sub.id,
            sub.protection.as_str(),
            catalog_protection.as_str()
        ));
    }

    match (scenario.wire, catalog_protection) {
        (WireKind::Protobuf, _) => {
            let ex = run_direct_protobuf_exchange(
                bin,
                tmp,
                scenario,
                &sub.id,
                (catalog_protection, &sub.status_prefix, false),
                any_worker_started,
            )?;
            if let Some(expected_enc) = catalog_encoding
                && ex.encoding_id != expected_enc
            {
                return Err(format!(
                    "subcase '{}' encoding 0x{:04x} violates catalog encoding 0x{expected_enc:04x}",
                    sub.id, ex.encoding_id
                ));
            }
            let expected = encode_plain_status_wire(&sub.status_prefix, ex.nonce)?;
            let expected_wire_len = expected
                .len()
                .checked_add(catalog_protection.envelope_overhead_bytes())
                .ok_or_else(|| format!("subcase '{}' wire length overflow", sub.id))?;
            let hop_instrumentation: Vec<HopInstrumentation> = sub
                .hop_ids
                .iter()
                .map(|hop_id| build_single_hop_instrumentation(hop_id.clone(), &ex.tx, &ex.rx))
                .collect();

            if ex.rx.delivered == 0 && ex.rx.refusal == "expired_ttl" {
                return Ok(SubcaseObservation {
                    subcase_id: sub.id.clone(),
                    observed_sent: 1,
                    expected_payload_bytes: expected,
                    deliveries: Vec::new(),
                    hop_instrumentation,
                    frame_observations: Vec::new(),
                    qm_restart: None,
                    observed_egress_bytes: 0,
                    observed_encoding_id: ex.rx.encoding,
                    expected_data_id: ex.expected_data_id,
                    observed_data_id: ex.rx.data_id,
                    observed_refusal_cause: Some(RefusalCause::ExpiredTtl),
                    replay_window: None,
                    black_channel_frames: None,
                });
            }

            if ex.tx.committed != 1
                || ex.rx.delivered != 1
                || ex.rx.refusal != "none"
                || ex.tx.encoding != ex.encoding_id
                || ex.rx.encoding != Some(ex.encoding_id)
                || ex.tx.data_id != ex.expected_data_id
                || ex.rx.data_id != ex.expected_data_id
                || ex.tx.tx_counters.committed_payload_bytes != expected_wire_len
            {
                return Err(format!("direct subcase '{}' verification failed", sub.id));
            }
            if scenario.verify_outer_metadata_equality {
                let (a, b) = (decode_hex(&ex.tx.meta_hex)?, decode_hex(&ex.rx.meta_hex)?);
                if a.is_empty() || a != b {
                    return Err(format!("direct subcase '{}' metadata diverged", sub.id));
                }
            }

            Ok(SubcaseObservation {
                subcase_id: sub.id.clone(),
                observed_sent: 1,
                expected_payload_bytes: expected.clone(),
                deliveries: vec![DeliveryObservation {
                    recipient_id: format!("sub-pid-{}", ex.rx.pid),
                    observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
                }],
                hop_instrumentation,
                frame_observations: Vec::new(),
                qm_restart: None,
                observed_egress_bytes: expected.len(),
                observed_encoding_id: ex.rx.encoding,
                expected_data_id: ex.expected_data_id,
                observed_data_id: ex.rx.data_id,
                observed_refusal_cause: None,
                replay_window: None,
                black_channel_frames: None,
            })
        }
        (WireKind::Native, SubcaseProtection::Plain) => {
            let ex = run_direct_native_plain_exchange(
                bin,
                tmp,
                scenario,
                &sub.id,
                &sub.status_prefix,
                false,
                false,
                any_worker_started,
            )?;
            let expected = build_native_value_bytes(ex.nonce).to_vec();
            let expected_wire_len = expected_wire_extent.unwrap_or(NATIVE_VALUE_SIZE);
            let hop_instrumentation: Vec<HopInstrumentation> = sub
                .hop_ids
                .iter()
                .map(|hop_id| build_single_hop_instrumentation(hop_id.clone(), &ex.tx, &ex.rx))
                .collect();

            if ex.rx.delivered == 0 && ex.rx.refusal == "expired_ttl" {
                return Ok(SubcaseObservation {
                    subcase_id: sub.id.clone(),
                    observed_sent: 1,
                    expected_payload_bytes: expected,
                    deliveries: Vec::new(),
                    hop_instrumentation,
                    frame_observations: Vec::new(),
                    qm_restart: None,
                    observed_egress_bytes: 0,
                    observed_encoding_id: ex.rx.encoding,
                    expected_data_id: None,
                    observed_data_id: None,
                    observed_refusal_cause: Some(RefusalCause::ExpiredTtl),
                    replay_window: None,
                    black_channel_frames: None,
                });
            }

            let min_align = u32::try_from(NATIVE_VALUE_ALIGN).unwrap_or(8);
            if ex.tx.committed != 1
                || ex.rx.delivered != 1
                || ex.rx.refusal != "none"
                || ex.tx.encoding != NATIVE_PLAIN_ENCODING.0
                || ex.rx.encoding != Some(NATIVE_PLAIN_ENCODING.0)
                || ex.tx.tx_counters.committed_payload_bytes != expected_wire_len
                || ex.rx.payload_align.unwrap_or(0) < min_align
                || ex.rx.lease_generation.is_none()
            {
                return Err(format!(
                    "direct native plain subcase '{}' verification failed",
                    sub.id
                ));
            }
            if scenario.verify_outer_metadata_equality {
                let (a, b) = (decode_hex(&ex.tx.meta_hex)?, decode_hex(&ex.rx.meta_hex)?);
                if a.is_empty() || a != b {
                    return Err(format!(
                        "direct native plain '{}' metadata diverged",
                        sub.id
                    ));
                }
            }

            Ok(SubcaseObservation {
                subcase_id: sub.id.clone(),
                observed_sent: 1,
                expected_payload_bytes: expected.clone(),
                deliveries: vec![DeliveryObservation {
                    recipient_id: format!("sub-pid-{}", ex.rx.pid),
                    observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
                }],
                hop_instrumentation,
                frame_observations: Vec::new(),
                qm_restart: None,
                observed_egress_bytes: expected.len(),
                observed_encoding_id: ex.rx.encoding,
                expected_data_id: None,
                observed_data_id: None,
                observed_refusal_cause: None,
                replay_window: None,
                black_channel_frames: None,
            })
        }
        (WireKind::Native, SubcaseProtection::E2eProfile1) => {
            let ex = run_direct_native_e2e_exchange(
                bin,
                tmp,
                scenario,
                &sub.id,
                &sub.status_prefix,
                false,
                false,
                any_worker_started,
            )?;
            let expected =
                expected_covered_span_bytes(&build_native_value_bytes(ex.nonce)).to_vec();
            let expected_wire_len = expected_wire_extent.unwrap_or(NATIVE_PROTECTED_OUTER_LEN);
            let hop_instrumentation: Vec<HopInstrumentation> = sub
                .hop_ids
                .iter()
                .map(|hop_id| build_single_hop_instrumentation(hop_id.clone(), &ex.tx, &ex.rx))
                .collect();

            if ex.rx.delivered == 0 && ex.rx.refusal == "expired_ttl" {
                return Ok(SubcaseObservation {
                    subcase_id: sub.id.clone(),
                    observed_sent: 1,
                    expected_payload_bytes: expected,
                    deliveries: Vec::new(),
                    hop_instrumentation,
                    frame_observations: Vec::new(),
                    qm_restart: None,
                    observed_egress_bytes: 0,
                    observed_encoding_id: ex.rx.encoding,
                    expected_data_id: ex.expected_data_id,
                    observed_data_id: ex.rx.data_id,
                    observed_refusal_cause: Some(RefusalCause::ExpiredTtl),
                    replay_window: None,
                    black_channel_frames: None,
                });
            }

            let min_align = u32::try_from(NATIVE_VALUE_ALIGN).unwrap_or(8);
            if ex.tx.committed != 1
                || ex.rx.delivered != 1
                || ex.rx.refusal != "none"
                || ex.tx.encoding != NATIVE_E2E_PROFILE1_ENCODING.0
                || ex.rx.encoding != Some(NATIVE_E2E_PROFILE1_ENCODING.0)
                || ex.tx.data_id != ex.expected_data_id
                || ex.rx.data_id != ex.expected_data_id
                || ex.tx.tx_counters.committed_payload_bytes != expected_wire_len
                || ex.rx.payload_align.unwrap_or(0) < min_align
                || ex.rx.verified_span_count != Some(NATIVE_COVERED_SPANS.len())
            {
                return Err(format!(
                    "direct native e2e subcase '{}' verification failed",
                    sub.id
                ));
            }
            if scenario.verify_outer_metadata_equality {
                let (a, b) = (decode_hex(&ex.tx.meta_hex)?, decode_hex(&ex.rx.meta_hex)?);
                if a.is_empty() || a != b {
                    return Err(format!("direct native e2e '{}' metadata diverged", sub.id));
                }
            }

            Ok(SubcaseObservation {
                subcase_id: sub.id.clone(),
                observed_sent: 1,
                expected_payload_bytes: expected.clone(),
                deliveries: vec![DeliveryObservation {
                    recipient_id: format!("sub-pid-{}", ex.rx.pid),
                    observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
                }],
                hop_instrumentation,
                frame_observations: Vec::new(),
                qm_restart: None,
                observed_egress_bytes: expected_wire_len,
                observed_encoding_id: ex.rx.encoding,
                expected_data_id: ex.expected_data_id,
                observed_data_id: ex.rx.data_id,
                observed_refusal_cause: None,
                replay_window: None,
                black_channel_frames: None,
            })
        }
    }
}

struct StreamerExchange {
    nonce: u64,
    encoding_id: u16,
    expected_data_id: u32,
    tx: SafetySenderReport,
    streamer: SafetyStreamerReport,
    rx: SafetyReceiverReport,
}

#[allow(clippy::too_many_arguments)]
fn run_streamer_native_e2e_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    status_prefix: &str,
    streamer_mode: StreamerMode,
    receiver_expect_bitflip: bool,
    receiver_drain_zero: bool,
    any_worker_started: &mut bool,
) -> Result<StreamerExchange, String> {
    let (in_root, sync_dir) = prepare_shm_subdir(tmp, &format!("{subdir}_in"))?;
    let (out_root, _) = prepare_shm_subdir(tmp, &format!("{subdir}_out"))?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (
        receiver_ready,
        streamer_in_ready,
        streamer_out_ready,
        sender_ready,
        egress_connected,
        ingress_connected,
        sent,
        forwarded,
        sender_done,
        receiver_done,
        cancel,
    ) = (
        f("receiver.ready"),
        f("streamer_in.ready"),
        f("streamer_out.ready"),
        f("sender.ready"),
        f("egress.connected"),
        f("ingress.connected"),
        f("sent.ready"),
        f("forwarded.ready"),
        f("sender.done"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let (mutate_trigger, mutate_done) = match &streamer_mode {
        StreamerMode::MidCopySourceMutation {
            mutate_now_file,
            mutated_done_file,
        } => (
            Some(mutate_now_file.clone()),
            Some(mutated_done_file.clone()),
        ),
        _ => (None, None),
    };

    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce)?;
    let in_service = format!("uprotocol/v0/tck/scenario/{subdir}_in_{nonce:016x}");
    let out_service = format!("uprotocol/v0/tck/scenario/{subdir}_out_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let route = scenario.protected_route()?;
    let encoding_id = route.protected_encoding.0;
    let data_id = route.declared_data_id.raw;

    let rx_mode = if receiver_drain_zero {
        ReceiverMode::NativeE2eDrainZero {
            declared: topic.clone(),
        }
    } else {
        ReceiverMode::NativeE2e {
            nonce,
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            declared: topic.clone(),
            declared_data_id: Some(data_id),
            expect_bitflip: receiver_expect_bitflip,
            replay_ack_file: None,
            replay_wait_sent2_file: None,
        }
    };
    let rx_spec = SafetyReceiverSpec {
        mode: rx_mode,
        origin: STREAMER_RECEIVER_ORIGIN,
        root: out_root.clone(),
        service: out_service.clone(),
        ready_file: receiver_ready.clone(),
        wait_sender_ready: streamer_out_ready.clone(),
        connected_file: egress_connected.clone(),
        wait_sent: forwarded.clone(),
        done_file: receiver_done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: STREAMER_WORKER_MS,
    };

    let streamer_spec = SafetyStreamerSpec {
        mode: streamer_mode,
        ingress_origin: STREAMER_INGRESS_ORIGIN,
        egress_origin: STREAMER_EGRESS_ORIGIN,
        ingress_root: in_root.clone(),
        egress_root: out_root,
        ingress_service: in_service.clone(),
        egress_service: out_service,
        topic: topic.clone(),
        encoding_id,
        payload_alignment: NATIVE_VALUE_ALIGN,
        wait_receiver_ready: receiver_ready,
        streamer_ingress_ready_file: streamer_in_ready.clone(),
        streamer_egress_ready_file: streamer_out_ready,
        wait_sender_ready: sender_ready.clone(),
        wait_egress_connected: egress_connected,
        ingress_connected_file: ingress_connected.clone(),
        wait_sent: sent.clone(),
        forwarded_file: forwarded,
        sender_done_file: sender_done.clone(),
        wait_receiver_done: receiver_done,
        cancel_file: cancel_str.clone(),
        timeout_ms: STREAMER_WORKER_MS,
    };

    let tx_spec = SafetySenderSpec {
        mode: SenderMode::NativeE2e {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            mutate_padding_after_seal: !receiver_expect_bitflip && !receiver_drain_zero,
            flip_covered_span: false,
            replay_ack_file: None,
            replay_sent2_file: None,
            mutate_mid_copy_trigger_file: mutate_trigger,
            mutate_mid_copy_done_file: mutate_done,
        },
        origin: SENDER_ORIGIN,
        root: in_root,
        service: in_service,
        wait_ready: streamer_in_ready,
        sender_ready_file: sender_ready,
        wait_connected: ingress_connected,
        sent_file: sent,
        wait_done: sender_done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: STREAMER_WORKER_MS,
    };

    let (rx, streamer, tx) = run_streamer_triple(
        bin,
        &cancel,
        &rx_spec,
        &streamer_spec,
        &tx_spec,
        any_worker_started,
    )?;
    Ok(StreamerExchange {
        nonce,
        encoding_id,
        expected_data_id: data_id,
        tx,
        streamer,
        rx,
    })
}

fn run_streamer_subcase(
    bin: &Path,
    tmp: &PrivateTempDir,
    spec: &MatrixRowSpec,
    scenario: &ScenarioConfig,
    sub: &ScenarioSubcase,
    any_worker_started: &mut bool,
) -> Result<SubcaseObservation, String> {
    let catalog_sub = spec
        .required_subcases
        .iter()
        .find(|req| req.id == sub.id)
        .ok_or_else(|| format!("subcase '{}' not found in catalog row {}", sub.id, spec.id))?;
    let SubcaseKind::PositiveDelivery {
        protection: catalog_protection,
        expected_wire_extent,
        ..
    } = catalog_sub.kind
    else {
        return Err(format!(
            "subcase '{}' is not positive in catalog row {}",
            sub.id, spec.id
        ));
    };
    if sub.protection.to_catalog_protection() != catalog_protection || sub.hop_ids.len() != 2 {
        return Err(format!(
            "streamer subcase '{}' contract mismatch (hops={})",
            sub.id,
            sub.hop_ids.len()
        ));
    }

    let ex = run_streamer_native_e2e_exchange(
        bin,
        tmp,
        scenario,
        &sub.id,
        &sub.status_prefix,
        StreamerMode::ForwardNativeE2e,
        false,
        false,
        any_worker_started,
    )?;

    let expected = expected_covered_span_bytes(&build_native_value_bytes(ex.nonce)).to_vec();
    let expected_wire_len = expected_wire_extent.unwrap_or(NATIVE_PROTECTED_OUTER_LEN);
    let expected_wire_u32 = u32::try_from(expected_wire_len).unwrap_or(u32::MAX);

    let ingress_hop = HopInstrumentation {
        hop_id: sub.hop_ids[0].clone(),
        sender_origin: ex.tx.origin,
        receiver_origin: ex.streamer.ingress_origin,
        tx_prepare_calls: ex.tx.tx_counters.prepare_tx_calls,
        tx_reserve_calls: ex.tx.tx_counters.reserve_calls,
        tx_slot_mut_calls: ex.tx.tx_counters.slot_mut_calls,
        tx_commit_calls: ex.tx.tx_counters.commit_calls,
        tx_abort_calls: ex.tx.tx_counters.abort_calls,
        rx_prepare_calls: ex.streamer.ingress_rx_counters.prepare_rx_calls,
        rx_poll_hits: ex.streamer.ingress_rx_counters.poll_hits,
        rx_payload_borrow_calls: ex.streamer.ingress_rx_counters.payload_borrow_calls,
        rx_copy_payload_into_calls: ex.streamer.ingress_rx_counters.copy_payload_into_calls,
        rx_held_evidence_calls: ex.streamer.ingress_rx_counters.lease_evidence_held_calls,
        rx_source_access_evidence_calls: ex
            .streamer
            .ingress_rx_counters
            .lease_evidence_source_access_calls,
        rx_release_calls: ex.streamer.ingress_rx_counters.release_calls,
        tx_hot_alloc_calls: ex.tx.hot_alloc_calls,
        rx_hot_alloc_calls: ex.streamer.hot_alloc_calls,
        tx_cold_alloc_calls: ex.tx.cold_alloc_calls,
        rx_cold_alloc_calls: ex.streamer.cold_alloc_calls,
        held_pointer_identity: None,
    };
    let egress_hop = HopInstrumentation {
        hop_id: sub.hop_ids[1].clone(),
        sender_origin: ex.streamer.egress_origin,
        receiver_origin: ex.rx.origin,
        tx_prepare_calls: ex.streamer.egress_tx_counters.prepare_tx_calls,
        tx_reserve_calls: ex.streamer.egress_tx_counters.reserve_calls,
        tx_slot_mut_calls: ex.streamer.egress_tx_counters.slot_mut_calls,
        tx_commit_calls: ex.streamer.egress_tx_counters.commit_calls,
        tx_abort_calls: ex.streamer.egress_tx_counters.abort_calls,
        rx_prepare_calls: ex.rx.rx_counters.prepare_rx_calls,
        rx_poll_hits: ex.rx.rx_counters.poll_hits,
        rx_payload_borrow_calls: ex.rx.rx_counters.payload_borrow_calls,
        rx_copy_payload_into_calls: ex.rx.rx_counters.copy_payload_into_calls,
        rx_held_evidence_calls: ex.rx.rx_counters.lease_evidence_held_calls,
        rx_source_access_evidence_calls: ex.rx.rx_counters.lease_evidence_source_access_calls,
        rx_release_calls: ex.rx.rx_counters.release_calls,
        tx_hot_alloc_calls: ex.streamer.hot_alloc_calls,
        rx_hot_alloc_calls: ex.rx.hot_alloc_calls,
        tx_cold_alloc_calls: ex.streamer.cold_alloc_calls,
        rx_cold_alloc_calls: ex.rx.cold_alloc_calls,
        held_pointer_identity: ex.rx.held_pointer_identity,
    };

    let min_align = u32::try_from(NATIVE_VALUE_ALIGN).unwrap_or(8);
    if ex.tx.committed != 1
        || ex.streamer.forwarded != 1
        || ex.streamer.forwarded_payload_bytes != Some(expected_wire_u32)
        || !ex.streamer.kernel_slots_clean
        || ex.rx.delivered != 1
        || ex.rx.refusal != "none"
        || ex.tx.encoding != ex.encoding_id
        || ex.rx.encoding != Some(ex.encoding_id)
        || ex.tx.data_id != Some(ex.expected_data_id)
        || ex.rx.data_id != Some(ex.expected_data_id)
        || ex.tx.tx_counters.committed_payload_bytes != expected_wire_len
        || ex.streamer.egress_tx_counters.committed_payload_bytes != expected_wire_len
        || ex.rx.payload_align.unwrap_or(0) < min_align
        || ex.rx.verified_span_count != Some(NATIVE_COVERED_SPANS.len())
    {
        return Err(format!("streamer subcase '{}' verification failed", sub.id));
    }
    if scenario.verify_outer_metadata_equality {
        let (a, b) = (decode_hex(&ex.tx.meta_hex)?, decode_hex(&ex.rx.meta_hex)?);
        if a.is_empty() || a != b {
            return Err(format!(
                "streamer subcase '{}' outer metadata diverged across ForwardDriver",
                sub.id
            ));
        }
    }

    Ok(SubcaseObservation {
        subcase_id: sub.id.clone(),
        observed_sent: 1,
        expected_payload_bytes: expected,
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{}", ex.rx.pid),
            observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
        }],
        hop_instrumentation: vec![ingress_hop, egress_hop],
        frame_observations: Vec::new(),
        qm_restart: None,
        observed_egress_bytes: expected_wire_len,
        observed_encoding_id: ex.rx.encoding,
        expected_data_id: Some(ex.expected_data_id),
        observed_data_id: ex.rx.data_id,
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    })
}

#[derive(Clone, Copy)]
enum BlackChannelCase {
    Positive,
    BitFlip,
    KeyMutation,
    UnknownMetadata,
    WithheldRelease,
    CancelBeforeExposure,
    CancelAfterExposure,
    ForcedClassicFallbackOnLoan,
    TraitPathRefusal,
}

struct BlackChannelExchange {
    nonce: u64,
    second_nonce: Option<u64>,
    expected_uuid: UUID,
    second_uuid: Option<UUID>,
    encoding_id: u16,
    expected_data_id: u32,
    tx: SafetySenderReport,
    ingress: QmStreamerIngressReport,
    egress: QmStreamerEgressReport,
    rx: SafetyReceiverReport,
}

struct BlackChannelRequest<'a> {
    subdir: &'a str,
    status_prefix: &'a str,
    case: BlackChannelCase,
}

fn run_black_channel_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    req: BlackChannelRequest<'_>,
    any_worker_started: &mut bool,
) -> Result<BlackChannelExchange, String> {
    let BlackChannelRequest {
        subdir,
        status_prefix,
        case,
    } = req;
    let (in_root, sync_dir) = prepare_shm_subdir(tmp, &format!("{subdir}_in"))?;
    let (out_root, _) = prepare_shm_subdir(tmp, &format!("{subdir}_out"))?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (
        receiver_ready,
        zenoh_ready,
        streamer_in_ready,
        streamer_out_ready,
        sender_ready,
        egress_connected,
        ingress_connected,
        sent,
        ingress_done,
        forwarded,
        sender_done,
        receiver_done,
        send_second,
        sent_second,
        cancel,
    ) = (
        f("receiver.ready"),
        f("zenoh.ready"),
        f("streamer_in.ready"),
        f("streamer_out.ready"),
        f("sender.ready"),
        f("egress.connected"),
        f("ingress.connected"),
        f("sent.ready"),
        f("ingress.done"),
        f("forwarded.ready"),
        f("sender.done"),
        f("receiver.done"),
        f("send_second.ready"),
        f("sent_second.ready"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();

    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce)?;
    let in_service = format!("uprotocol/v0/tck/scenario/{subdir}_in_{nonce:016x}");
    let out_service = format!("uprotocol/v0/tck/scenario/{subdir}_out_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let route = scenario.protected_route()?;
    let encoding_id = route.protected_encoding.0;
    let data_id = route.declared_data_id.raw;

    let (second_nonce, second_uuid) = match case {
        BlackChannelCase::CancelBeforeExposure | BlackChannelCase::CancelAfterExposure => {
            let n2 = next_fresh_nonce();
            (Some(n2), Some(fresh_uuid_v7(n2)?))
        }
        _ => (None, None),
    };

    let (tx_mode, ingress_mode, egress_mode, rx_mode) = match case {
        BlackChannelCase::Positive => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::Forward,
            QmEgressMode::Forward { expected_frames: 1 },
            ReceiverMode::E2e {
                nonce,
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                declared: topic.clone(),
                expected_encoding: encoding_id,
                declared_data_id: Some(data_id),
                expect_bitflip: false,
            },
        ),
        BlackChannelCase::BitFlip => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::BitFlipOnClassic,
            QmEgressMode::Forward { expected_frames: 1 },
            ReceiverMode::E2e {
                nonce,
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                declared: topic.clone(),
                expected_encoding: encoding_id,
                declared_data_id: Some(data_id),
                expect_bitflip: true,
            },
        ),
        BlackChannelCase::KeyMutation => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::KeyMutationOnClassic,
            QmEgressMode::ExpectZero {
                require_malformed_drop: true,
            },
            ReceiverMode::E2eDrainZero {
                declared: topic.clone(),
            },
        ),
        BlackChannelCase::UnknownMetadata => (
            SenderMode::E2eUnknownMetadata {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
            },
            QmIngressMode::UnknownMetadata,
            QmEgressMode::ExpectZero {
                require_malformed_drop: false,
            },
            ReceiverMode::E2eDrainZero {
                declared: topic.clone(),
            },
        ),
        BlackChannelCase::WithheldRelease => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::WithheldRelease,
            QmEgressMode::ExpectZero {
                require_malformed_drop: false,
            },
            ReceiverMode::E2eDrainZero {
                declared: topic.clone(),
            },
        ),
        BlackChannelCase::CancelBeforeExposure => {
            let n2 = second_nonce.ok_or("missing second nonce for CancelBeforeExposure")?;
            let u2 = second_uuid.ok_or("missing second uuid for CancelBeforeExposure")?;
            (
                SenderMode::E2eSequence {
                    first_uuid_msb: uuid.msb(),
                    first_uuid_lsb: uuid.lsb(),
                    second_uuid_msb: u2.msb(),
                    second_uuid_lsb: u2.lsb(),
                    second_nonce: n2,
                    wait_send_second: send_second.clone(),
                    sent_second_file: sent_second.clone(),
                },
                QmIngressMode::CancelBeforeExposure {
                    send_second_file: send_second,
                    wait_sent_second: sent_second,
                },
                QmEgressMode::Forward { expected_frames: 1 },
                ReceiverMode::E2eSequence {
                    first_nonce: nonce,
                    first_uuid_msb: uuid.msb(),
                    first_uuid_lsb: uuid.lsb(),
                    second_nonce: n2,
                    second_uuid_msb: u2.msb(),
                    second_uuid_lsb: u2.lsb(),
                    declared: topic.clone(),
                    expected_encoding: encoding_id,
                    declared_data_id: Some(data_id),
                    expect_first_frame: false,
                },
            )
        }
        BlackChannelCase::CancelAfterExposure => {
            let n2 = second_nonce.ok_or("missing second nonce for CancelAfterExposure")?;
            let u2 = second_uuid.ok_or("missing second uuid for CancelAfterExposure")?;
            (
                SenderMode::E2eSequence {
                    first_uuid_msb: uuid.msb(),
                    first_uuid_lsb: uuid.lsb(),
                    second_uuid_msb: u2.msb(),
                    second_uuid_lsb: u2.lsb(),
                    second_nonce: n2,
                    wait_send_second: send_second.clone(),
                    sent_second_file: sent_second.clone(),
                },
                QmIngressMode::CancelAfterExposure {
                    send_second_file: send_second,
                    wait_sent_second: sent_second,
                },
                QmEgressMode::Forward { expected_frames: 2 },
                ReceiverMode::E2eSequence {
                    first_nonce: nonce,
                    first_uuid_msb: uuid.msb(),
                    first_uuid_lsb: uuid.lsb(),
                    second_nonce: n2,
                    second_uuid_msb: u2.msb(),
                    second_uuid_lsb: u2.lsb(),
                    declared: topic.clone(),
                    expected_encoding: encoding_id,
                    declared_data_id: Some(data_id),
                    expect_first_frame: true,
                },
            )
        }
        BlackChannelCase::ForcedClassicFallbackOnLoan => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::ForcedClassicFallbackOnLoan,
            QmEgressMode::ExpectZero {
                require_malformed_drop: false,
            },
            ReceiverMode::E2eDrainZero {
                declared: topic.clone(),
            },
        ),
        BlackChannelCase::TraitPathRefusal => (
            SenderMode::E2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                inject_bitflip: false,
            },
            QmIngressMode::IngressTraitRefusal,
            QmEgressMode::ExpectZero {
                require_malformed_drop: false,
            },
            ReceiverMode::E2eDrainZero {
                declared: topic.clone(),
            },
        ),
    };

    let rx_spec = SafetyReceiverSpec {
        mode: rx_mode,
        origin: STREAMER_RECEIVER_ORIGIN,
        root: out_root.clone(),
        service: out_service.clone(),
        ready_file: receiver_ready.clone(),
        wait_sender_ready: streamer_out_ready.clone(),
        connected_file: egress_connected.clone(),
        wait_sent: forwarded.clone(),
        done_file: receiver_done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: BLACK_CHANNEL_WORKER_MS,
    };

    let egress_spec = QmStreamerEgressSpec {
        mode: egress_mode,
        egress_origin: STREAMER_EGRESS_ORIGIN,
        egress_root: out_root,
        egress_service: out_service,
        topic: topic.clone(),
        encoding_id,
        zenoh_local_authority: format!("{}.qm-egress", topic.authority),
        wait_receiver_ready: receiver_ready,
        zenoh_ready_file: zenoh_ready.clone(),
        streamer_egress_ready_file: streamer_out_ready,
        wait_egress_connected: egress_connected,
        wait_ingress_done: ingress_done.clone(),
        forwarded_file: forwarded,
        wait_receiver_done: receiver_done.clone(),
        cancel_file: cancel_str.clone(),
        timeout_ms: BLACK_CHANNEL_WORKER_MS,
    };

    let ingress_spec = QmStreamerIngressSpec {
        mode: ingress_mode,
        ingress_origin: STREAMER_INGRESS_ORIGIN,
        ingress_root: in_root.clone(),
        ingress_service: in_service.clone(),
        topic: topic.clone(),
        encoding_id,
        zenoh_local_authority: format!("{}.qm-ingress", topic.authority),
        wait_zenoh_ready: zenoh_ready,
        streamer_ingress_ready_file: streamer_in_ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        ingress_connected_file: ingress_connected.clone(),
        wait_sent: sent.clone(),
        ingress_done_file: ingress_done,
        sender_done_file: sender_done.clone(),
        wait_receiver_done: receiver_done,
        cancel_file: cancel_str.clone(),
        timeout_ms: BLACK_CHANNEL_WORKER_MS,
    };

    let tx_spec = SafetySenderSpec {
        mode: tx_mode,
        origin: SENDER_ORIGIN,
        root: in_root,
        service: in_service,
        wait_ready: streamer_in_ready,
        sender_ready_file: sender_ready,
        wait_connected: ingress_connected,
        sent_file: sent,
        wait_done: sender_done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: BLACK_CHANNEL_WORKER_MS,
    };

    let (rx, egress, ingress, tx) = run_black_channel_quad(
        bin,
        &cancel,
        BlackChannelSpecs {
            rx: &rx_spec,
            egress: &egress_spec,
            ingress: &ingress_spec,
            tx: &tx_spec,
        },
        any_worker_started,
    )?;
    Ok(BlackChannelExchange {
        nonce,
        second_nonce,
        expected_uuid: uuid,
        second_uuid,
        encoding_id,
        expected_data_id: data_id,
        tx,
        ingress,
        egress,
        rx,
    })
}

fn run_black_channel_subcase(
    bin: &Path,
    tmp: &PrivateTempDir,
    spec: &MatrixRowSpec,
    scenario: &ScenarioConfig,
    sub: &ScenarioSubcase,
    any_worker_started: &mut bool,
) -> Result<SubcaseObservation, String> {
    let catalog_sub = spec
        .required_subcases
        .iter()
        .find(|req| req.id == sub.id)
        .ok_or_else(|| format!("subcase '{}' not found in catalog row {}", sub.id, spec.id))?;
    let SubcaseKind::PositiveDelivery {
        protection: catalog_protection,
        expected_encoding_id: catalog_encoding,
        ..
    } = catalog_sub.kind
    else {
        return Err(format!(
            "subcase '{}' is not positive in catalog row {}",
            sub.id, spec.id
        ));
    };
    if sub.protection.to_catalog_protection() != catalog_protection || sub.hop_ids.len() != 2 {
        return Err(format!(
            "black-channel subcase '{}' contract mismatch (hops={})",
            sub.id,
            sub.hop_ids.len()
        ));
    }

    let ex = run_black_channel_exchange(
        bin,
        tmp,
        scenario,
        BlackChannelRequest {
            subdir: "m08_pos",
            status_prefix: &sub.status_prefix,
            case: BlackChannelCase::Positive,
        },
        any_worker_started,
    )?;

    if let Some(expected_enc) = catalog_encoding
        && ex.encoding_id != expected_enc
    {
        return Err(format!(
            "subcase '{}' encoding 0x{:04x} violates catalog encoding 0x{expected_enc:04x}",
            sub.id, ex.encoding_id
        ));
    }

    let expected = encode_plain_status_wire(&sub.status_prefix, ex.nonce)?;
    let expected_wire_len = expected
        .len()
        .checked_add(catalog_protection.envelope_overhead_bytes())
        .ok_or_else(|| format!("subcase '{}' wire length overflow", sub.id))?;
    let expected_wire_u32 = u32::try_from(expected_wire_len).unwrap_or(u32::MAX);

    let ingress_hop = HopInstrumentation {
        hop_id: sub.hop_ids[0].clone(),
        sender_origin: ex.tx.origin,
        receiver_origin: ex.ingress.ingress_origin,
        tx_prepare_calls: ex.tx.tx_counters.prepare_tx_calls,
        tx_reserve_calls: ex.tx.tx_counters.reserve_calls,
        tx_slot_mut_calls: ex.tx.tx_counters.slot_mut_calls,
        tx_commit_calls: ex.tx.tx_counters.commit_calls,
        tx_abort_calls: ex.tx.tx_counters.abort_calls,
        rx_prepare_calls: ex.ingress.ingress_rx_counters.prepare_rx_calls,
        rx_poll_hits: ex.ingress.ingress_rx_counters.poll_hits,
        rx_payload_borrow_calls: ex.ingress.ingress_rx_counters.payload_borrow_calls,
        rx_copy_payload_into_calls: ex.ingress.ingress_rx_counters.copy_payload_into_calls,
        rx_held_evidence_calls: ex.ingress.ingress_rx_counters.lease_evidence_held_calls,
        rx_source_access_evidence_calls: ex
            .ingress
            .ingress_rx_counters
            .lease_evidence_source_access_calls,
        rx_release_calls: ex.ingress.ingress_rx_counters.release_calls,
        tx_hot_alloc_calls: ex.tx.hot_alloc_calls,
        rx_hot_alloc_calls: ex.ingress.shm_hot_alloc_calls,
        tx_cold_alloc_calls: ex.tx.cold_alloc_calls,
        rx_cold_alloc_calls: ex.ingress.cold_alloc_calls,
        held_pointer_identity: None,
    };
    let egress_hop = HopInstrumentation {
        hop_id: sub.hop_ids[1].clone(),
        sender_origin: ex.egress.egress_origin,
        receiver_origin: ex.rx.origin,
        tx_prepare_calls: ex.egress.egress_tx_counters.prepare_tx_calls,
        tx_reserve_calls: ex.egress.egress_tx_counters.reserve_calls,
        tx_slot_mut_calls: ex.egress.egress_tx_counters.slot_mut_calls,
        tx_commit_calls: ex.egress.egress_tx_counters.commit_calls,
        tx_abort_calls: ex.egress.egress_tx_counters.abort_calls,
        rx_prepare_calls: ex.rx.rx_counters.prepare_rx_calls,
        rx_poll_hits: ex.rx.rx_counters.poll_hits,
        rx_payload_borrow_calls: ex.rx.rx_counters.payload_borrow_calls,
        rx_copy_payload_into_calls: ex.rx.rx_counters.copy_payload_into_calls,
        rx_held_evidence_calls: ex.rx.rx_counters.lease_evidence_held_calls,
        rx_source_access_evidence_calls: ex.rx.rx_counters.lease_evidence_source_access_calls,
        rx_release_calls: ex.rx.rx_counters.release_calls,
        tx_hot_alloc_calls: ex.egress.shm_hot_alloc_calls,
        rx_hot_alloc_calls: ex.rx.hot_alloc_calls,
        tx_cold_alloc_calls: ex.egress.cold_alloc_calls,
        rx_cold_alloc_calls: ex.rx.cold_alloc_calls,
        held_pointer_identity: ex.rx.held_pointer_identity,
    };

    if ex.rx.delivered == 0 && ex.rx.refusal == "expired_ttl" {
        return Ok(SubcaseObservation {
            subcase_id: sub.id.clone(),
            observed_sent: 1,
            expected_payload_bytes: expected,
            deliveries: Vec::new(),
            hop_instrumentation: vec![ingress_hop, egress_hop],
            frame_observations: Vec::new(),
            qm_restart: None,
            observed_egress_bytes: 0,
            observed_encoding_id: ex.rx.encoding,
            expected_data_id: Some(ex.expected_data_id),
            observed_data_id: ex.rx.data_id,
            observed_refusal_cause: Some(RefusalCause::ExpiredTtl),
            replay_window: None,
            black_channel_frames: None,
        });
    }

    if ex.tx.committed != 1
        || ex.ingress.forwarded != 1
        || ex.ingress.forwarded_payload_bytes != Some(expected_wire_u32)
        || !ex.ingress.lease_released_before_await
        || !ex.ingress.kernel_slots_clean
        || ex.ingress.classic_send_calls != 1
        || ex
            .ingress
            .ingress_rx_counters
            .prepare_rx_source_access_calls
            == 0
        || ex.ingress.ingress_rx_counters.prepare_rx_held_calls != 0
        || ex.ingress.ingress_rx_counters.copy_payload_into_calls != 1
        || ex.ingress.ingress_rx_counters.payload_borrow_calls != 0
        || ex
            .ingress
            .ingress_rx_counters
            .lease_evidence_source_access_calls
            == 0
        || ex.ingress.ingress_rx_counters.lease_evidence_held_calls != 0
        || ex.egress.forwarded != 1
        || ex.egress.processed != 1
        || ex.egress.inbox_received != 1
        || ex.egress.remaining_queued != 0
        || ex.egress.malformed_dropped != 0
        || ex.egress.inbox_dropped_full != 0
        || !ex.egress.kernel_slots_clean
        || ex.rx.delivered != 1
        || ex.rx.refusal != "none"
        || ex.rx.rx_counters.copy_payload_into_calls != 0
        || ex.rx.rx_counters.payload_borrow_calls != 1
        || ex.rx.rx_counters.lease_evidence_held_calls == 0
        || ex.rx.rx_counters.lease_evidence_source_access_calls != 0
        || ex.tx.encoding != ex.encoding_id
        || ex.rx.encoding != Some(ex.encoding_id)
        || ex.tx.data_id != Some(ex.expected_data_id)
        || ex.rx.data_id != Some(ex.expected_data_id)
        || ex.tx.tx_counters.committed_payload_bytes != expected_wire_len
        || ex.egress.egress_tx_counters.committed_payload_bytes != expected_wire_len
    {
        return Err(format!(
            "black-channel subcase '{}' verification failed (egress_fwd={}, egress_proc={}, inbox_rx={}, rem_q={}, drop_full={})",
            sub.id,
            ex.egress.forwarded,
            ex.egress.processed,
            ex.egress.inbox_received,
            ex.egress.remaining_queued,
            ex.egress.inbox_dropped_full
        ));
    }

    let first_shm_egress_bytes = decode_hex(&ex.tx.egress_hex)?;
    let last_shm_ingress_bytes = decode_hex(&ex.rx.ingress_hex)?;
    let first_outer_metadata_bytes = decode_hex(&ex.tx.meta_hex)?;
    let last_outer_metadata_bytes = decode_hex(&ex.rx.meta_hex)?;
    let expected_topic = scenario.topic_uri()?;
    let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
    let header_len = FrameKind::Topic.header_size();

    if first_shm_egress_bytes.len() != expected_wire_len
        || last_shm_ingress_bytes.len() != expected_wire_len
        || first_shm_egress_bytes != last_shm_ingress_bytes
        || first_shm_egress_bytes.get(header_len..) != Some(expected.as_slice())
    {
        return Err(format!(
            "black-channel subcase '{}' frame binding mismatch (expected_wire_len={expected_wire_len}, tx_len={}, rx_len={})",
            sub.id,
            first_shm_egress_bytes.len(),
            last_shm_ingress_bytes.len()
        ));
    }

    verify_m08_prefault_e2e_frame(
        &M08PreFaultExpectation {
            topic: &expected_topic,
            uuid: ex.expected_uuid,
            encoding_id: ex.encoding_id,
            ttl_ms: scenario.route.ttl_ms,
            data_id: DataId::new(ex.expected_data_id),
            stamp: expected_stamp,
            inner_payload: &expected,
            allow_unknown_meta_suffix: false,
        },
        &first_shm_egress_bytes,
        &first_outer_metadata_bytes,
    )
    .map_err(|err| {
        format!(
            "black-channel subcase '{}' E2E/meta check failed: {err}",
            sub.id
        )
    })?;
    if scenario.verify_outer_metadata_equality
        && (first_outer_metadata_bytes.is_empty()
            || first_outer_metadata_bytes != last_outer_metadata_bytes)
    {
        return Err(format!(
            "black-channel subcase '{}' outer metadata diverged across QM streamer",
            sub.id
        ));
    }

    Ok(SubcaseObservation {
        subcase_id: sub.id.clone(),
        observed_sent: 1,
        expected_payload_bytes: expected,
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{}", ex.rx.pid),
            observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
        }],
        hop_instrumentation: vec![ingress_hop, egress_hop],
        frame_observations: Vec::new(),
        qm_restart: None,
        observed_egress_bytes: expected_wire_len,
        observed_encoding_id: ex.rx.encoding,
        expected_data_id: Some(ex.expected_data_id),
        observed_data_id: ex.rx.data_id,
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: Some(BlackChannelFrameEvidence {
            first_shm_egress_bytes,
            last_shm_ingress_bytes,
            first_outer_metadata_bytes,
            last_outer_metadata_bytes,
        }),
    })
}

struct M08PreFaultExpectation<'a> {
    topic: &'a UUri,
    uuid: UUID,
    encoding_id: u16,
    ttl_ms: u32,
    data_id: DataId,
    stamp: SequenceStamp,
    inner_payload: &'a [u8],
    allow_unknown_meta_suffix: bool,
}

fn verify_m08_prefault_e2e_frame(
    exp: &M08PreFaultExpectation<'_>,
    frame_bytes: &[u8],
    meta_bytes: &[u8],
) -> Result<(), String> {
    let expected_wire_len = exp
        .inner_payload
        .len()
        .checked_add(FrameKind::Topic.header_size())
        .ok_or("pre-fault E2E wire length overflow")?;
    if frame_bytes.len() != expected_wire_len {
        return Err(format!(
            "pre-fault frame length {} != expected {expected_wire_len}",
            frame_bytes.len()
        ));
    }
    let declared = [exp.data_id];
    let verified =
        E2eProfile1::verify_serialized(FrameKind::Topic, exp.data_id, &declared, frame_bytes)
            .map_err(|err| {
                format!(
                    "E2eProfile1::verify_serialized failed: {err:?} ({:?})",
                    err.to_status_code()
                )
            })?;
    if verified.frame_kind() != FrameKind::Topic {
        return Err(format!(
            "verified frame kind {:?} != Topic",
            verified.frame_kind()
        ));
    }
    if verified.data_id() != exp.data_id {
        return Err(format!(
            "verified DataId 0x{:08x} != expected 0x{:08x}",
            verified.data_id().raw,
            exp.data_id.raw
        ));
    }
    if verified.stamp() != exp.stamp {
        return Err(format!(
            "verified stamp counter={} != expected counter={}",
            verified.stamp().counter.get(),
            exp.stamp.counter.get()
        ));
    }
    if verified.payload() != exp.inner_payload {
        return Err(format!(
            "verified plaintext payload mismatch (observed={} expected={})",
            verified.payload().len(),
            exp.inner_payload.len()
        ));
    }

    let decoded_meta = QmProtobufAttributesCodec::CURRENT
        .decode(meta_bytes)
        .map_err(|err| format!("outer metadata decode failed: {err}"))?;
    decoded_meta
        .validate(true)
        .map_err(|err| format!("outer metadata invalid: {err}"))?;
    if decoded_meta.kind() != UMessageType::Publish
        || decoded_meta.id() != exp.uuid
        || decoded_meta.source() != exp.topic
        || decoded_meta.encoding() != Some(EncodingId(exp.encoding_id))
        || decoded_meta.ttl() != exp.ttl_ms
        || decoded_meta.priority() != UPriority::CS1.to_i32()
    {
        return Err("outer UAttributes field mismatch against expected M08 route".to_owned());
    }

    let mut canonical_meta = Vec::new();
    QmProtobufAttributesCodec::CURRENT
        .encode(&decoded_meta, &mut canonical_meta)
        .map_err(|err| format!("outer metadata canonical re-encode failed: {err}"))?;
    if exp.allow_unknown_meta_suffix {
        if meta_bytes.len() <= canonical_meta.len() || !meta_bytes.starts_with(&canonical_meta) {
            return Err(format!(
                "unknown-metadata outer metadata not canonical base + suffix (obs={} canon={})",
                meta_bytes.len(),
                canonical_meta.len()
            ));
        }
        verify_unknown_uattributes_suffix(&meta_bytes[canonical_meta.len()..])?;
    } else if meta_bytes != canonical_meta.as_slice() {
        return Err(format!(
            "outer metadata non-canonical (obs={} canon={})",
            meta_bytes.len(),
            canonical_meta.len()
        ));
    }

    let route_cfg =
        ProtectedRouteConfig::for_publish_topic(exp.topic.clone(), EncodingId(exp.encoding_id))?;
    let admitted = admit_protected_publish_frame_at(
        &route_cfg,
        exp.uuid,
        exp.stamp,
        meta_bytes,
        frame_bytes,
        EpochMs::from_millis(exp.uuid.timestamp_ms()),
    )
    .map_err(|err| {
        format!(
            "pre-fault protected admission failed ({}): {err}",
            err.tag()
        )
    })?;
    if admitted.data_id != exp.data_id
        || admitted.encoding != EncodingId(exp.encoding_id)
        || admitted.inner_bytes != exp.inner_payload
    {
        return Err("pre-fault admitted frame disagreed with expected DataId/payload".to_owned());
    }
    Ok(())
}

fn verify_exact_single_bit_flip(before: &[u8], after: &[u8], expected_offset: usize) -> bool {
    if before.is_empty() || before.len() != after.len() {
        return false;
    }
    let mut diffs = Vec::new();
    for (idx, (&a, &b)) in before.iter().zip(after.iter()).enumerate() {
        if a != b {
            diffs.push((idx, a ^ b));
        }
    }
    diffs.len() == 1 && diffs[0].0 == expected_offset && diffs[0].1.count_ones() == 1
}

fn run_black_channel_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let expected_topic = scenario.topic_uri()?;
    match fault.kind {
        ScenarioFaultKind::BitFlip => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_bf",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::BitFlip,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let expected_id = DataId::new(ex.expected_data_id);
            let expected_wire_len = expected_inner
                .len()
                .checked_add(SubcaseProtection::E2eProfile1.envelope_overhead_bytes())
                .ok_or("bitflip wire length overflow")?;
            let flip_offset = topic_payload_flip_offset();
            let tx_frame = decode_hex(&ex.tx.egress_hex)?;
            let rx_frame = decode_hex(&ex.rx.ingress_hex)?;
            let tx_meta = decode_hex(&ex.tx.meta_hex)?;
            let rx_meta = decode_hex(&ex.rx.meta_hex)?;

            let (pre_flip_bytes, post_flip_bytes, ingress_record_matches) =
                match ex.ingress.bit_flip.as_ref() {
                    Some(rec) => {
                        let before = decode_hex(&rec.before_payload_hex)?;
                        let after = decode_hex(&rec.after_payload_hex)?;
                        let matches = before == tx_frame
                            && after == rx_frame
                            && rec.expected_flip_offset == flip_offset;
                        (before, after, matches)
                    }
                    None => (tx_frame, rx_frame, false),
                };

            let pre_flip_e2e = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: expected_id,
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: false,
                },
                &pre_flip_bytes,
                &tx_meta,
            );
            let declared = [expected_id];
            let post_flip_verify = E2eProfile1::verify_serialized(
                FrameKind::Topic,
                expected_id,
                &declared,
                &post_flip_bytes,
            );
            let post_flip_corrupt_ok = matches!(post_flip_verify, Err(E2eError::Corrupt));
            let meta_unchanged_ok = !tx_meta.is_empty() && tx_meta == rx_meta;
            let exact_flip_ok = pre_flip_e2e.is_ok()
                && post_flip_corrupt_ok
                && pre_flip_bytes.len() == expected_wire_len
                && verify_exact_single_bit_flip(&pre_flip_bytes, &post_flip_bytes, flip_offset)
                && ingress_record_matches
                && meta_unchanged_ok;

            let rejected = exact_flip_ok
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.forwarded == 1
                && ex.ingress.forwarded_payload_bytes
                    == Some(u32::try_from(expected_wire_len).unwrap_or(u32::MAX))
                && ex.ingress.lease_released_before_await
                && ex.ingress.classic_send_calls == 1
                && ex
                    .ingress
                    .ingress_rx_counters
                    .prepare_rx_source_access_calls
                    >= 1
                && ex.ingress.ingress_rx_counters.prepare_rx_held_calls == 0
                && ex.ingress.ingress_rx_counters.poll_hits == 1
                && ex.ingress.ingress_rx_counters.release_calls == 1
                && ex.ingress.kernel_slots_clean
                && ex.egress.forwarded == 1
                && ex.egress.processed == 1
                && ex.egress.inbox_received == 1
                && ex.egress.remaining_queued == 0
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.committed_payload_bytes == expected_wire_len
                && ex.egress.kernel_slots_clean
                && ex.rx.delivered == 0
                && ex.rx.refusal == "invalid_e2e_integrity"
                && ex.rx.rx_counters.poll_hits == 1
                && ex.rx.rx_counters.release_calls == 1
                && ex.rx.rx_counters.lease_evidence_held_calls >= 1;

            let pre_diag = match &pre_flip_e2e {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            let post_diag = match post_flip_verify {
                Ok(_) => "Ok(unexpected)".to_owned(),
                Err(err) => format!("Err({err:?})"),
            };

            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::BitFlip,
                injected_events: 1,
                observed_deliveries: ex.rx.delivered,
                observed_egress_bytes: post_flip_bytes.len(),
                observed_refusal_cause: rejected.then_some(RefusalCause::InvalidE2eIntegrity),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: Some(BitFlipEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    source_frame_bytes: pre_flip_bytes,
                    corrupted_frame_bytes: post_flip_bytes,
                    expected_flip_offset: flip_offset,
                    source_outer_metadata_bytes: tx_meta,
                    observed_outer_metadata_bytes: rx_meta,
                }),
                pre_fault_e2e: None,
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 Classic Zenoh bit-flip pre_flip_e2e={pre_diag} post_flip_e2e={post_diag} exact_flip={exact_flip_ok} forwarded={} inbox_rx={} rx_refusal={}",
                    ex.egress.forwarded, ex.egress.inbox_received, ex.rx.refusal
                ),
            })
        }
        ScenarioFaultKind::KeyMutation => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_km",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::KeyMutation,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let tx_meta_bytes = decode_hex(&ex.tx.meta_hex)?;
            let tx_frame_bytes = decode_hex(&ex.tx.egress_hex)?;
            let pre_fault_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: false,
                },
                &tx_frame_bytes,
                &tx_meta_bytes,
            );
            let orig_attrs = QmProtobufAttributesCodec::CURRENT
                .decode(&tx_meta_bytes)
                .map_err(|err| format!("KeyMutation tx meta decode failed: {err}"))?;

            let mut key_evidence: Option<KeyMutationEvidence> = None;
            let mut exact_key_cause_ok = false;
            let witness = ex.egress.key_only_witness.as_ref();

            if let (Some(km), Some(tap)) = (
                ex.ingress.key_mutation.as_ref(),
                ex.egress.wire_tap_frame.as_ref(),
            ) && let Ok(pub_meta_bytes) = decode_hex(&km.published_metadata_hex)
            {
                let tap_matches_published = tap.key_expr == km.published_key_expr
                    && tap.metadata_hex == km.published_metadata_hex
                    && tap.payload_len == tx_frame_bytes.len()
                    && tap.payload_hex == ex.tx.egress_hex
                    && km.published_payload_len == tx_frame_bytes.len();
                let route_key_ok = build_publish_key_expr(
                    &km.local_authority,
                    UMessageType::Publish,
                    &expected_topic,
                    None,
                )
                .is_ok_and(|route_key| route_key == km.published_key_expr);
                let witness_ok = witness.is_some_and(|w| {
                    w.delivered == 1
                        && w.malformed_dropped == 0
                        && w.observed_wire_priority == Some(orig_attrs.priority())
                        && w.observed_metadata_hex == km.published_metadata_hex
                        && w.observed_payload_hex == ex.tx.egress_hex
                        && w.metadata_canonical
                        && w.source_differed
                });

                let mut derived_expected_key = String::new();
                if let Ok(decoded_attrs) =
                    QmProtobufAttributesCodec::CURRENT.decode(&pub_meta_bytes)
                    && decoded_attrs.validate(true).is_ok()
                {
                    let mut canonical_pub_meta = Vec::new();
                    let canonical_pub_meta_ok = QmProtobufAttributesCodec::CURRENT
                        .encode(&decoded_attrs, &mut canonical_pub_meta)
                        .is_ok()
                        && canonical_pub_meta.as_slice() == pub_meta_bytes.as_slice();
                    let non_key_fields_match = decoded_attrs.kind() == UMessageType::Publish
                        && km.published_kind == UMessageType::Publish.as_wire_u8()
                        && decoded_attrs.id() == orig_attrs.id()
                        && decoded_attrs.priority() == orig_attrs.priority()
                        && decoded_attrs.priority() == km.published_priority
                        && decoded_attrs.ttl() == orig_attrs.ttl()
                        && decoded_attrs.encoding() == orig_attrs.encoding()
                        && decoded_attrs.sink() == orig_attrs.sink()
                        && decoded_attrs.permission_level() == orig_attrs.permission_level()
                        && decoded_attrs.traceparent() == orig_attrs.traceparent()
                        && decoded_attrs.request_id() == orig_attrs.request_id()
                        && decoded_attrs.commstatus() == orig_attrs.commstatus();
                    if let Ok(expected_key) = build_publish_key_expr(
                        &km.local_authority,
                        decoded_attrs.kind(),
                        decoded_attrs.source(),
                        decoded_attrs.sink(),
                    ) {
                        derived_expected_key = expected_key.clone();
                        exact_key_cause_ok = tap_matches_published
                            && route_key_ok
                            && canonical_pub_meta_ok
                            && witness_ok
                            && non_key_fields_match
                            && decoded_attrs.source() != orig_attrs.source()
                            && km.expected_key_expr.as_deref() == Some(expected_key.as_str())
                            && km.published_key_expr != expected_key;
                    }
                }

                key_evidence = Some(KeyMutationEvidence {
                    published_key_expr: km.published_key_expr.clone(),
                    expected_key_expr: km.expected_key_expr.clone().unwrap_or(derived_expected_key),
                    published_priority: km.published_priority,
                    published_metadata_bytes: pub_meta_bytes,
                    malformed_dropped: ex.egress.malformed_dropped,
                    observed_wire_priority: witness.and_then(|w| w.observed_wire_priority),
                    key_only_witness_delivered: witness.map_or(0, |w| w.delivered),
                    key_only_witness_malformed_dropped: witness.map_or(0, |w| w.malformed_dropped),
                });
            }

            let rejected = pre_fault_check.is_ok()
                && exact_key_cause_ok
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.forwarded == 1
                && ex.ingress.lease_released_before_await
                && ex.ingress.classic_send_calls == 1
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 1
                && ex.egress.inbox_received == 0
                && ex.egress.processed == 0
                && ex.egress.forwarded == 0
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.commit_calls == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.unexpected_egress_bytes == 0;
            let pre_diag = match &pre_fault_check {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::KeyMutation,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: rejected.then_some(RefusalCause::KeyMismatch),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: key_evidence,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    frame_bytes: tx_frame_bytes,
                    outer_metadata_bytes: tx_meta_bytes,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 key mutation pre_fault_e2e={pre_diag} exact_key_cause={exact_key_cause_ok} malformed_dropped={} witness_deliv={} witness_drop={} egress_forwarded={} rx_unexpected={}",
                    ex.egress.malformed_dropped,
                    witness.map_or(0, |w| w.delivered),
                    witness.map_or(0, |w| w.malformed_dropped),
                    ex.egress.forwarded,
                    ex.rx.unexpected_deliveries
                ),
            })
        }
        ScenarioFaultKind::UnknownMetadata => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_um",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::UnknownMetadata,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let tx_frame_bytes = decode_hex(&ex.tx.egress_hex)?;
            let tx_meta_bytes = decode_hex(&ex.tx.meta_hex)?;
            let pre_fault_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: true,
                },
                &tx_frame_bytes,
                &tx_meta_bytes,
            );
            let rejected = pre_fault_check.is_ok()
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.ingress_rx_counters.poll_hits == 1
                && ex.ingress.ingress_rx_counters.copy_payload_into_calls == 1
                && ex.ingress.ingress_rx_counters.release_calls == 1
                && ex.ingress.forwarded == 0
                && ex.ingress.classic_send_calls == 0
                && ex.ingress.refusal == "metadata_rejected"
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 0
                && ex.egress.processed == 0
                && ex.egress.forwarded == 0
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.commit_calls == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.unexpected_egress_bytes == 0;
            let pre_diag = match &pre_fault_check {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::UnknownMetadata,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: rejected.then_some(RefusalCause::MetadataRejected),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    frame_bytes: tx_frame_bytes,
                    outer_metadata_bytes: tx_meta_bytes,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 unknown metadata pre_fault_e2e={pre_diag} refusal={} classic_sends={} egress_forwarded={}",
                    ex.ingress.refusal, ex.ingress.classic_send_calls, ex.egress.forwarded
                ),
            })
        }
        ScenarioFaultKind::WithheldRelease => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_wr",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::WithheldRelease,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let tx_frame_bytes = decode_hex(&ex.tx.egress_hex)?;
            let tx_meta_bytes = decode_hex(&ex.tx.meta_hex)?;
            let pre_fault_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: false,
                },
                &tx_frame_bytes,
                &tx_meta_bytes,
            );
            let rejected = pre_fault_check.is_ok()
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.ingress_rx_counters.poll_hits == 1
                && ex.ingress.ingress_rx_counters.copy_payload_into_calls == 1
                && ex.ingress.ingress_rx_counters.release_calls == 0
                && ex.ingress.forwarded == 0
                && ex.ingress.classic_send_calls == 0
                && ex.ingress.refusal == "ingress_release_withheld"
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 0
                && ex.egress.processed == 0
                && ex.egress.forwarded == 0
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.commit_calls == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.unexpected_egress_bytes == 0;
            let pre_diag = match &pre_fault_check {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::WithheldRelease,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: rejected.then_some(RefusalCause::IngressReleaseWithheld),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    frame_bytes: tx_frame_bytes,
                    outer_metadata_bytes: tx_meta_bytes,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 withheld release pre_fault_e2e={pre_diag} refusal={} classic_sends={} slots_clean={}",
                    ex.ingress.refusal,
                    ex.ingress.classic_send_calls,
                    ex.ingress.kernel_slots_clean
                ),
            })
        }
        ScenarioFaultKind::CancelBeforeExposure => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_cb",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::CancelBeforeExposure,
                },
                any_worker_started,
            )?;
            let second_nonce = ex
                .second_nonce
                .ok_or("missing second nonce in CancelBeforeExposure exchange")?;
            let second_uuid = ex
                .second_uuid
                .ok_or("missing second uuid in CancelBeforeExposure exchange")?;
            let expected_f1 = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_f2 = encode_plain_status_wire(&fault.status_prefix, second_nonce)?;
            let first_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let second_stamp = e2e_stamp_for_nonce(second_nonce)?;
            let first_frame = decode_hex(
                ex.tx
                    .first_egress_hex
                    .as_deref()
                    .ok_or("missing frame-1 egress bytes in CancelBeforeExposure")?,
            )?;
            let first_meta = decode_hex(
                ex.tx
                    .first_meta_hex
                    .as_deref()
                    .ok_or("missing frame-1 metadata bytes in CancelBeforeExposure")?,
            )?;
            let second_frame = decode_hex(&ex.tx.egress_hex)?;
            let second_meta = decode_hex(&ex.tx.meta_hex)?;
            let pre_f1_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: first_stamp,
                    inner_payload: &expected_f1,
                    allow_unknown_meta_suffix: false,
                },
                &first_frame,
                &first_meta,
            );
            let pre_f2_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: second_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: second_stamp,
                    inner_payload: &expected_f2,
                    allow_unknown_meta_suffix: false,
                },
                &second_frame,
                &second_meta,
            );
            let observed_f2 = decode_hex(&ex.rx.inner_hex)?;
            let observed_uncertain =
                ex.ingress.post_cancel_exposure == Some(ObservedExposure::Uncertain);
            let ok = pre_f1_check.is_ok()
                && pre_f2_check.is_ok()
                && ex.tx.committed == 2
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.lease_released_before_await
                && ex.ingress.refusal == "cancelled_before_exposure"
                && ex.ingress.post_cancel_exposure == Some(ObservedExposure::NotExposed)
                && ex.ingress.cancelled_frame_dropped
                && ex.ingress.cancelled_frame_attempts == 1
                && ex.ingress.cancelled_frame_handoffs == 0
                && ex.ingress.aggregate_failed_loss_count == 1
                && ex.ingress.followup_ordinal == Some(1)
                && ex.ingress.classic_send_calls == 2
                && ex.ingress.classic_inner_zenoh_sends == 1
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 1
                && ex.egress.processed == 1
                && ex.egress.forwarded == 1
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.first_frame_observations == 0
                && ex.rx.first_inner_hex.is_none()
                && ex.rx.first_meta_hex.is_none()
                && ex.rx.first_ingress_hex.is_none()
                && ex.rx.delivered == 1
                && ex.rx.refusal == "none"
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.ingress_hex == ex.tx.egress_hex
                && ex.rx.meta_hex == ex.tx.meta_hex
                && observed_f2 == expected_f2;
            let pre_diag = match (&pre_f1_check, &pre_f2_check) {
                (Ok(()), Ok(())) => "Ok".to_owned(),
                (Err(e1), _) => format!("Err(f1:{e1})"),
                (_, Err(e2)) => format!("Err(f2:{e2})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::CancelBeforeExposure,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: ok.then_some(RefusalCause::CancelledBeforeExposure),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: Some(CancelRecoveryEvidence {
                    uncertain_exposure: observed_uncertain,
                    cancelled_frame_attempts: ex.ingress.cancelled_frame_attempts,
                    cancelled_frame_handoffs: ex.ingress.cancelled_frame_handoffs,
                    first_frame_receiver_observations: ex.rx.first_frame_observations,
                    aggregate_failed_loss_count: ex.ingress.aggregate_failed_loss_count,
                    kernel_slots_clean: ex.ingress.kernel_slots_clean
                        && ex.egress.kernel_slots_clean,
                    followup_deliveries: ex.rx.delivered,
                    first_frame_evidence: None,
                }),
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: first_stamp.counter.get(),
                    expected_payload_bytes: expected_f1,
                    frame_bytes: first_frame,
                    outer_metadata_bytes: first_meta,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 cancel-before-exposure pre_fault_e2e={pre_diag} refusal={} witness={:?} attempts={} handoffs={} first_rx={} aggregate_loss={} followup_rx={}",
                    ex.ingress.refusal,
                    ex.ingress.post_cancel_exposure,
                    ex.ingress.cancelled_frame_attempts,
                    ex.ingress.cancelled_frame_handoffs,
                    ex.rx.first_frame_observations,
                    ex.ingress.aggregate_failed_loss_count,
                    ex.rx.delivered
                ),
            })
        }
        ScenarioFaultKind::CancelAfterExposure => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_ca",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::CancelAfterExposure,
                },
                any_worker_started,
            )?;
            let second_nonce = ex
                .second_nonce
                .ok_or("missing second nonce in CancelAfterExposure exchange")?;
            let second_uuid = ex
                .second_uuid
                .ok_or("missing second uuid in CancelAfterExposure exchange")?;
            let expected_f1 = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_f2 = encode_plain_status_wire(&fault.status_prefix, second_nonce)?;
            let first_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let second_stamp = e2e_stamp_for_nonce(second_nonce)?;
            let first_frame = decode_hex(
                ex.tx
                    .first_egress_hex
                    .as_deref()
                    .ok_or("missing frame-1 egress bytes in CancelAfterExposure")?,
            )?;
            let first_meta = decode_hex(
                ex.tx
                    .first_meta_hex
                    .as_deref()
                    .ok_or("missing frame-1 metadata bytes in CancelAfterExposure")?,
            )?;
            let second_frame = decode_hex(&ex.tx.egress_hex)?;
            let second_meta = decode_hex(&ex.tx.meta_hex)?;
            let pre_f1_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: first_stamp,
                    inner_payload: &expected_f1,
                    allow_unknown_meta_suffix: false,
                },
                &first_frame,
                &first_meta,
            );
            let pre_f2_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: second_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: second_stamp,
                    inner_payload: &expected_f2,
                    allow_unknown_meta_suffix: false,
                },
                &second_frame,
                &second_meta,
            );
            let observed_f1_ok = ex
                .rx
                .first_inner_hex
                .as_deref()
                .and_then(|hex| decode_hex(hex).ok())
                .is_some_and(|bytes| bytes == expected_f1);
            let rx_first_frame = ex
                .rx
                .first_ingress_hex
                .as_deref()
                .and_then(|hex| decode_hex(hex).ok());
            let rx_first_meta = ex
                .rx
                .first_meta_hex
                .as_deref()
                .and_then(|hex| decode_hex(hex).ok());
            let observed_f1_wire_ok = rx_first_frame.as_deref() == Some(first_frame.as_slice());
            let observed_f1_meta_ok = rx_first_meta.as_deref() == Some(first_meta.as_slice());
            let observed_f2 = decode_hex(&ex.rx.inner_hex)?;
            let observed_uncertain =
                ex.ingress.post_cancel_exposure == Some(ObservedExposure::Uncertain);
            let ok = pre_f1_check.is_ok()
                && pre_f2_check.is_ok()
                && observed_f1_ok
                && observed_f1_wire_ok
                && observed_f1_meta_ok
                && ex.tx.committed == 2
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.lease_released_before_await
                && ex.ingress.refusal == "uncertain_after_exposure"
                && ex.ingress.post_cancel_exposure == Some(ObservedExposure::Uncertain)
                && ex.ingress.cancelled_frame_dropped
                && ex.ingress.cancelled_frame_attempts == 1
                && ex.ingress.cancelled_frame_handoffs == 1
                && ex.ingress.aggregate_failed_loss_count == 1
                && ex.ingress.followup_ordinal == Some(1)
                && ex.ingress.classic_send_calls == 2
                && ex.ingress.classic_inner_zenoh_sends == 2
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 2
                && ex.egress.processed == 2
                && ex.egress.forwarded == 2
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.first_frame_observations == 1
                && ex.rx.delivered == 1
                && ex.rx.refusal == "none"
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.ingress_hex == ex.tx.egress_hex
                && ex.rx.meta_hex == ex.tx.meta_hex
                && observed_f2 == expected_f2;
            let pre_diag = match (&pre_f1_check, &pre_f2_check) {
                (Ok(()), Ok(())) => "Ok".to_owned(),
                (Err(e1), _) => format!("Err(f1:{e1})"),
                (_, Err(e2)) => format!("Err(f2:{e2})"),
            };
            let first_frame_evidence = match (rx_first_frame, rx_first_meta) {
                (Some(last_shm_ingress_bytes), Some(last_outer_metadata_bytes)) => {
                    Some(BlackChannelFrameEvidence {
                        first_shm_egress_bytes: first_frame.clone(),
                        last_shm_ingress_bytes,
                        first_outer_metadata_bytes: first_meta.clone(),
                        last_outer_metadata_bytes,
                    })
                }
                _ => None,
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::CancelAfterExposure,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: ok.then_some(RefusalCause::UncertainAfterExposure),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: Some(CancelRecoveryEvidence {
                    uncertain_exposure: observed_uncertain,
                    cancelled_frame_attempts: ex.ingress.cancelled_frame_attempts,
                    cancelled_frame_handoffs: ex.ingress.cancelled_frame_handoffs,
                    first_frame_receiver_observations: ex.rx.first_frame_observations,
                    aggregate_failed_loss_count: ex.ingress.aggregate_failed_loss_count,
                    kernel_slots_clean: ex.ingress.kernel_slots_clean
                        && ex.egress.kernel_slots_clean,
                    followup_deliveries: ex.rx.delivered,
                    first_frame_evidence,
                }),
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: first_stamp.counter.get(),
                    expected_payload_bytes: expected_f1,
                    frame_bytes: first_frame,
                    outer_metadata_bytes: first_meta,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 cancel-after-exposure pre_fault_e2e={pre_diag} f1_wire={observed_f1_wire_ok} f1_meta={observed_f1_meta_ok} refusal={} witness={:?} attempts={} handoffs={} first_rx={} aggregate_loss={} followup_rx={}",
                    ex.ingress.refusal,
                    ex.ingress.post_cancel_exposure,
                    ex.ingress.cancelled_frame_attempts,
                    ex.ingress.cancelled_frame_handoffs,
                    ex.rx.first_frame_observations,
                    ex.ingress.aggregate_failed_loss_count,
                    ex.rx.delivered
                ),
            })
        }
        ScenarioFaultKind::ForcedClassicFallbackOnLoan => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_fb",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::ForcedClassicFallbackOnLoan,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let tx_frame_bytes = decode_hex(&ex.tx.egress_hex)?;
            let tx_meta_bytes = decode_hex(&ex.tx.meta_hex)?;
            let pre_fault_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: false,
                },
                &tx_frame_bytes,
                &tx_meta_bytes,
            );
            let rejected = pre_fault_check.is_ok()
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.forwarded == 0
                && ex
                    .ingress
                    .ingress_rx_counters
                    .prepare_rx_source_access_calls
                    == 1
                && ex.ingress.ingress_rx_counters.prepare_rx_held_calls == 0
                && ex.ingress.ingress_rx_counters.poll_calls == 0
                && ex.ingress.ingress_rx_counters.poll_hits == 0
                && ex.ingress.classic_send_calls == 0
                && ex.ingress.refusal == "native_to_net_disallowed"
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 0
                && ex.egress.processed == 0
                && ex.egress.forwarded == 0
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.commit_calls == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.unexpected_egress_bytes == 0;
            let pre_diag = match &pre_fault_check {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::ForcedClassicFallbackOnLoan,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: rejected.then_some(RefusalCause::NativeToNetDisallowed),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    frame_bytes: tx_frame_bytes,
                    outer_metadata_bytes: tx_meta_bytes,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 native fallback pre_fault_e2e={pre_diag} refusal={} rx_polls={} classic_sends={}",
                    ex.ingress.refusal,
                    ex.ingress.ingress_rx_counters.poll_calls,
                    ex.ingress.classic_send_calls
                ),
            })
        }
        ScenarioFaultKind::TraitPathRefusal => {
            let ex = run_black_channel_exchange(
                bin,
                tmp,
                scenario,
                BlackChannelRequest {
                    subdir: "m08_tr",
                    status_prefix: &fault.status_prefix,
                    case: BlackChannelCase::TraitPathRefusal,
                },
                any_worker_started,
            )?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let tx_frame_bytes = decode_hex(&ex.tx.egress_hex)?;
            let tx_meta_bytes = decode_hex(&ex.tx.meta_hex)?;
            let pre_fault_check = verify_m08_prefault_e2e_frame(
                &M08PreFaultExpectation {
                    topic: &expected_topic,
                    uuid: ex.expected_uuid,
                    encoding_id: ex.encoding_id,
                    ttl_ms: scenario.route.ttl_ms,
                    data_id: DataId::new(ex.expected_data_id),
                    stamp: expected_stamp,
                    inner_payload: &expected_inner,
                    allow_unknown_meta_suffix: false,
                },
                &tx_frame_bytes,
                &tx_meta_bytes,
            );
            let requested_ingress_access_class =
                requested_ingress_access_class_from_counters(&ex.ingress.ingress_rx_counters);
            let refused_ok = pre_fault_check.is_ok()
                && ex.tx.committed == 1
                && ex.tx.encoding == ex.encoding_id
                && ex.tx.data_id == Some(ex.expected_data_id)
                && ex.ingress.forwarded == 0
                && ex.ingress.classic_send_calls == 0
                && ex.ingress.kernel_slots_clean
                && ex.egress.malformed_dropped == 0
                && ex.egress.inbox_received == 0
                && ex.egress.processed == 0
                && ex.egress.forwarded == 0
                && ex.egress.remaining_queued == 0
                && ex.egress.inbox_dropped_full == 0
                && ex.egress.egress_tx_counters.commit_calls == 0
                && ex.egress.kernel_slots_clean
                && ex.rx.unexpected_deliveries == 0
                && ex.rx.unexpected_egress_bytes == 0
                && ex.ingress.refusal == "trait_path_refused"
                && ex.ingress.inherent_ready_probes >= 1
                && ex.ingress.refused_op == Some(TraitOp::Poll)
                && ex.ingress.refused_outcome == Some(TraitRefusalOutcome::PollReturnedError)
                && requested_ingress_access_class == Some(LoanAccessClass::SourceAccess)
                && ex.ingress.ingress_rx_counters.poll_calls >= 1
                && ex.ingress.ingress_rx_counters.poll_hits == 0
                && ex.ingress.expected_refusal_status_code != 0
                && ex.ingress.refused_status_code == ex.ingress.expected_refusal_status_code;
            let trait_path_refusal = match (ex.ingress.refused_op, ex.ingress.refused_outcome) {
                (Some(failed_op), Some(outcome)) => Some(TraitPathRefusalEvidence {
                    inherent_ready_probes: ex.ingress.inherent_ready_probes,
                    failed_op,
                    outcome,
                    poll_calls: ex.ingress.ingress_rx_counters.poll_calls,
                    poll_hits: ex.ingress.ingress_rx_counters.poll_hits,
                    expected_refusal_status_code: ex.ingress.expected_refusal_status_code,
                    refused_status_code: ex.ingress.refused_status_code,
                    requested_ingress_access_class,
                }),
                _ => None,
            };
            let pre_diag = match &pre_fault_check {
                Ok(()) => "Ok".to_owned(),
                Err(err) => format!("Err({err})"),
            };
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::TraitPathRefusal,
                injected_events: 1,
                observed_deliveries: ex.rx.unexpected_deliveries,
                observed_egress_bytes: ex.rx.unexpected_egress_bytes,
                observed_refusal_cause: refused_ok.then_some(RefusalCause::TraitPathRefused),
                abort_scrub: None,
                trait_path_refusal,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: Some(PreFaultE2eFrameEvidence {
                    expected_data_id: ex.expected_data_id,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    frame_bytes: tx_frame_bytes,
                    outer_metadata_bytes: tx_meta_bytes,
                }),
                mid_copy_source_mutation: None,
                detail: format!(
                    "M08 trait refusal pre_fault_e2e={pre_diag} op={:?} outcome={:?} status={} expected={} poll_calls={} poll_hits={} classic_sends={}",
                    ex.ingress.refused_op,
                    ex.ingress.refused_outcome,
                    ex.ingress.refused_status_code,
                    ex.ingress.expected_refusal_status_code,
                    ex.ingress.ingress_rx_counters.poll_calls,
                    ex.ingress.ingress_rx_counters.poll_hits,
                    ex.ingress.classic_send_calls
                ),
            })
        }
        other => Err(format!(
            "unsupported fault {:?} for BlackChannelFourProcess topology",
            other
        )),
    }
}

fn run_direct_abort_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let (root, sync_dir) = prepare_shm_subdir(tmp, "fault_abort")?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, abort_done, done, cancel) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("abort.done"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let nonce = next_fresh_nonce();
    let service = format!("uprotocol/v0/tck/scenario/abort_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::Abort {
            declared: topic.clone(),
            abort_done_file: abort_done.clone(),
        },
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: abort_done.clone(),
        done_file: done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: SenderMode::Abort {
            abort_done_file: abort_done.clone(),
        },
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: abort_done,
        wait_done: done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id: scenario
            .route
            .plain_encoding_id
            .unwrap_or(PROTOBUF_ENCODING.0),
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: fault.status_prefix.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec, any_worker_started)?;
    let before = tx.counter_before.ok_or("missing counter_before")?;
    let after = tx.counter_after.ok_or("missing counter_after")?;
    let readback = decode_hex(tx.readback_hex.as_deref().ok_or("missing readback_hex")?)?;
    let scrub_ok = rx.unexpected_deliveries == 0
        && rx.unexpected_egress_bytes == 0
        && tx.tx_counters.abort_calls == 1
        && !readback.is_empty()
        && readback.iter().all(|&b| b == 0)
        && before.checked_add(1) == Some(after);

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::CodecAbortAfterReserve,
        injected_events: 1,
        observed_deliveries: rx.unexpected_deliveries,
        observed_egress_bytes: rx.unexpected_egress_bytes,
        observed_refusal_cause: scrub_ok.then_some(RefusalCause::CodecAbortScrubbed),
        abort_scrub: Some(AbortScrubEvidence {
            slot_bytes_readback: readback,
            sender_counter_before: before,
            sender_counter_after: after,
        }),
        trait_path_refusal: None,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: "1-slot SHM Tx::abort scrubbed in /dev/shm and advanced sender counter".to_owned(),
    })
}

fn run_direct_bitflip_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    match scenario.wire {
        WireKind::Protobuf => {
            let ex = run_direct_protobuf_exchange(
                bin,
                tmp,
                scenario,
                "fault_bitflip",
                (SubcaseProtection::E2eProfile1, &fault.status_prefix, true),
                any_worker_started,
            )?;
            if ex.tx.encoding != ex.encoding_id {
                return Err(
                    "direct bitflip sender protected encoding verification failed".to_owned(),
                );
            }
            let expected_id = DataId::new(
                ex.expected_data_id
                    .ok_or("direct protobuf bitflip missing expected_data_id")?,
            );
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let expected_inner = encode_plain_status_wire(&fault.status_prefix, ex.nonce)?;
            let flip_offset = topic_payload_flip_offset();
            let tx_frame = decode_hex(&ex.tx.egress_hex)?;
            let rx_frame = decode_hex(&ex.rx.ingress_hex)?;
            let tx_meta = decode_hex(&ex.tx.meta_hex)?;
            let rx_meta = decode_hex(&ex.rx.meta_hex)?;
            let mut pre_flip = tx_frame.clone();
            if let Some(byte) = pre_flip.get_mut(flip_offset) {
                *byte ^= 0x01;
            }
            let declared = [expected_id];
            let pre_ok =
                E2eProfile1::verify_serialized(FrameKind::Topic, expected_id, &declared, &pre_flip)
                    .is_ok_and(|v| {
                        v.data_id() == expected_id
                            && v.stamp() == expected_stamp
                            && v.payload() == expected_inner.as_slice()
                    });
            let post_corrupt_ok = matches!(
                E2eProfile1::verify_serialized(FrameKind::Topic, expected_id, &declared, &tx_frame),
                Err(E2eError::Corrupt)
            );
            let rejected = pre_ok
                && post_corrupt_ok
                && tx_frame == rx_frame
                && !tx_meta.is_empty()
                && tx_meta == rx_meta
                && ex.rx.delivered == 0
                && ex.rx.refusal == "invalid_e2e_integrity";
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::BitFlip,
                injected_events: 1,
                observed_deliveries: ex.rx.delivered,
                observed_egress_bytes: rx_frame.len(),
                observed_refusal_cause: rejected.then_some(RefusalCause::InvalidE2eIntegrity),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: Some(BitFlipEvidence {
                    expected_data_id: expected_id.raw,
                    expected_sender_counter: expected_stamp.counter.get(),
                    expected_payload_bytes: expected_inner,
                    source_frame_bytes: pre_flip,
                    corrupted_frame_bytes: rx_frame,
                    expected_flip_offset: flip_offset,
                    source_outer_metadata_bytes: tx_meta,
                    observed_outer_metadata_bytes: rx_meta,
                }),
                pre_fault_e2e: None,
                mid_copy_source_mutation: None,
                detail: format!(
                    "E2E Profile 1 1-bit flip pre_ok={pre_ok} post_corrupt={post_corrupt_ok} receiver refusal={}",
                    ex.rx.refusal
                ),
            })
        }
        WireKind::Native => {
            let ex = run_direct_native_e2e_exchange(
                bin,
                tmp,
                scenario,
                "fault_native_bitflip",
                &fault.status_prefix,
                true,
                false,
                any_worker_started,
            )?;
            if ex.tx.encoding != ex.encoding_id {
                return Err(
                    "native bitflip sender protected encoding verification failed".to_owned(),
                );
            }
            let expected_id = DataId::new(
                ex.expected_data_id
                    .ok_or("native bitflip missing expected_data_id")?,
            );
            let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
            let declared = [expected_id];
            let wire = build_native_protected_wire(&declared)?;
            let tx_frame = decode_hex(&ex.tx.egress_hex)?;
            let mut pre_flip = tx_frame.clone();
            if let Some(byte) = pre_flip.get_mut(NATIVE_COVERED_FLIP_WIRE_OFFSET) {
                *byte ^= 0x01;
            }
            let pre_ok = tx_frame.len() == NATIVE_PROTECTED_OUTER_LEN
                && E2eProfile1::verify_spans(
                    FrameKind::Topic,
                    expected_id,
                    &declared,
                    &pre_flip,
                    wire.covered_spans(),
                )
                .is_ok_and(|v| v.data_id() == expected_id && v.stamp() == expected_stamp);
            let post_corrupt_ok = matches!(
                E2eProfile1::verify_spans(
                    FrameKind::Topic,
                    expected_id,
                    &declared,
                    &tx_frame,
                    wire.covered_spans(),
                ),
                Err(E2eError::Corrupt)
            );
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::BitFlip,
                injected_events: 1,
                observed_deliveries: ex.rx.delivered,
                observed_egress_bytes: NATIVE_PROTECTED_OUTER_LEN,
                observed_refusal_cause: (pre_ok
                    && post_corrupt_ok
                    && ex.rx.delivered == 0
                    && ex.rx.refusal == "invalid_e2e_integrity")
                    .then_some(RefusalCause::InvalidE2eIntegrity),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                replay_restart: None,
                wrong_data_id: None,
                cancel_recovery: None,
                key_mutation: None,
                bit_flip: None,
                pre_fault_e2e: None,
                mid_copy_source_mutation: None,
                detail: format!(
                    "Native multi-span covered bit-flip pre_ok={pre_ok} post_corrupt={post_corrupt_ok} receiver refusal={}",
                    ex.rx.refusal
                ),
            })
        }
    }
}

fn run_direct_native_extent_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let ex = run_direct_native_plain_exchange(
        bin,
        tmp,
        scenario,
        "fault_native_extent",
        &fault.status_prefix,
        true,
        false,
        any_worker_started,
    )?;
    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::ExtentOrAbiMismatch,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: ex.tx.tx_counters.committed_payload_bytes,
        observed_refusal_cause: (ex.rx.delivered == 0 && ex.rx.refusal == "extent_or_abi_mismatch")
            .then_some(RefusalCause::ExtentOrAbiMismatch),
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: format!("Native truncated extent receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_native_expired_ttl_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    if scenario.wire != WireKind::Native || fault.protection != ProtectionKind::Plain {
        return Err("expired_ttl fault requires native + plain route configuration".to_owned());
    }
    let ex = run_direct_native_plain_exchange(
        bin,
        tmp,
        scenario,
        "fault_native_expired_ttl",
        &fault.status_prefix,
        false,
        true,
        any_worker_started,
    )?;
    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::ExpiredTtl,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: ex.tx.tx_counters.committed_payload_bytes,
        observed_refusal_cause: (ex.rx.delivered == 0 && ex.rx.refusal == "expired_ttl")
            .then_some(RefusalCause::ExpiredTtl),
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: format!("Native expired TTL receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_native_replay_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let ex = run_direct_native_e2e_exchange(
        bin,
        tmp,
        scenario,
        "fault_native_replay",
        &fault.status_prefix,
        false,
        true,
        any_worker_started,
    )?;
    if ex.tx.committed != 2 {
        return Err("native replay fault sender did not commit both seed and duplicate".to_owned());
    }
    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::Replay,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: NATIVE_PROTECTED_OUTER_LEN,
        observed_refusal_cause: (ex.rx.delivered == 0 && ex.rx.refusal == "replay_violation")
            .then_some(RefusalCause::ReplayViolation),
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: ex.rx.replay_window,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: format!("Native duplicate replay receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_trait_refusal_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let (root, sync_dir) = prepare_shm_subdir(tmp, "fault_trait_refusal")?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done, cancel) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
        sync_dir.join("cancel.abort"),
    );
    let cancel_str = cancel.display().to_string();
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce)?;
    let service = format!("uprotocol/v0/tck/scenario/trait_refusal_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);

    let (enc, rx_mode, tx_mode) = match (scenario.wire, fault.protection) {
        (WireKind::Protobuf, _) => (
            scenario
                .route
                .plain_encoding_id
                .unwrap_or(PROTOBUF_ENCODING.0),
            ReceiverMode::TraitRefusal {
                declared: topic.clone(),
            },
            SenderMode::Plain {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
            },
        ),
        (WireKind::Native, ProtectionKind::Plain) => (
            scenario
                .route
                .plain_encoding_id
                .unwrap_or(NATIVE_PLAIN_ENCODING.0),
            ReceiverMode::NativePlainTraitRefusal {
                declared: topic.clone(),
            },
            SenderMode::NativePlain {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                truncate_extent: false,
            },
        ),
        (WireKind::Native, ProtectionKind::E2eProfile1) => (
            scenario
                .route
                .protected_encoding_id
                .unwrap_or(NATIVE_E2E_PROFILE1_ENCODING.0),
            ReceiverMode::NativePlainTraitRefusal {
                declared: topic.clone(),
            },
            SenderMode::NativeE2e {
                uuid_msb: uuid.msb(),
                uuid_lsb: uuid.lsb(),
                mutate_padding_after_seal: false,
                flip_covered_span: false,
                replay_ack_file: None,
                replay_sent2_file: None,
                mutate_mid_copy_trigger_file: None,
                mutate_mid_copy_done_file: None,
            },
        ),
    };

    let rx_spec = SafetyReceiverSpec {
        mode: rx_mode,
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: sent.clone(),
        done_file: done.clone(),
        cancel_file: Some(cancel_str.clone()),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: tx_mode,
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: sent,
        wait_done: done,
        cancel_file: Some(cancel_str),
        nonce,
        source: topic,
        encoding_id: enc,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: fault.status_prefix.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec, any_worker_started)?;
    if tx.committed != 1 {
        return Err("trait-refusal fault sender did not commit frame".to_owned());
    }
    let requested_ingress_access_class =
        requested_ingress_access_class_from_counters(&rx.rx_counters);
    let refused_ok = rx.delivered == 0
        && rx.refusal == "trait_path_refused"
        && rx.inherent_ready_probes >= 1
        && rx.refused_op == Some(TraitOp::Poll)
        && rx.refused_outcome == Some(TraitRefusalOutcome::PollReturnedError)
        && requested_ingress_access_class == Some(LoanAccessClass::Held)
        && rx.rx_counters.poll_calls >= 1
        && rx.rx_counters.poll_hits == 0
        && rx.expected_refusal_status_code != 0
        && rx.refused_status_code == rx.expected_refusal_status_code;

    let trait_path_refusal = match (rx.refused_op, rx.refused_outcome) {
        (Some(failed_op), Some(outcome)) => Some(TraitPathRefusalEvidence {
            inherent_ready_probes: rx.inherent_ready_probes,
            failed_op,
            outcome,
            poll_calls: rx.rx_counters.poll_calls,
            poll_hits: rx.rx_counters.poll_hits,
            expected_refusal_status_code: rx.expected_refusal_status_code,
            refused_status_code: rx.refused_status_code,
            requested_ingress_access_class,
        }),
        _ => None,
    };

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::TraitPathRefusal,
        injected_events: 1,
        observed_deliveries: rx.delivered,
        observed_egress_bytes: 0,
        observed_refusal_cause: refused_ok.then_some(RefusalCause::TraitPathRefused),
        abort_scrub: None,
        trait_path_refusal,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: format!(
            "refusal op={:?} outcome={:?} status={} expected={} poll_calls={} poll_hits={} inherent_ready_probes={}",
            rx.refused_op,
            rx.refused_outcome,
            rx.refused_status_code,
            rx.expected_refusal_status_code,
            rx.rx_counters.poll_calls,
            rx.rx_counters.poll_hits,
            rx.inherent_ready_probes
        ),
    })
}

fn run_streamer_midcopy_mutation_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let (_, sync_dir) = prepare_shm_subdir(tmp, "fault_midcopy_sync")?;
    let mutate_now_file = sync_dir.join("mutate.now").display().to_string();
    let mutated_done_file = sync_dir.join("mutate.done").display().to_string();

    let ex = run_streamer_native_e2e_exchange(
        bin,
        tmp,
        scenario,
        "fault_midcopy",
        &fault.status_prefix,
        StreamerMode::MidCopySourceMutation {
            mutate_now_file,
            mutated_done_file,
        },
        true,
        false,
        any_worker_started,
    )?;

    let expected_topic = scenario.topic_uri()?;
    let expected_id = DataId::new(ex.expected_data_id);
    let expected_stamp = e2e_stamp_for_nonce(ex.nonce)?;
    let expected_covered =
        expected_covered_span_bytes(&build_native_value_bytes(ex.nonce)).to_vec();
    let declared = [expected_id];
    let wire = build_native_protected_wire(&declared)?;

    let pre_frame = decode_hex(&ex.tx.egress_hex)?;
    let post_frame = ex
        .tx
        .post_mutation_egress_hex
        .as_deref()
        .map(decode_hex)
        .transpose()?
        .unwrap_or_default();
    let rx_frame = decode_hex(&ex.rx.ingress_hex)?;
    let tx_meta = decode_hex(&ex.tx.meta_hex)?;
    let rx_meta = decode_hex(&ex.rx.meta_hex)?;

    let pre_spans_ok = pre_frame.len() == NATIVE_PROTECTED_OUTER_LEN
        && E2eProfile1::verify_spans(
            FrameKind::Topic,
            expected_id,
            &declared,
            &pre_frame,
            wire.covered_spans(),
        )
        .is_ok_and(|verified| {
            if verified.data_id() != expected_id || verified.stamp() != expected_stamp {
                return false;
            }
            let mut collected = Vec::with_capacity(expected_covered.len());
            for idx in 0..NATIVE_COVERED_SPANS.len() {
                let Some(span) = verified.span(idx) else {
                    return false;
                };
                collected.extend_from_slice(span);
            }
            collected == expected_covered
        });

    let meta_ok = !tx_meta.is_empty()
        && tx_meta == rx_meta
        && QmProtobufAttributesCodec::CURRENT
            .decode(&tx_meta)
            .is_ok_and(|decoded| {
                let mut canonical = Vec::new();
                decoded.validate(true).is_ok()
                    && decoded.kind() == UMessageType::Publish
                    && decoded.source() == &expected_topic
                    && decoded.encoding() == Some(NATIVE_E2E_PROFILE1_ENCODING)
                    && QmProtobufAttributesCodec::CURRENT
                        .encode(&decoded, &mut canonical)
                        .is_ok()
                    && canonical.as_slice() == tx_meta.as_slice()
            });

    let exact_diff_ok = post_frame.len() == NATIVE_PROTECTED_OUTER_LEN
        && verify_exact_single_bit_flip(&pre_frame, &post_frame, NATIVE_COVERED_FLIP_WIRE_OFFSET)
        && rx_frame == post_frame;
    let post_corrupt_ok = matches!(
        E2eProfile1::verify_spans(
            FrameKind::Topic,
            expected_id,
            &declared,
            &post_frame,
            wire.covered_spans(),
        ),
        Err(E2eError::Corrupt)
    );

    let streamer_opaque_ok = ex.streamer.forwarded == 1
        && ex.streamer.mutation_hook_triggered
        && ex.streamer.kernel_slots_clean
        && ex.streamer.ingress_rx_counters.copy_payload_into_calls == 1
        && ex.streamer.ingress_rx_counters.payload_borrow_calls == 0
        && ex
            .streamer
            .ingress_rx_counters
            .lease_evidence_source_access_calls
            >= 1
        && ex.streamer.ingress_rx_counters.lease_evidence_held_calls == 0;
    let receiver_held_ok = ex.rx.rx_counters.lease_evidence_held_calls >= 1
        && ex.rx.rx_counters.lease_evidence_source_access_calls == 0;
    let receiver_rejected =
        ex.rx.delivered == 0 && ex.rx.refusal == "invalid_e2e_integrity" && receiver_held_ok;
    let midcopy_valid = pre_spans_ok && meta_ok && exact_diff_ok && post_corrupt_ok;

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::MidCopySourceMutation,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: NATIVE_PROTECTED_OUTER_LEN,
        observed_refusal_cause: (midcopy_valid && streamer_opaque_ok && receiver_rejected)
            .then_some(RefusalCause::InvalidE2eIntegrity),
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: Some(MidCopySourceMutationEvidence {
            expected_data_id: ex.expected_data_id,
            expected_sender_counter: expected_stamp.counter.get(),
            expected_covered_payload_bytes: expected_covered,
            pre_mutation_frame_bytes: pre_frame,
            post_mutation_frame_bytes: post_frame,
            observed_receiver_frame_bytes: rx_frame,
            expected_flip_offset: NATIVE_COVERED_FLIP_WIRE_OFFSET,
            source_outer_metadata_bytes: tx_meta,
            observed_outer_metadata_bytes: rx_meta,
        }),
        detail: format!(
            "MidCopySourceMutation pre_spans={pre_spans_ok} meta={meta_ok} exact_diff={exact_diff_ok} post_corrupt={post_corrupt_ok} streamer_forwarded={} hook_triggered={} copy_out={} in_sa={} in_held={} rx_held={} rx_refusal={}",
            ex.streamer.forwarded,
            ex.streamer.mutation_hook_triggered,
            ex.streamer.ingress_rx_counters.copy_payload_into_calls,
            ex.streamer
                .ingress_rx_counters
                .lease_evidence_source_access_calls,
            ex.streamer.ingress_rx_counters.lease_evidence_held_calls,
            ex.rx.rx_counters.lease_evidence_held_calls,
            ex.rx.refusal
        ),
    })
}

fn run_streamer_trait_refusal_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
    any_worker_started: &mut bool,
) -> Result<FaultCheckEvidence, String> {
    let ex = run_streamer_native_e2e_exchange(
        bin,
        tmp,
        scenario,
        "fault_streamer_refusal",
        &fault.status_prefix,
        StreamerMode::IngressTraitRefusal,
        false,
        true,
        any_worker_started,
    )?;
    if ex.tx.committed != 1 {
        return Err("streamer trait-refusal sender did not commit frame".to_owned());
    }
    let requested_ingress_access_class =
        requested_ingress_access_class_from_counters(&ex.streamer.ingress_rx_counters);
    let refused_ok = ex.streamer.forwarded == 0
        && ex.streamer.egress_tx_counters.commit_calls == 0
        && ex.streamer.kernel_slots_clean
        && ex.rx.unexpected_deliveries == 0
        && ex.rx.unexpected_egress_bytes == 0
        && ex.streamer.refusal == "trait_path_refused"
        && ex.streamer.inherent_ready_probes >= 1
        && ex.streamer.refused_op == Some(TraitOp::Poll)
        && ex.streamer.refused_outcome == Some(TraitRefusalOutcome::PollReturnedError)
        && requested_ingress_access_class == Some(LoanAccessClass::SourceAccess)
        && ex.streamer.ingress_rx_counters.poll_calls >= 1
        && ex.streamer.ingress_rx_counters.poll_hits == 0
        && ex.streamer.expected_refusal_status_code != 0
        && ex.streamer.refused_status_code == ex.streamer.expected_refusal_status_code;

    let trait_path_refusal = match (ex.streamer.refused_op, ex.streamer.refused_outcome) {
        (Some(failed_op), Some(outcome)) => Some(TraitPathRefusalEvidence {
            inherent_ready_probes: ex.streamer.inherent_ready_probes,
            failed_op,
            outcome,
            poll_calls: ex.streamer.ingress_rx_counters.poll_calls,
            poll_hits: ex.streamer.ingress_rx_counters.poll_hits,
            expected_refusal_status_code: ex.streamer.expected_refusal_status_code,
            refused_status_code: ex.streamer.refused_status_code,
            requested_ingress_access_class,
        }),
        _ => None,
    };

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::TraitPathRefusal,
        injected_events: 1,
        observed_deliveries: ex.rx.unexpected_deliveries,
        observed_egress_bytes: ex.rx.unexpected_egress_bytes,
        observed_refusal_cause: refused_ok.then_some(RefusalCause::TraitPathRefused),
        abort_scrub: None,
        trait_path_refusal,
        replay_window: None,
        replay_restart: None,
        wrong_data_id: None,
        cancel_recovery: None,
        key_mutation: None,
        bit_flip: None,
        pre_fault_e2e: None,
        mid_copy_source_mutation: None,
        detail: format!(
            "streamer refusal op={:?} outcome={:?} status={} expected={} poll_calls={} poll_hits={} egress_commits={}",
            ex.streamer.refused_op,
            ex.streamer.refused_outcome,
            ex.streamer.refused_status_code,
            ex.streamer.expected_refusal_status_code,
            ex.streamer.ingress_rx_counters.poll_calls,
            ex.streamer.ingress_rx_counters.poll_hits,
            ex.streamer.egress_tx_counters.commit_calls
        ),
    })
}

/// Executes a validated [`ScenarioConfig`] against its catalog [`MatrixRowSpec`]
/// by spawning isolated child `up-tck-matrix` worker processes.
#[must_use]
pub fn run_scenario(spec: &MatrixRowSpec, scenario: &ScenarioConfig) -> ProbeOutcome {
    match resolve_self_matrix_binary() {
        Ok(worker_bin) => run_scenario_with_worker_bin(spec, scenario, &worker_bin),
        Err(_) => empty_evidence(),
    }
}

/// Executes a validated [`ScenarioConfig`] using an explicit `up-tck-matrix`
/// worker executable path.
#[must_use]
pub fn run_scenario_with_worker_bin(
    spec: &MatrixRowSpec,
    scenario: &ScenarioConfig,
    worker_bin: &Path,
) -> ProbeOutcome {
    if let Err(detail) = scenario.validate() {
        return ProbeOutcome::InvalidScenario { detail };
    }
    if scenario.row_id != spec.id {
        return ProbeOutcome::InvalidScenario {
            detail: format!(
                "scenario row_id '{}' does not match catalog row '{}'",
                scenario.row_id, spec.id
            ),
        };
    }
    let Ok(tmp) = PrivateTempDir::new(spec.id) else {
        return empty_evidence();
    };

    let mut any_worker_started = false;

    let subcases = scenario
        .subcases
        .iter()
        .map(|s| {
            match scenario.topology {
                TopologyKind::DirectTwoProcess => {
                    run_direct_subcase(worker_bin, &tmp, spec, scenario, s, &mut any_worker_started)
                }
                TopologyKind::SafetyStreamerThreeProcess => run_streamer_subcase(
                    worker_bin,
                    &tmp,
                    spec,
                    scenario,
                    s,
                    &mut any_worker_started,
                ),
                TopologyKind::BlackChannelFourProcess => run_black_channel_subcase(
                    worker_bin,
                    &tmp,
                    spec,
                    scenario,
                    s,
                    &mut any_worker_started,
                ),
            }
            .unwrap_or_else(|_| failed_subcase(&s.id))
        })
        .collect();

    let planted_fault_checks = scenario
        .faults
        .iter()
        .map(|f| match (scenario.topology, f.kind) {
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::ExtentOrAbiMismatch) => {
                run_direct_native_extent_fault(
                    worker_bin,
                    &tmp,
                    scenario,
                    f,
                    &mut any_worker_started,
                )
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::ExtentOrAbiMismatch, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::ExpiredTtl) => {
                run_direct_native_expired_ttl_fault(
                    worker_bin,
                    &tmp,
                    scenario,
                    f,
                    &mut any_worker_started,
                )
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::ExpiredTtl, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::CodecAbortAfterReserve) => {
                run_direct_abort_fault(worker_bin, &tmp, scenario, f, &mut any_worker_started)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::CodecAbortAfterReserve, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::BitFlip) => {
                run_direct_bitflip_fault(worker_bin, &tmp, scenario, f, &mut any_worker_started)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::BitFlip, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::Replay) => {
                run_direct_native_replay_fault(
                    worker_bin,
                    &tmp,
                    scenario,
                    f,
                    &mut any_worker_started,
                )
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::Replay, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::TraitPathRefusal) => {
                run_direct_trait_refusal_fault(
                    worker_bin,
                    &tmp,
                    scenario,
                    f,
                    &mut any_worker_started,
                )
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::TraitPathRefusal, e))
            }
            (
                TopologyKind::SafetyStreamerThreeProcess,
                ScenarioFaultKind::MidCopySourceMutation,
            ) => run_streamer_midcopy_mutation_fault(
                worker_bin,
                &tmp,
                scenario,
                f,
                &mut any_worker_started,
            )
            .unwrap_or_else(|e| failed_fault(FaultInjectionKind::MidCopySourceMutation, e)),
            (TopologyKind::SafetyStreamerThreeProcess, ScenarioFaultKind::TraitPathRefusal) => {
                run_streamer_trait_refusal_fault(
                    worker_bin,
                    &tmp,
                    scenario,
                    f,
                    &mut any_worker_started,
                )
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::TraitPathRefusal, e))
            }
            (TopologyKind::BlackChannelFourProcess, _) => {
                run_black_channel_fault(worker_bin, &tmp, scenario, f, &mut any_worker_started)
                    .unwrap_or_else(|e| failed_fault(f.kind.to_catalog_fault(), e))
            }
            (_, other) => failed_fault(
                other.to_catalog_fault(),
                format!(
                    "unsupported topology {:?} for fault {:?}",
                    scenario.topology, other
                ),
            ),
        })
        .collect();

    let executed_tools = if any_worker_started {
        vec![VerificationTool::TwoProc]
    } else {
        Vec::new()
    };

    ProbeOutcome::Executed(ProbeEvidence {
        subcases,
        planted_fault_checks,
        executed_tools,
    })
}

/// Loads a scenario JSON file from `path`, matches it against its catalog
/// [`MatrixRowSpec`], executes it live, and returns the scored result.
///
/// # Errors
///
/// Returns a plain-text error if the file cannot be read, fails schema
/// validation, or references an unknown matrix catalog `row_id`.
pub fn run_scenario_file(path: &Path) -> Result<(ScenarioConfig, MatrixRowResult), String> {
    let scenario = load_scenario_file(path)?;
    let spec = matrix_catalog()
        .into_iter()
        .find(|row| row.id == scenario.row_id)
        .ok_or_else(|| {
            format!(
                "scenario '{}' references unknown matrix row_id '{}'",
                scenario.name, scenario.row_id
            )
        })?;
    let outcome = run_scenario(&spec, &scenario);
    Ok((scenario, evaluate_row(spec, outcome)))
}

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::model::{RowStatus, VerificationStatus};
    use crate::scenario::builtin_scenario_for_row;

    #[test]
    fn unstartable_worker_binary_gets_zero_two_proc_credit_and_not_run_verification() {
        let spec = matrix_catalog()
            .into_iter()
            .find(|r| r.id == "M03")
            .expect("M03 spec");
        let scenario = builtin_scenario_for_row("M03")
            .expect("M03 scenario exists")
            .expect("valid M03 scenario");

        // 1. Nonexistent worker path must never claim VerificationTool::TwoProc credit.
        let missing_outcome = run_scenario_with_worker_bin(
            &spec,
            &scenario,
            Path::new("/nonexistent/up-tck-worker-missing"),
        );
        let missing_res = evaluate_row(spec.clone(), missing_outcome);
        assert!(matches!(missing_res.status, RowStatus::Fail { .. }));
        assert_eq!(missing_res.verification, VerificationStatus::NotRun);
        assert!(missing_res.status.executed_tools().is_empty());

        // 2. Existing executable file with a missing shebang interpreter fails `spawn`
        //    with ENOENT/ENOEXEC and must also render 0/6 NOT_RUN, never 1/6 PARTIAL.
        #[cfg(unix)]
        {
            let tmp = PrivateTempDir::new("unstartable-worker").expect("temp dir");
            let bad_script = tmp.path().join("unstartable-worker");
            fs::write(&bad_script, "#!/nonexistent/up-tck-missing-interpreter\n")
                .expect("write bad script");
            let mut perms = fs::metadata(&bad_script)
                .expect("script metadata")
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bad_script, perms).expect("chmod 755");

            let bad_outcome = run_scenario_with_worker_bin(&spec, &scenario, &bad_script);
            let bad_res = evaluate_row(spec.clone(), bad_outcome);
            assert!(matches!(bad_res.status, RowStatus::Fail { .. }));
            assert_eq!(bad_res.verification, VerificationStatus::NotRun);
            assert!(bad_res.status.executed_tools().is_empty());

            // 3. Complete cohort that launches and fails execution (`/bin/false`) MUST be
            //    distinguished from an unlaunched / partially launched cohort: it earns
            //    `TwoProc` (`VerificationStatus::Partial`) while failing the row.
            let false_path = Path::new("/bin/false");
            if false_path.is_file() {
                let full_fail = run_scenario_with_worker_bin(&spec, &scenario, false_path);
                let full_res = evaluate_row(spec, full_fail);
                assert!(matches!(full_res.status, RowStatus::Fail { .. }));
                assert_eq!(full_res.verification, VerificationStatus::Partial);
                assert_eq!(
                    full_res.status.executed_tools(),
                    &[VerificationTool::TwoProc]
                );
            }

            // 4. Simulated partial cohort launch (worker 1 spawns cleanly and blocks reading
            //    stdin until EOF, while worker 2 fails to spawn with `E2BIG`) MUST route
            //    worker 1 through cooperative shutdown and MUST NOT credit `TwoProc`.
            let partial_tmp = PrivateTempDir::new("partial-cohort").expect("partial temp dir");
            let cancel_path = partial_tmp.path().join("cancel.abort");
            let wait_stdin_script = partial_tmp.path().join("wait-stdin.sh");
            fs::write(&wait_stdin_script, "#!/bin/sh\nread _eof || true\nexit 0\n")
                .expect("write wait-stdin script");
            let mut wait_perms = fs::metadata(&wait_stdin_script)
                .expect("script metadata")
                .permissions();
            wait_perms.set_mode(0o755);
            fs::set_permissions(&wait_stdin_script, wait_perms).expect("chmod 755");
            let mut launched = false;
            let oversized = "x".repeat(256 * 1024);
            let partial_specs = [
                ("safety-receiver", "safety-receiver", "{}".to_owned()),
                ("safety-sender", "safety-sender", oversized),
            ];
            let res = spawn_cohort(
                &wait_stdin_script,
                &cancel_path,
                &partial_specs,
                &mut launched,
            );
            assert!(res.is_err(), "worker 2 with oversized arg must fail spawn");
            assert!(
                !launched,
                "partial cohort launch must NOT credit TwoProc when worker 2 fails to spawn"
            );
            assert!(
                cancel_path.exists(),
                "partial cohort launch must trigger cooperative shutdown for already-spawned worker 1"
            );
        }
    }
}
