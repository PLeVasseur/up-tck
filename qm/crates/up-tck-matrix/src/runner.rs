// SPDX-License-Identifier: Apache-2.0

//! Generic multi-process scenario runner supporting `DirectTwoProcess` (`M01`,
//! `M02`, `M03`) and `SafetyStreamerThreeProcess` (`M06`) topologies from
//! declarative [`ScenarioConfig`] definitions, enforcing pairwise distinct OS
//! PIDs and `TransportOrigin` assignments, cooperative shutdown on failure for
//! `DEV_SHM_DELTA=0`, and assembling real `up_core::{Tx, Rx}` API-level /
//! `GlobalAlloc` / pointer-identity instrumentation.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::catalog::matrix_catalog;
use crate::evaluator::evaluate_row;
use crate::model::{
    AbortScrubEvidence, DeliveryObservation, FaultCheckEvidence, FaultInjectionKind,
    HopInstrumentation, MatrixRowResult, MatrixRowSpec, ProbeEvidence, ProbeOutcome, RefusalCause,
    SubcaseKind, SubcaseObservation, SubcaseProtection, TraitOp, TraitPathRefusalEvidence,
    TraitRefusalOutcome, VerificationTool,
};
use crate::process_harness::{
    ChildKillGuard, PrivateTempDir, decode_hex, next_fresh_nonce, resolve_self_matrix_binary,
    wait_group_bounded_with_cancel,
};
use crate::roles::WORKER_REPORT_PREFIX;
use crate::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use crate::roles::streamer::{SafetyStreamerReport, SafetyStreamerSpec, StreamerMode};
use crate::scenario::{
    ProtectionKind, ScenarioConfig, ScenarioFault, ScenarioFaultKind, ScenarioSubcase,
    TopologyKind, WireKind, load_scenario_file,
};
use crate::transports::iceoryx2::prepare_shm_subdir;
use crate::wires::native::{
    NATIVE_COVERED_SPANS, NATIVE_E2E_PROFILE1_ENCODING, NATIVE_PLAIN_ENCODING,
    NATIVE_PROTECTED_OUTER_LEN, NATIVE_VALUE_ALIGN, NATIVE_VALUE_SIZE, build_native_value_bytes,
    expected_covered_span_bytes,
};
use crate::wires::protobuf::{
    PROTOBUF_ENCODING, TopicFields, current_epoch_ms, encode_plain_status_wire, fresh_uuid_v7,
    uuid_v7_at_ms,
};

const DIRECT_TIMEOUT: Duration = Duration::from_secs(10);
const STREAMER_TIMEOUT: Duration = Duration::from_secs(12);
const DIRECT_WORKER_MS: u64 = 8_000;
const STREAMER_WORKER_MS: u64 = 10_000;

const SENDER_ORIGIN: u32 = 1;
const RECEIVER_ORIGIN: u32 = 2;
const STREAMER_INGRESS_ORIGIN: u32 = 2;
const STREAMER_EGRESS_ORIGIN: u32 = 3;
const STREAMER_RECEIVER_ORIGIN: u32 = 4;

fn spawn_role<S: Serialize>(bin: &Path, role: &str, spec: &S) -> Result<ChildKillGuard, String> {
    let json = serde_json::to_string(spec).map_err(|e| format!("serialize {role}: {e}"))?;
    let child = Command::new(bin)
        .args(["--internal-scenario-worker", role, &json])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn '{role}': {e}"))?;
    Ok(ChildKillGuard::new(child))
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
) -> Result<(SafetyReceiverReport, SafetySenderReport), String> {
    verify_distinct_origins(&[
        ("safety-sender(config)", tx_spec.origin, tx_spec.origin),
        ("safety-receiver(config)", rx_spec.origin, rx_spec.origin),
    ])?;

    let outs = wait_group_bounded_with_cancel(
        vec![
            (
                "safety-receiver",
                spawn_role(bin, "safety-receiver", rx_spec)?,
            ),
            ("safety-sender", spawn_role(bin, "safety-sender", tx_spec)?),
        ],
        Some(cancel_path),
        DIRECT_TIMEOUT,
    )?;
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

    let outs = wait_group_bounded_with_cancel(
        vec![
            (
                "safety-receiver",
                spawn_role(bin, "safety-receiver", rx_spec)?,
            ),
            (
                "safety-streamer",
                spawn_role(bin, "safety-streamer", streamer_spec)?,
            ),
            ("safety-sender", spawn_role(bin, "safety-sender", tx_spec)?),
        ],
        Some(cancel_path),
        STREAMER_TIMEOUT,
    )?;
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
    let uuid = fresh_uuid_v7(nonce);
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
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec)?;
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
        (fresh_uuid_v7(nonce), scenario.route.ttl_ms)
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
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec)?;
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
    let uuid = fresh_uuid_v7(nonce);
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
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec)?;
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
    let uuid = fresh_uuid_v7(nonce);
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

    let (rx, streamer, tx) = run_streamer_triple(bin, &cancel, &rx_spec, &streamer_spec, &tx_spec)?;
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
        observed_egress_bytes: expected_wire_len,
        observed_encoding_id: ex.rx.encoding,
        expected_data_id: Some(ex.expected_data_id),
        observed_data_id: ex.rx.data_id,
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: None,
    })
}

fn run_direct_abort_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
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
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec)?;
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
        detail: "1-slot SHM Tx::abort scrubbed in /dev/shm and advanced sender counter".to_owned(),
    })
}

fn run_direct_bitflip_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
) -> Result<FaultCheckEvidence, String> {
    match scenario.wire {
        WireKind::Protobuf => {
            let ex = run_direct_protobuf_exchange(
                bin,
                tmp,
                scenario,
                "fault_bitflip",
                (SubcaseProtection::E2eProfile1, &fault.status_prefix, true),
            )?;
            if ex.tx.encoding != ex.encoding_id {
                return Err(
                    "direct bitflip sender protected encoding verification failed".to_owned(),
                );
            }
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::BitFlip,
                injected_events: 1,
                observed_deliveries: ex.rx.delivered,
                observed_egress_bytes: decode_hex(&ex.rx.ingress_hex)?.len(),
                observed_refusal_cause: (ex.rx.delivered == 0
                    && ex.rx.refusal == "invalid_e2e_integrity")
                    .then_some(RefusalCause::InvalidE2eIntegrity),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                detail: format!(
                    "E2E Profile 1 1-bit flip receiver refusal={}",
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
            )?;
            if ex.tx.encoding != ex.encoding_id {
                return Err(
                    "native bitflip sender protected encoding verification failed".to_owned(),
                );
            }
            Ok(FaultCheckEvidence {
                fault: FaultInjectionKind::BitFlip,
                injected_events: 1,
                observed_deliveries: ex.rx.delivered,
                observed_egress_bytes: NATIVE_PROTECTED_OUTER_LEN,
                observed_refusal_cause: (ex.rx.delivered == 0
                    && ex.rx.refusal == "invalid_e2e_integrity")
                    .then_some(RefusalCause::InvalidE2eIntegrity),
                abort_scrub: None,
                trait_path_refusal: None,
                replay_window: None,
                detail: format!(
                    "Native multi-span covered bit-flip receiver refusal={}",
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
) -> Result<FaultCheckEvidence, String> {
    let ex = run_direct_native_plain_exchange(
        bin,
        tmp,
        scenario,
        "fault_native_extent",
        &fault.status_prefix,
        true,
        false,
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
        detail: format!("Native truncated extent receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_native_expired_ttl_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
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
        detail: format!("Native expired TTL receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_native_replay_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
) -> Result<FaultCheckEvidence, String> {
    let ex = run_direct_native_e2e_exchange(
        bin,
        tmp,
        scenario,
        "fault_native_replay",
        &fault.status_prefix,
        false,
        true,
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
        detail: format!("Native duplicate replay receiver refusal={}", ex.rx.refusal),
    })
}

fn run_direct_trait_refusal_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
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
    let uuid = fresh_uuid_v7(nonce);
    let service = format!("uprotocol/v0/tck/scenario/trait_refusal_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);

    let (enc, rx_mode, tx_mode) = match scenario.wire {
        WireKind::Protobuf => (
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
        WireKind::Native => (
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
    let (rx, tx) = run_direct_pair(bin, &cancel, &rx_spec, &tx_spec)?;
    if tx.committed != 1 {
        return Err("trait-refusal fault sender did not commit frame".to_owned());
    }
    let refused_ok = rx.delivered == 0
        && rx.refusal == "trait_path_refused"
        && rx.inherent_ready_probes >= 1
        && rx.refused_op == Some(TraitOp::Poll)
        && rx.refused_outcome == Some(TraitRefusalOutcome::PollReturnedError)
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
    )?;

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

    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::MidCopySourceMutation,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: NATIVE_PROTECTED_OUTER_LEN,
        observed_refusal_cause: (streamer_opaque_ok && receiver_rejected)
            .then_some(RefusalCause::InvalidE2eIntegrity),
        abort_scrub: None,
        trait_path_refusal: None,
        replay_window: None,
        detail: format!(
            "MidCopySourceMutation streamer_forwarded={} hook_triggered={} copy_out={} in_sa={} in_held={} rx_held={} rx_refusal={}",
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
    )?;
    if ex.tx.committed != 1 {
        return Err("streamer trait-refusal sender did not commit frame".to_owned());
    }
    let refused_ok = ex.streamer.forwarded == 0
        && ex.streamer.egress_tx_counters.commit_calls == 0
        && ex.streamer.kernel_slots_clean
        && ex.rx.unexpected_deliveries == 0
        && ex.rx.unexpected_egress_bytes == 0
        && ex.streamer.refusal == "trait_path_refused"
        && ex.streamer.inherent_ready_probes >= 1
        && ex.streamer.refused_op == Some(TraitOp::Poll)
        && ex.streamer.refused_outcome == Some(TraitRefusalOutcome::PollReturnedError)
        && ex
            .streamer
            .ingress_rx_counters
            .prepare_rx_source_access_calls
            >= 1
        && ex.streamer.ingress_rx_counters.prepare_rx_held_calls == 0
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
    let Ok(tmp) = PrivateTempDir::new(&scenario.name) else {
        return empty_evidence();
    };

    let subcases = scenario
        .subcases
        .iter()
        .map(|s| {
            match scenario.topology {
                TopologyKind::DirectTwoProcess => {
                    run_direct_subcase(worker_bin, &tmp, spec, scenario, s)
                }
                TopologyKind::SafetyStreamerThreeProcess => {
                    run_streamer_subcase(worker_bin, &tmp, spec, scenario, s)
                }
            }
            .unwrap_or_else(|_| failed_subcase(&s.id))
        })
        .collect();

    let planted_fault_checks = scenario
        .faults
        .iter()
        .map(|f| match (scenario.topology, f.kind) {
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::ExtentOrAbiMismatch) => {
                run_direct_native_extent_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::ExtentOrAbiMismatch, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::ExpiredTtl) => {
                run_direct_native_expired_ttl_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::ExpiredTtl, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::CodecAbortAfterReserve) => {
                run_direct_abort_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::CodecAbortAfterReserve, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::BitFlip) => {
                run_direct_bitflip_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::BitFlip, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::Replay) => {
                run_direct_native_replay_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::Replay, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::TraitPathRefusal) => {
                run_direct_trait_refusal_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::TraitPathRefusal, e))
            }
            (
                TopologyKind::SafetyStreamerThreeProcess,
                ScenarioFaultKind::MidCopySourceMutation,
            ) => run_streamer_midcopy_mutation_fault(worker_bin, &tmp, scenario, f)
                .unwrap_or_else(|e| failed_fault(FaultInjectionKind::MidCopySourceMutation, e)),
            (TopologyKind::SafetyStreamerThreeProcess, ScenarioFaultKind::TraitPathRefusal) => {
                run_streamer_trait_refusal_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::TraitPathRefusal, e))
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

    ProbeOutcome::Executed(ProbeEvidence {
        subcases,
        planted_fault_checks,
        executed_tools: vec![VerificationTool::TwoProc],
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
