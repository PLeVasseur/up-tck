// SPDX-License-Identifier: Apache-2.0

//! Generic multi-process scenario runner supporting `DirectTwoProcess`
//! topologies from declarative [`ScenarioConfig`] definitions, enforcing
//! pairwise distinct `TransportOrigin` assignment and assembling real
//! `up_core::{Tx, Rx}` API-level / `GlobalAlloc` / pointer-identity
//! instrumentation.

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
    wait_group_bounded,
};
use crate::roles::WORKER_REPORT_PREFIX;
use crate::roles::endpoint::{
    ReceiverMode, SafetyReceiverReport, SafetyReceiverSpec, SafetySenderReport, SafetySenderSpec,
    SenderMode,
};
use crate::scenario::{
    ScenarioConfig, ScenarioFault, ScenarioFaultKind, ScenarioSubcase, TopologyKind,
    load_scenario_file,
};
use crate::transports::iceoryx2::prepare_shm_subdir;
use crate::wires::protobuf::{
    PROTOBUF_ENCODING, TopicFields, encode_plain_status_wire, fresh_uuid_v7,
};

const DIRECT_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_WORKER_MS: u64 = 8_000;
const SENDER_ORIGIN: u32 = 1;
const RECEIVER_ORIGIN: u32 = 2;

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
    rx_spec: &SafetyReceiverSpec,
    tx_spec: &SafetySenderSpec,
) -> Result<(SafetyReceiverReport, SafetySenderReport), String> {
    verify_distinct_origins(&[
        ("safety-sender(config)", tx_spec.origin, tx_spec.origin),
        ("safety-receiver(config)", rx_spec.origin, rx_spec.origin),
    ])?;

    let outs = wait_group_bounded(
        vec![
            (
                "safety-receiver",
                spawn_role(bin, "safety-receiver", rx_spec)?,
            ),
            ("safety-sender", spawn_role(bin, "safety-sender", tx_spec)?),
        ],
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
        detail: err.replace('!', ""),
    }
}

struct DirectExchange {
    nonce: u64,
    encoding_id: u16,
    expected_data_id: Option<u32>,
    rx: SafetyReceiverReport,
    tx: SafetySenderReport,
}

fn run_direct_exchange(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    mode: (SubcaseProtection, &str, bool),
) -> Result<DirectExchange, String> {
    let (protection, status_prefix, bitflip) = mode;
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, sent, done) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
    );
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
        nonce,
        source: topic,
        encoding_id,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &rx_spec, &tx_spec)?;
    Ok(DirectExchange {
        nonce,
        encoding_id,
        expected_data_id,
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

    let ex = run_direct_exchange(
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
        .map(|hop_id| HopInstrumentation {
            hop_id: hop_id.clone(),
            sender_origin: ex.tx.origin,
            receiver_origin: ex.rx.origin,
            tx_prepare_calls: ex.tx.tx_counters.prepare_tx_calls,
            tx_reserve_calls: ex.tx.tx_counters.reserve_calls,
            tx_slot_mut_calls: ex.tx.tx_counters.slot_mut_calls,
            tx_commit_calls: ex.tx.tx_counters.commit_calls,
            rx_prepare_calls: ex.rx.rx_counters.prepare_rx_calls,
            rx_poll_hits: ex.rx.rx_counters.poll_hits,
            rx_payload_borrow_calls: ex.rx.rx_counters.payload_borrow_calls,
            rx_copy_payload_into_calls: ex.rx.rx_counters.copy_payload_into_calls,
            rx_release_calls: ex.rx.rx_counters.release_calls,
            tx_hot_alloc_calls: ex.tx.hot_alloc_calls,
            rx_hot_alloc_calls: ex.rx.hot_alloc_calls,
            tx_cold_alloc_calls: ex.tx.cold_alloc_calls,
            rx_cold_alloc_calls: ex.rx.cold_alloc_calls,
            held_pointer_identity: ex.rx.held_pointer_identity,
        })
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

fn run_direct_abort_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
) -> Result<FaultCheckEvidence, String> {
    let (root, sync_dir) = prepare_shm_subdir(tmp, "fault_abort")?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, sender_ready, connected, abort_done, done) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("abort.done"),
        f("receiver.done"),
    );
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
    let (rx, tx) = run_direct_pair(bin, &rx_spec, &tx_spec)?;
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
        detail: "1-slot SHM Tx::abort scrubbed in /dev/shm and advanced sender counter".to_owned(),
    })
}

fn run_direct_bitflip_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
) -> Result<FaultCheckEvidence, String> {
    let ex = run_direct_exchange(
        bin,
        tmp,
        scenario,
        "fault_bitflip",
        (SubcaseProtection::E2eProfile1, &fault.status_prefix, true),
    )?;
    if ex.tx.encoding != ex.encoding_id {
        return Err("direct bitflip sender protected encoding verification failed".to_owned());
    }
    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::BitFlip,
        injected_events: 1,
        observed_deliveries: ex.rx.delivered,
        observed_egress_bytes: decode_hex(&ex.rx.ingress_hex)?.len(),
        observed_refusal_cause: (ex.rx.delivered == 0 && ex.rx.refusal == "invalid_e2e_integrity")
            .then_some(RefusalCause::InvalidE2eIntegrity),
        abort_scrub: None,
        trait_path_refusal: None,
        detail: format!(
            "E2E Profile 1 1-bit flip receiver refusal={}",
            ex.rx.refusal
        ),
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
    let (ready, sender_ready, connected, sent, done) = (
        f("receiver.ready"),
        f("sender.ready"),
        f("connected.ready"),
        f("sent.ready"),
        f("receiver.done"),
    );
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let service = format!("uprotocol/v0/tck/scenario/trait_refusal_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);
    let enc = scenario
        .route
        .plain_encoding_id
        .unwrap_or(PROTOBUF_ENCODING.0);

    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::TraitRefusal {
            declared: topic.clone(),
        },
        origin: RECEIVER_ORIGIN,
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        wait_sender_ready: sender_ready.clone(),
        connected_file: connected.clone(),
        wait_sent: sent.clone(),
        done_file: done.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: SenderMode::Plain {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
        },
        origin: SENDER_ORIGIN,
        root,
        service,
        wait_ready: ready,
        sender_ready_file: sender_ready,
        wait_connected: connected,
        sent_file: sent,
        wait_done: done,
        nonce,
        source: topic,
        encoding_id: enc,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: fault.status_prefix.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let (rx, tx) = run_direct_pair(bin, &rx_spec, &tx_spec)?;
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
            }
            .unwrap_or_else(|_| failed_subcase(&s.id))
        })
        .collect();

    let planted_fault_checks = scenario
        .faults
        .iter()
        .map(|f| match (scenario.topology, f.kind) {
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::CodecAbortAfterReserve) => {
                run_direct_abort_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::CodecAbortAfterReserve, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::BitFlip) => {
                run_direct_bitflip_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::BitFlip, e))
            }
            (TopologyKind::DirectTwoProcess, ScenarioFaultKind::TraitPathRefusal) => {
                run_direct_trait_refusal_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::TraitPathRefusal, e))
            }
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
