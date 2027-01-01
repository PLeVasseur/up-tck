// SPDX-License-Identifier: Apache-2.0

//! Generic multi-process scenario runner supporting both `DirectTwoProcess`
//! and `BlackChannelFourProcess` topologies from declarative [`ScenarioConfig`]
//! definitions.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::catalog::matrix_catalog;
use crate::evaluator::evaluate_row;
use crate::model::{
    AbortScrubEvidence, BlackChannelFrameEvidence, DeliveryObservation, FaultCheckEvidence,
    FaultInjectionKind, HopCopyCount, MatrixRowResult, MatrixRowSpec, ProbeEvidence, ProbeOutcome,
    RefusalCause, SubcaseObservation, VerificationTool,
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
use crate::roles::qm_relay::{
    QmRelayReport, QmRelaySpec, RelayDirection, route_source_key_for_uri,
};
use crate::scenario::{
    ProtectionKind, ScenarioConfig, ScenarioFault, ScenarioFaultKind, ScenarioSubcase,
    TopologyKind, load_scenario_file,
};
use crate::transports::iceoryx2::prepare_shm_subdir;
use crate::transports::zenoh::canonical_zenoh_uri_string;
use crate::wires::protobuf::{
    PROTOBUF_ENCODING, TopicFields, encode_plain_status_wire, fresh_uuid_v7,
};

const DIRECT_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_WORKER_MS: u64 = 8_000;
const BC_TIMEOUT: Duration = Duration::from_secs(20);
const BC_WORKER_MS: u64 = 15_000;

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

fn run_direct_pair(
    bin: &Path,
    rx_spec: &SafetyReceiverSpec,
    tx_spec: &SafetySenderSpec,
) -> Result<(SafetyReceiverReport, SafetySenderReport), String> {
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
    Ok((rx, tx))
}

fn hamming_distance_bits(lhs: &[u8], rhs: &[u8]) -> Option<u32> {
    (lhs.len() == rhs.len()).then(|| {
        lhs.iter().zip(rhs.iter()).fold(0_u32, |acc, (&a, &b)| {
            acc.saturating_add((a ^ b).count_ones())
        })
    })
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
        declared_hop_copies: Vec::new(),
        observed_egress_bytes: 0,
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
    mode: (ProtectionKind, &str, bool),
) -> Result<DirectExchange, String> {
    let (protection, status_prefix, bitflip) = mode;
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (ready, done) = (f("receiver.ready"), f("receiver.done"));
    let nonce = next_fresh_nonce();
    let uuid = fresh_uuid_v7(nonce);
    let service = format!("uprotocol/v0/tck/scenario/{subdir}_{nonce:016x}");
    let topic = TopicFields::from_uri(&scenario.topic_uri()?);

    let (encoding_id, expected_data_id, rx_mode, tx_mode) = match protection {
        ProtectionKind::Plain => {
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
        ProtectionKind::E2eProfile1 => {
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
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        done_file: done.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: tx_mode,
        root,
        service,
        wait_ready: ready,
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
    scenario: &ScenarioConfig,
    sub: &ScenarioSubcase,
) -> Result<SubcaseObservation, String> {
    let ex = run_direct_exchange(
        bin,
        tmp,
        scenario,
        &sub.id,
        (sub.protection, &sub.status_prefix, false),
    )?;
    if ex.tx.delivered != 1
        || ex.rx.delivered != 1
        || ex.rx.refusal != "none"
        || ex.tx.encoding != ex.encoding_id
        || ex.rx.encoding != Some(ex.encoding_id)
        || ex.tx.data_id != ex.expected_data_id
        || ex.rx.data_id != ex.expected_data_id
    {
        return Err(format!("direct subcase '{}' verification failed", sub.id));
    }
    if scenario.verify_outer_metadata_equality {
        let (a, b) = (decode_hex(&ex.tx.meta_hex)?, decode_hex(&ex.rx.meta_hex)?);
        if a.is_empty() || a != b {
            return Err(format!("direct subcase '{}' metadata diverged", sub.id));
        }
    }
    let expected = encode_plain_status_wire(&sub.status_prefix, ex.nonce)?;
    Ok(SubcaseObservation {
        subcase_id: sub.id.clone(),
        observed_sent: 1,
        expected_payload_bytes: expected.clone(),
        deliveries: vec![DeliveryObservation {
            recipient_id: format!("sub-pid-{}", ex.rx.pid),
            observed_payload_bytes: decode_hex(&ex.rx.inner_hex)?,
        }],
        declared_hop_copies: sub
            .declared_hops
            .iter()
            .map(|h| HopCopyCount {
                hop_id: h.hop_id.clone(),
                declared_copies: h.declared_copies,
            })
            .collect(),
        observed_egress_bytes: expected.len(),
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
    let (ready, cal_done, abort_done, done) = (
        f("receiver.ready"),
        f("cal.done"),
        f("abort.done"),
        f("receiver.done"),
    );
    let nonce = next_fresh_nonce();
    let service = format!("uprotocol/v0/tck/scenario/abort_{nonce:016x}");
    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::Abort {
            cal_done_file: cal_done.clone(),
            abort_done_file: abort_done.clone(),
        },
        root: root.clone(),
        service: service.clone(),
        ready_file: ready.clone(),
        done_file: done.clone(),
        timeout_ms: DIRECT_WORKER_MS,
    };
    let tx_spec = SafetySenderSpec {
        mode: SenderMode::Abort {
            wait_cal_done: cal_done,
            abort_done_file: abort_done,
        },
        root,
        service,
        wait_ready: ready,
        wait_done: done,
        nonce,
        source: TopicFields::from_uri(&scenario.topic_uri()?),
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
        detail: "1-slot SHM codec abort scrubbed in /dev/shm and advanced sender counter"
            .to_owned(),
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
        (ProtectionKind::E2eProfile1, &fault.status_prefix, true),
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
        detail: format!(
            "E2E Profile 1 1-bit flip receiver refusal={}",
            ex.rx.refusal
        ),
    })
}

struct BlackChannelCohort {
    tx: SafetySenderReport,
    relay_a: QmRelayReport,
    relay_b: QmRelayReport,
    rx: SafetyReceiverReport,
}

fn run_black_channel_cohort(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    subdir: &str,
    params: (&str, u64, bool),
) -> Result<BlackChannelCohort, String> {
    let (status_prefix, nonce, inject_flip) = params;
    let route = scenario.protected_route()?;
    let relay_a_auth = scenario
        .relay_a_authority
        .as_deref()
        .ok_or("missing relay_a")?;
    let relay_b_auth = scenario
        .relay_b_authority
        .as_deref()
        .ok_or("missing relay_b")?;
    let (root, sync_dir) = prepare_shm_subdir(tmp, subdir)?;
    let f = |n: &str| sync_dir.join(n).display().to_string();
    let (a_ready, b_ready, z_ready, rb_ready, rb_done, rx_done) = (
        f("service_a.ready"),
        f("service_b.ready"),
        f("zenoh_listener.ready"),
        f("relay_b.ready"),
        f("relay_b.done"),
        f("receiver.done"),
    );
    let uuid = fresh_uuid_v7(nonce);
    let svc_a = format!("uprotocol/v0/tck/black_channel/{subdir}_ingress_{nonce:016x}");
    let svc_b = format!("uprotocol/v0/tck/black_channel/{subdir}_egress_{nonce:016x}");
    let source_key = route_source_key_for_uri(&route.declared_source);
    let z_topic = canonical_zenoh_uri_string(&route.declared_source)?;
    let topic = TopicFields::from_uri(&route.declared_source);
    let enc = route.protected_encoding.0;

    let tx_spec = SafetySenderSpec {
        mode: SenderMode::E2e {
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            inject_bitflip: false,
        },
        root: root.clone(),
        service: svc_a.clone(),
        wait_ready: a_ready.clone(),
        wait_done: rx_done.clone(),
        nonce,
        source: topic.clone(),
        encoding_id: enc,
        ttl_ms: scenario.route.ttl_ms,
        status_prefix: status_prefix.to_owned(),
        timeout_ms: BC_WORKER_MS,
    };
    let ra_spec = QmRelaySpec {
        direction: RelayDirection::ShmToZenoh {
            ingress_ready_file: a_ready,
            inject_zenoh_bitflip: inject_flip,
        },
        root: root.clone(),
        service: svc_a,
        zenoh_ready_file: z_ready.clone(),
        relay_b_ready_file: rb_ready.clone(),
        relay_b_done_file: rb_done.clone(),
        zenoh_authority: relay_a_auth.to_owned(),
        zenoh_topic_uri: z_topic.clone(),
        source_key,
        allowed_encoding: enc,
        timeout_ms: BC_WORKER_MS,
    };
    let rb_spec = QmRelaySpec {
        direction: RelayDirection::ZenohToShm {
            wait_egress_ready: b_ready.clone(),
            wait_receiver_done: rx_done.clone(),
        },
        root: root.clone(),
        service: svc_b.clone(),
        zenoh_ready_file: z_ready,
        relay_b_ready_file: rb_ready,
        relay_b_done_file: rb_done,
        zenoh_authority: relay_b_auth.to_owned(),
        zenoh_topic_uri: z_topic,
        source_key,
        allowed_encoding: enc,
        timeout_ms: BC_WORKER_MS,
    };
    let rx_spec = SafetyReceiverSpec {
        mode: ReceiverMode::E2e {
            nonce,
            uuid_msb: uuid.msb(),
            uuid_lsb: uuid.lsb(),
            declared: topic,
            expected_encoding: enc,
            declared_data_id: Some(route.declared_data_id.raw),
            expect_bitflip: inject_flip,
        },
        root,
        service: svc_b,
        ready_file: b_ready,
        done_file: rx_done,
        timeout_ms: BC_WORKER_MS,
    };

    let outs = wait_group_bounded(
        vec![
            ("safety-sender", spawn_role(bin, "safety-sender", &tx_spec)?),
            ("qm-relay-a", spawn_role(bin, "qm-relay", &ra_spec)?),
            ("qm-relay-b", spawn_role(bin, "qm-relay", &rb_spec)?),
            (
                "safety-receiver",
                spawn_role(bin, "safety-receiver", &rx_spec)?,
            ),
        ],
        BC_TIMEOUT,
    )?;
    let [tx_o, ra_o, rb_o, rx_o]: [_; 4] = outs.try_into().map_err(|_| "expected 4 outputs")?;
    let tx: SafetySenderReport = parse_report(&tx_o.stdout, "safety-sender")?;
    let relay_a: QmRelayReport = parse_report(&ra_o.stdout, "qm-relay-a")?;
    let relay_b: QmRelayReport = parse_report(&rb_o.stdout, "qm-relay-b")?;
    let rx: SafetyReceiverReport = parse_report(&rx_o.stdout, "safety-receiver")?;
    verify_distinct_pids(&[
        ("safety-sender", tx_o.pid, tx.pid),
        ("qm-relay-a", ra_o.pid, relay_a.pid),
        ("qm-relay-b", rb_o.pid, relay_b.pid),
        ("safety-receiver", rx_o.pid, rx.pid),
    ])?;
    Ok(BlackChannelCohort {
        tx,
        relay_a,
        relay_b,
        rx,
    })
}

fn run_black_channel_subcase(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    sub: &ScenarioSubcase,
) -> Result<SubcaseObservation, String> {
    let route = scenario.protected_route()?;
    let nonce = next_fresh_nonce();
    let expected_inner = encode_plain_status_wire(&sub.status_prefix, nonce)?;
    let c = run_black_channel_cohort(
        bin,
        tmp,
        scenario,
        &sub.id,
        (&sub.status_prefix, nonce, false),
    )?;
    if c.tx.delivered != 1
        || c.tx.encoding != route.protected_encoding.0
        || c.tx.data_id != Some(route.declared_data_id.raw)
        || c.relay_a.forwarded != 1
        || c.relay_a.bitflip_injected
        || c.relay_b.forwarded != 1
        || c.relay_b.delivered != 1
        || c.rx.delivered != 1
        || c.rx.refusal != "none"
        || c.rx.encoding != Some(route.protected_encoding.0)
        || c.rx.data_id != Some(route.declared_data_id.raw)
    {
        return Err("black-channel positive roundtrip verification failed".to_owned());
    }
    let first_egress = decode_hex(&c.tx.egress_hex)?;
    let last_ingress = decode_hex(&c.rx.ingress_hex)?;
    let (first_meta, last_meta) = if scenario.verify_outer_metadata_equality {
        (decode_hex(&c.tx.meta_hex)?, decode_hex(&c.rx.meta_hex)?)
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(SubcaseObservation {
        subcase_id: sub.id.clone(),
        observed_sent: 1,
        expected_payload_bytes: expected_inner,
        deliveries: vec![DeliveryObservation {
            recipient_id: "safety-receiver".to_owned(),
            observed_payload_bytes: decode_hex(&c.rx.inner_hex)?,
        }],
        declared_hop_copies: sub
            .declared_hops
            .iter()
            .map(|h| HopCopyCount {
                hop_id: h.hop_id.clone(),
                declared_copies: h.declared_copies,
            })
            .collect(),
        observed_egress_bytes: first_egress.len(),
        observed_refusal_cause: None,
        replay_window: None,
        black_channel_frames: Some(BlackChannelFrameEvidence {
            first_shm_egress_bytes: first_egress,
            last_shm_ingress_bytes: last_ingress,
            first_outer_metadata_bytes: first_meta,
            last_outer_metadata_bytes: last_meta,
        }),
    })
}

fn run_black_channel_bitflip_fault(
    bin: &Path,
    tmp: &PrivateTempDir,
    scenario: &ScenarioConfig,
    fault: &ScenarioFault,
) -> Result<FaultCheckEvidence, String> {
    let nonce = next_fresh_nonce();
    let c = run_black_channel_cohort(
        bin,
        tmp,
        scenario,
        "fault_bitflip",
        (&fault.status_prefix, nonce, true),
    )?;
    if c.relay_a.forwarded != 1
        || !c.relay_a.bitflip_injected
        || c.relay_b.forwarded != 1
        || c.relay_b.delivered != 1
    {
        return Err("QM relay forwarding or bitflip injection verification failed".to_owned());
    }
    let (first_egress, last_ingress) = (
        decode_hex(&c.tx.egress_hex)?,
        decode_hex(&c.rx.ingress_hex)?,
    );
    if hamming_distance_bits(&first_egress, &last_ingress) != Some(1) {
        return Err("Zenoh hop bit-flip did not alter exactly 1 bit".to_owned());
    }
    if scenario.verify_outer_metadata_equality {
        let (first_meta, last_meta) = (decode_hex(&c.tx.meta_hex)?, decode_hex(&c.rx.meta_hex)?);
        if first_meta.is_empty() || first_meta != last_meta {
            return Err("outer UAttributes metadata mutated during Zenoh hop bit-flip".to_owned());
        }
    }
    Ok(FaultCheckEvidence {
        fault: FaultInjectionKind::BitFlip,
        injected_events: 1,
        observed_deliveries: c.rx.delivered,
        observed_egress_bytes: last_ingress.len(),
        observed_refusal_cause: (c.rx.delivered == 0 && c.rx.refusal == "invalid_e2e_integrity")
            .then_some(RefusalCause::InvalidE2eIntegrity),
        abort_scrub: None,
        detail: format!(
            "Zenoh hop 1-bit flip safety-receiver refusal={}",
            c.rx.refusal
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
    if scenario.validate().is_err() || scenario.row_id != spec.id {
        return empty_evidence();
    }
    let Ok(tmp) = PrivateTempDir::new(&scenario.name) else {
        return empty_evidence();
    };

    let subcases = scenario
        .subcases
        .iter()
        .map(|s| {
            match scenario.topology {
                TopologyKind::DirectTwoProcess => run_direct_subcase(worker_bin, &tmp, scenario, s),
                TopologyKind::BlackChannelFourProcess => {
                    run_black_channel_subcase(worker_bin, &tmp, scenario, s)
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
            (TopologyKind::BlackChannelFourProcess, ScenarioFaultKind::BitFlip) => {
                run_black_channel_bitflip_fault(worker_bin, &tmp, scenario, f)
                    .unwrap_or_else(|e| failed_fault(FaultInjectionKind::BitFlip, e))
            }
            (TopologyKind::BlackChannelFourProcess, ScenarioFaultKind::CodecAbortAfterReserve) => {
                failed_fault(
                    FaultInjectionKind::CodecAbortAfterReserve,
                    "codec_abort_after_reserve unsupported on black_channel_four_process"
                        .to_owned(),
                )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hamming_distance_counts_exact_single_bit_flip_and_rejects_length_skew() {
        let orig = [0xAA_u8, 0x55, 0x0F, 0xF0];
        let mut flipped = orig;
        flipped[3] ^= 0x01;
        assert_eq!(hamming_distance_bits(&orig, &orig), Some(0));
        assert_eq!(hamming_distance_bits(&orig, &flipped), Some(1));
        flipped[0] ^= 0x80;
        assert_eq!(hamming_distance_bits(&orig, &flipped), Some(2));
        assert_eq!(hamming_distance_bits(&orig, &orig[..3]), None);
    }
}
