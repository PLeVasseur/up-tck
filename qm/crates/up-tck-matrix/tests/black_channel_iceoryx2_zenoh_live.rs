// SPDX-License-Identifier: Apache-2.0

//! Live four-process cross-domain Black-Channel integration verification for
//! matrix row `M08`:
//! `iceoryx2(no_std, Safety) -> QM Streamer -> zenoh(QM) -> QM Streamer -> iceoryx2(no_std, Safety)`.
//!
//! Verifies:
//! 1. All four workers (`safety-sender`, `qm-relay-a`, `qm-relay-b`,
//!    `safety-receiver`) execute in four pairwise distinct OS PIDs distinct
//!    from the test harness PID.
//! 2. Positive roundtrip delivers byte-identical E2E Profile 1 frames across
//!    both untrusted QM Streamer + Zenoh hops (`first_shm_egress_bytes ==
//!    last_shm_ingress_bytes`), with `<= 1` declared copy per SHM hop and
//!    exact inner Protobuf payload recovery.
//! 3. Planted 1-bit flip inside the Zenoh hop (`--inject-zenoh-bitflip`) is
//!    forwarded blindly by both QM relays (`forwarded=1` each, zero E2E
//!    verification in QM) and rejected by `safety-receiver` with
//!    `RefusalCause::InvalidE2eIntegrity` (`DATA_LOSS`) and `0` deliveries.
//! 4. Non-circular boundary enforcement across the 4-PID path rejects both
//!    plain-encoding (`0x0002`) retagging and off-topic authority spoofing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use up_tck_matrix::black_channel_iceoryx2_zenoh_probe::run_black_channel_iceoryx2_zenoh_probe_with_worker_bin;
use up_tck_matrix::catalog::matrix_catalog;
use up_tck_matrix::evaluator::evaluate_row;
use up_tck_matrix::iceoryx2_protobuf_probe::{PROTOBUF_E2E_PROFILE1_ENCODING, PROTOBUF_ENCODING};
use up_tck_matrix::ipc_smoke::ExclusiveTempDir;
use up_tck_matrix::model::{
    FaultInjectionKind, ProbeOutcome, RefusalCause, RowStatus, VerificationStatus, VerificationTool,
};

fn matrix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_up-tck-matrix")
}

fn parse_kv(stdout: &str, prefix: &str) -> BTreeMap<String, String> {
    let line = stdout
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("missing '{prefix}' in stdout: {stdout}"));
    let mut map = BTreeMap::new();
    for tok in line.split_whitespace().skip(1) {
        if let Some((k, v)) = tok.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    map
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn fresh_uuid_hex(nonce: u64) -> (String, String) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x0190_e4c3_1a2b_u64, |d| {
            u64::try_from(d.as_millis()).unwrap_or(0x0190_e4c3_1a2b_u64) & 0x0000_FFFF_FFFF_FFFF
        });
    let msb = (now_ms << 16) | 0x7000 | ((nonce >> 48) & 0x0FFF);
    let lsb = 0x8000_0000_0000_0000 | (nonce & 0x3FFF_FFFF_FFFF_FFFF);
    (format!("{msb:016x}"), format!("{lsb:016x}"))
}

fn fnv1a_route_source_key(
    authority: &[u8],
    type_id: u16,
    instance_id: u16,
    major: u8,
    resource: u16,
) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    let auth_len = u32::try_from(authority.len()).expect("authority fits u32");
    feed(&auth_len.to_be_bytes());
    feed(authority);
    feed(&type_id.to_be_bytes());
    feed(&instance_id.to_be_bytes());
    feed(&[major]);
    feed(&resource.to_be_bytes());
    hash
}

struct CohortOutputs {
    tx_pid: u32,
    relay_a_pid: u32,
    relay_b_pid: u32,
    rx_pid: u32,
    tx_out: Output,
    relay_a_out: Output,
    relay_b_out: Output,
    rx_out: Output,
}

struct CohortParams<'a> {
    label: &'a str,
    nonce: u64,
    relay_source_authority: &'a str,
    relay_allowed_encoding: u16,
    extra_tx_args: &'a [&'a str],
    extra_relay_a_args: &'a [&'a str],
    extra_rx_args: &'a [&'a str],
}

fn run_four_proc_cohort(params: &CohortParams<'_>) -> CohortOutputs {
    let tmp = ExclusiveTempDir::new(params.label).expect("create isolated temp dir");
    let shm_dir = tmp.path().join("shm");
    let sync_dir = tmp.path().join("sync");
    fs::create_dir_all(&shm_dir).expect("create shm dir");
    fs::create_dir_all(&sync_dir).expect("create sync dir");

    let service_a = format!(
        "uprotocol/v0/tck/black_channel/test_{}_a_{:016x}",
        params.label, params.nonce
    );
    let service_b = format!(
        "uprotocol/v0/tck/black_channel/test_{}_b_{:016x}",
        params.label, params.nonce
    );
    let service_a_ready = sync_dir.join("service_a.ready");
    let service_b_ready = sync_dir.join("service_b.ready");
    let zenoh_ready = sync_dir.join("zenoh_listener.ready");
    let relay_b_ready = sync_dir.join("relay_b.ready");
    let relay_b_done = sync_dir.join("relay_b.done");
    let receiver_done = sync_dir.join("receiver.done");

    let (uuid_msb, uuid_lsb) = fresh_uuid_hex(params.nonce);
    let nonce_hex = format!("{:016x}", params.nonce);
    let source_key_hex = format!(
        "{:016x}",
        fnv1a_route_source_key(
            params.relay_source_authority.as_bytes(),
            0x10AB,
            1,
            1,
            0x8001
        )
    );
    let allowed_enc_hex = format!("{:04x}", params.relay_allowed_encoding);
    let zenoh_topic_uri = format!("up://{}/10AB/1/1/8001", params.relay_source_authority);
    let shm_str = shm_dir.to_str().expect("UTF-8 shm_dir");

    let rx_child = Command::new(matrix_bin())
        .args([
            "--internal-black-channel-worker",
            "safety-receiver",
            "--root",
            shm_str,
            "--service-b",
            &service_b,
            "--service-b-ready-file",
            service_b_ready.to_str().expect("UTF-8"),
            "--receiver-done-file",
            receiver_done.to_str().expect("UTF-8"),
            "--nonce",
            &nonce_hex,
            "--uuid-msb",
            &uuid_msb,
            "--uuid-lsb",
            &uuid_lsb,
            "--timeout-ms",
            "15000",
        ])
        .args(params.extra_rx_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn safety-receiver");

    let relay_a_child = Command::new(matrix_bin())
        .args([
            "--internal-black-channel-worker",
            "qm-relay-a",
            "--root",
            shm_str,
            "--service-a",
            &service_a,
            "--zenoh-ready-file",
            zenoh_ready.to_str().expect("UTF-8"),
            "--relay-b-ready-file",
            relay_b_ready.to_str().expect("UTF-8"),
            "--service-a-ready-file",
            service_a_ready.to_str().expect("UTF-8"),
            "--wait-relay-b-done",
            relay_b_done.to_str().expect("UTF-8"),
            "--zenoh-authority",
            "qm.relay.a",
            "--zenoh-topic-uri",
            &zenoh_topic_uri,
            "--source-key",
            &source_key_hex,
            "--allowed-encoding",
            &allowed_enc_hex,
            "--timeout-ms",
            "15000",
        ])
        .args(params.extra_relay_a_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qm-relay-a");

    let relay_b_child = Command::new(matrix_bin())
        .args([
            "--internal-black-channel-worker",
            "qm-relay-b",
            "--root",
            shm_str,
            "--service-b",
            &service_b,
            "--wait-service-b-ready",
            service_b_ready.to_str().expect("UTF-8"),
            "--wait-zenoh-ready",
            zenoh_ready.to_str().expect("UTF-8"),
            "--relay-b-ready-file",
            relay_b_ready.to_str().expect("UTF-8"),
            "--relay-b-done-file",
            relay_b_done.to_str().expect("UTF-8"),
            "--wait-receiver-done",
            receiver_done.to_str().expect("UTF-8"),
            "--zenoh-authority",
            "qm.relay.b",
            "--zenoh-topic-uri",
            &zenoh_topic_uri,
            "--source-key",
            &source_key_hex,
            "--allowed-encoding",
            &allowed_enc_hex,
            "--timeout-ms",
            "15000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qm-relay-b");

    let tx_child = Command::new(matrix_bin())
        .args([
            "--internal-black-channel-worker",
            "safety-sender",
            "--root",
            shm_str,
            "--service-a",
            &service_a,
            "--wait-service-a-ready",
            service_a_ready.to_str().expect("UTF-8"),
            "--wait-receiver-done",
            receiver_done.to_str().expect("UTF-8"),
            "--nonce",
            &nonce_hex,
            "--uuid-msb",
            &uuid_msb,
            "--uuid-lsb",
            &uuid_lsb,
            "--timeout-ms",
            "15000",
        ])
        .args(params.extra_tx_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn safety-sender");

    let tx_pid = tx_child.id();
    let relay_a_pid = relay_a_child.id();
    let relay_b_pid = relay_b_child.id();
    let rx_pid = rx_child.id();
    let mut pids = BTreeSet::new();
    for pid in [std::process::id(), tx_pid, relay_a_pid, relay_b_pid, rx_pid] {
        assert!(pids.insert(pid), "duplicate OS PID detected: {pid}");
    }
    assert_eq!(pids.len(), 5);

    let rx_out = rx_child.wait_with_output().expect("wait safety-receiver");
    let relay_b_out = relay_b_child.wait_with_output().expect("wait qm-relay-b");
    let relay_a_out = relay_a_child.wait_with_output().expect("wait qm-relay-a");
    let tx_out = tx_child.wait_with_output().expect("wait safety-sender");

    CohortOutputs {
        tx_pid,
        relay_a_pid,
        relay_b_pid,
        rx_pid,
        tx_out,
        relay_a_out,
        relay_b_out,
        rx_out,
    }
}

#[test]
fn probe_evidence_for_m08_populates_two_shm_hops_matching_black_channel_frames_and_bitflip_fault() {
    let spec = matrix_catalog()
        .into_iter()
        .find(|row| row.id == "M08")
        .expect("M08 row must exist in catalog");

    let outcome =
        run_black_channel_iceoryx2_zenoh_probe_with_worker_bin(&spec, Path::new(matrix_bin()));
    let ProbeOutcome::Executed(ev) = &outcome else {
        panic!("expected ProbeOutcome::Executed for M08, got {outcome:?}");
    };

    assert_eq!(ev.executed_tools, vec![VerificationTool::TwoProc]);
    assert_eq!(ev.subcases.len(), 1);
    let sub = &ev.subcases[0];
    assert_eq!(sub.subcase_id, "black_channel_iceoryx2_zenoh_roundtrip");
    assert_eq!(sub.observed_sent, 1);
    assert_eq!(sub.deliveries.len(), 1);
    assert_eq!(sub.deliveries[0].recipient_id, "safety-receiver");
    assert_eq!(
        sub.deliveries[0].observed_payload_bytes,
        sub.expected_payload_bytes
    );
    assert_eq!(sub.declared_hop_copies.len(), 2);
    assert_eq!(
        sub.declared_hop_copies[0].hop_id,
        "safety_sender_to_ingress_shm"
    );
    assert_eq!(sub.declared_hop_copies[0].declared_copies, 1);
    assert_eq!(
        sub.declared_hop_copies[1].hop_id,
        "qm_relay_b_to_egress_shm"
    );
    assert_eq!(sub.declared_hop_copies[1].declared_copies, 1);

    let bc = sub
        .black_channel_frames
        .as_ref()
        .expect("black_channel_frames evidence must be present");
    assert!(!bc.first_shm_egress_bytes.is_empty());
    assert_eq!(bc.first_shm_egress_bytes, bc.last_shm_ingress_bytes);

    assert_eq!(ev.planted_fault_checks.len(), 1);
    let fault = &ev.planted_fault_checks[0];
    assert_eq!(fault.fault, FaultInjectionKind::BitFlip);
    assert_eq!(fault.injected_events, 1);
    assert_eq!(fault.observed_deliveries, 0);
    assert_eq!(
        fault.observed_refusal_cause,
        Some(RefusalCause::InvalidE2eIntegrity)
    );

    let scored = evaluate_row(spec, outcome);
    assert!(
        matches!(
            scored.status,
            RowStatus::Pass {
                verified_subcases: 1,
                max_declared_hop_copies: 1,
                total_observed_deliveries: 1,
                verified_fault_hooks: 1,
                ..
            }
        ),
        "expected M08 PASS, got {:?}",
        scored.status
    );
    assert_eq!(scored.verification, VerificationStatus::Partial);
    assert_eq!(
        scored.unrun_planned_tools,
        vec![
            VerificationTool::StaticVectors,
            VerificationTool::Stateright,
            VerificationTool::Miri,
            VerificationTool::Aeneas,
        ]
    );
}

#[test]
fn four_process_positive_roundtrip_and_zenoh_bitflip_prove_distinct_pids_and_blind_qm_relays() {
    // 1. Positive 4-PID roundtrip.
    let pos = run_four_proc_cohort(&CohortParams {
        label: "pos",
        nonce: 0x0102_0304_0506_0708,
        relay_source_authority: "veh.tck",
        relay_allowed_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
        extra_tx_args: &[],
        extra_relay_a_args: &[],
        extra_rx_args: &[],
    });
    assert!(
        pos.tx_out.status.success(),
        "tx stderr: {}",
        String::from_utf8_lossy(&pos.tx_out.stderr)
    );
    assert!(
        pos.relay_a_out.status.success(),
        "relay-a stderr: {}",
        String::from_utf8_lossy(&pos.relay_a_out.stderr)
    );
    assert!(
        pos.relay_b_out.status.success(),
        "relay-b stderr: {}",
        String::from_utf8_lossy(&pos.relay_b_out.stderr)
    );
    assert!(
        pos.rx_out.status.success(),
        "rx stderr: {}",
        String::from_utf8_lossy(&pos.rx_out.stderr)
    );

    let tx_kv = parse_kv(
        &String::from_utf8_lossy(&pos.tx_out.stdout),
        "BLACK_CHANNEL_SAFETY_TX ",
    );
    let ra_kv = parse_kv(
        &String::from_utf8_lossy(&pos.relay_a_out.stdout),
        "BLACK_CHANNEL_QM_RELAY_A ",
    );
    let rb_kv = parse_kv(
        &String::from_utf8_lossy(&pos.relay_b_out.stdout),
        "BLACK_CHANNEL_QM_RELAY_B ",
    );
    let rx_kv = parse_kv(
        &String::from_utf8_lossy(&pos.rx_out.stdout),
        "BLACK_CHANNEL_SAFETY_RX ",
    );

    assert_eq!(tx_kv["pid"], pos.tx_pid.to_string());
    assert_eq!(ra_kv["pid"], pos.relay_a_pid.to_string());
    assert_eq!(rb_kv["pid"], pos.relay_b_pid.to_string());
    assert_eq!(rx_kv["pid"], pos.rx_pid.to_string());
    assert!(
        ra_kv["locator"].starts_with("tcp/127.0.0.1:"),
        "expected bound ephemeral tcp/127.0.0.1:<port> locator, got {}",
        ra_kv["locator"]
    );
    assert_eq!(ra_kv["forwarded"], "1");
    assert_eq!(ra_kv["bitflip_injected"], "0");
    assert_eq!(rb_kv["forwarded"], "1");
    assert_eq!(rx_kv["delivered"], "1");
    assert_eq!(rx_kv["refusal"], "none");

    let egress = decode_hex_bytes(&tx_kv["egress_hex"]);
    let ingress = decode_hex_bytes(&rx_kv["ingress_hex"]);
    assert!(!egress.is_empty());
    assert_eq!(
        egress, ingress,
        "E2E frame bytes must traverse QM Streamer + Zenoh bit-identically"
    );

    // 2. Planted 1-bit flip inside Zenoh hop: both QM relays forward blindly (no E2E verify),
    //    safety-receiver rejects with DATA_LOSS (invalid_e2e_integrity) and 0 deliveries.
    let flip = run_four_proc_cohort(&CohortParams {
        label: "flip",
        nonce: 0x0a0b_0c0d_0e0f_1011,
        relay_source_authority: "veh.tck",
        relay_allowed_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
        extra_tx_args: &[],
        extra_relay_a_args: &["--inject-zenoh-bitflip"],
        extra_rx_args: &["--expect-bitflip"],
    });
    assert!(flip.tx_out.status.success());
    assert!(flip.relay_a_out.status.success());
    assert!(flip.relay_b_out.status.success());
    assert!(flip.rx_out.status.success());

    let f_tx = parse_kv(
        &String::from_utf8_lossy(&flip.tx_out.stdout),
        "BLACK_CHANNEL_SAFETY_TX ",
    );
    let f_ra = parse_kv(
        &String::from_utf8_lossy(&flip.relay_a_out.stdout),
        "BLACK_CHANNEL_QM_RELAY_A ",
    );
    let f_rb = parse_kv(
        &String::from_utf8_lossy(&flip.relay_b_out.stdout),
        "BLACK_CHANNEL_QM_RELAY_B ",
    );
    let f_rx = parse_kv(
        &String::from_utf8_lossy(&flip.rx_out.stdout),
        "BLACK_CHANNEL_SAFETY_RX ",
    );

    assert_eq!(f_ra["forwarded"], "1");
    assert_eq!(f_ra["bitflip_injected"], "1");
    assert_eq!(
        f_rb["forwarded"], "1",
        "QM relay B must forward flipped opaque bytes without E2E verification"
    );
    assert_eq!(f_rx["delivered"], "0");
    assert_eq!(f_rx["refusal"], "invalid_e2e_integrity");

    let f_egress = decode_hex_bytes(&f_tx["egress_hex"]);
    let f_ingress = decode_hex_bytes(&f_rx["ingress_hex"]);
    assert_eq!(f_egress.len(), f_ingress.len());
    let bit_diffs: u32 = f_egress
        .iter()
        .zip(f_ingress.iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    assert_eq!(
        bit_diffs, 1,
        "Zenoh hop fault must flip exactly 1 bit between first SHM egress and last SHM ingress"
    );
}

#[test]
fn four_process_safety_receiver_rejects_retagged_plain_encoding_and_off_topic_even_if_qm_forwards()
{
    let plain_hex = format!("{:04x}", PROTOBUF_ENCODING.0);
    let protected_hex = format!("{:04x}", PROTOBUF_E2E_PROFILE1_ENCODING.0);

    // 1. Even if untrusted QM relays are misconfigured to allow plain encoding 0x0002,
    //    safety-receiver enforces 0xF102 non-circularly and refuses unprotected_encoding.
    let retag = run_four_proc_cohort(&CohortParams {
        label: "retag",
        nonce: 0x1122_3344_5566_7788,
        relay_source_authority: "veh.tck",
        relay_allowed_encoding: PROTOBUF_ENCODING.0,
        extra_tx_args: &["--encoding-id", &plain_hex],
        extra_relay_a_args: &[],
        extra_rx_args: &["--protected-encoding", &protected_hex],
    });
    assert!(retag.tx_out.status.success());
    assert!(retag.relay_a_out.status.success());
    assert!(retag.relay_b_out.status.success());
    assert!(
        !retag.rx_out.status.success(),
        "safety-receiver must refuse retagged plain encoding even when QM relays forward it"
    );
    let retag_stderr = String::from_utf8_lossy(&retag.rx_out.stderr);
    assert!(
        retag_stderr.contains("unprotected_encoding"),
        "expected unprotected_encoding refusal, got: {retag_stderr}"
    );

    // 2. Even if untrusted QM relays route a validly sealed off-topic authority (`veh.offtopic`),
    //    safety-receiver bound to `veh.tck` rejects it as undeclared_source.
    let offtopic = run_four_proc_cohort(&CohortParams {
        label: "offtopic",
        nonce: 0x8877_6655_4433_2211,
        relay_source_authority: "veh.offtopic",
        relay_allowed_encoding: PROTOBUF_E2E_PROFILE1_ENCODING.0,
        extra_tx_args: &[
            "--source-authority",
            "veh.offtopic",
            "--encoding-id",
            &protected_hex,
        ],
        extra_relay_a_args: &[],
        extra_rx_args: &[
            "--declared-authority",
            "veh.tck",
            "--protected-encoding",
            &protected_hex,
        ],
    });
    assert!(offtopic.tx_out.status.success());
    assert!(offtopic.relay_a_out.status.success());
    assert!(offtopic.relay_b_out.status.success());
    assert!(
        !offtopic.rx_out.status.success(),
        "safety-receiver must reject validly sealed off-topic frame even when QM relays forward it"
    );
    let offtopic_stderr = String::from_utf8_lossy(&offtopic.rx_out.stderr);
    assert!(
        offtopic_stderr.contains("undeclared_source"),
        "expected undeclared_source refusal, got: {offtopic_stderr}"
    );
}
