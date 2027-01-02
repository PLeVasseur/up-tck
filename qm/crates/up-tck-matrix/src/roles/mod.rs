// SPDX-License-Identifier: Apache-2.0

//! Reusable child-process role executors (`safety-sender`, `safety-receiver`,
//! `safety-streamer`, `qm-streamer-ingress`, `qm-streamer-egress`) dispatched via
//! `--internal-scenario-worker <role> <spec-json>`.

use std::io::Write;

use serde::Serialize;

pub mod endpoint;
pub mod qm_streamer;
pub mod streamer;

/// Prefix written to stdout before a worker's single-line JSON report.
pub const WORKER_REPORT_PREFIX: &str = "SCENARIO_WORKER_REPORT ";

pub(crate) fn emit_worker_report<T: Serialize>(report: &T) -> Result<(), String> {
    let json =
        serde_json::to_string(report).map_err(|err| format!("serialize worker report: {err}"))?;
    println!("{WORKER_REPORT_PREFIX}{json}");
    let _ = std::io::stdout().flush();
    Ok(())
}

/// Internal child-process worker dispatcher invoked via
/// `up-tck-matrix --internal-scenario-worker <role> <spec-json>`.
///
/// # Errors
///
/// Returns a plain-text error description on unknown role, malformed JSON spec,
/// transport failure, codec/E2E failure, or timeout.
pub fn run_internal_scenario_worker(role: &str, args: &[String]) -> Result<(), String> {
    crate::process_harness::install_worker_stdin_shutdown_watcher();
    let spec_json = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| format!("missing JSON spec argument for worker role '{role}'"))?;
    match role {
        "safety-sender" => endpoint::run_safety_sender(spec_json),
        "safety-receiver" => endpoint::run_safety_receiver(spec_json),
        "safety-streamer" => streamer::run_safety_streamer(spec_json),
        "qm-streamer-ingress" => qm_streamer::run_qm_streamer_ingress(spec_json),
        "qm-streamer-egress" => qm_streamer::run_qm_streamer_egress(spec_json),
        other => Err(format!("unknown scenario worker role '{other}'")),
    }
}
