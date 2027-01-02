// SPDX-License-Identifier: Apache-2.0

//! CLI entrypoint for `up-tck-agent`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use up_tck_agent::cli::{CliError, parse_args};
use up_tck_agent::protocol::AgentSession;
use up_tck_agent::runner::{RunConfig, connect_and_run};
use up_tck_agent::zenoh_backend::AgentBackend;

fn main() -> ExitCode {
    let config = match parse_args(std::env::args().skip(1)) {
        Ok(cfg) => cfg,
        Err(CliError::HelpRequested) => {
            println!("{}", CliError::HelpRequested);
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("up-tck-agent: {err}");
            return ExitCode::from(2);
        }
    };

    let backend = AgentBackend::new(config.transport);
    let mut session = AgentSession::new(config.sdk_name, backend);

    match connect_and_run(config.manager, &mut session, RunConfig::default()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("up-tck-agent: {err}");
            ExitCode::FAILURE
        }
    }
}
