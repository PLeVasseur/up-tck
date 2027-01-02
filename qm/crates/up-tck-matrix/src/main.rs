// SPDX-License-Identifier: Apache-2.0

//! CLI entrypoint for `up-tck-matrix`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use up_tck_matrix::evaluator::{CapabilityBoard, LiveMatrixAdapter, UnwiredAdapter};
use up_tck_matrix::instrumentation::CountingSystemAlloc;
use up_tck_matrix::model::RowStatus;
use up_tck_matrix::render::{BoardFormat, render_scenario_result};
use up_tck_matrix::roles::run_internal_scenario_worker;
use up_tck_matrix::runner::run_scenario_file;

#[global_allocator]
static GLOBAL_ALLOC: CountingSystemAlloc = CountingSystemAlloc::new();

fn usage() -> &'static str {
    "Usage: up-tck-matrix [--board] [--unwired] [--scenario <PATH>] [--format <markdown|json> | --json]\n\
     \n\
     Options:\n\
       --board                   Evaluate built-in declarative scenarios and print the 16-row board\n\
       --unwired                 With --board, skip live scenarios and print the 0/16 PASS unwired board (zero child spawns)\n\
       --scenario <PATH>         Run a single declarative scenario JSON file against its matching catalog row\n\
       --format <markdown|json>  Output format (default: markdown)\n\
       --json                    Shorthand for --format json\n\
       -h, --help                Print this usage message"
}

fn parse_format(val: &str) -> Result<BoardFormat, String> {
    match val {
        "markdown" => Ok(BoardFormat::Markdown),
        "json" => Ok(BoardFormat::Json),
        other => Err(format!(
            "unknown --format '{other}' (expected markdown or json)"
        )),
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();

    // Hidden internal child-process worker mode used by the scenario runner so
    // safety endpoints execute in distinct OS processes.
    if raw_args.first().map(String::as_str) == Some("--internal-scenario-worker") {
        let Some(role) = raw_args.get(1) else {
            eprintln!("up-tck-matrix: missing role for --internal-scenario-worker");
            return ExitCode::from(2);
        };
        return match run_internal_scenario_worker(role, &raw_args[2..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("up-tck-matrix scenario worker error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let mut show_board = false;
    let mut unwired_board = false;
    let mut scenario_path: Option<PathBuf> = None;
    let mut format = BoardFormat::Markdown;
    let mut args = raw_args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return ExitCode::SUCCESS;
            }
            "--board" => {
                show_board = true;
            }
            "--unwired" => {
                unwired_board = true;
            }
            "--scenario" => match args.next() {
                Some(path) => scenario_path = Some(PathBuf::from(path)),
                None => {
                    eprintln!("up-tck-matrix: missing value for --scenario");
                    return ExitCode::from(2);
                }
            },
            "--json" => {
                format = BoardFormat::Json;
            }
            "--format" => match args.next() {
                Some(val) => match parse_format(&val) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => {
                        eprintln!("up-tck-matrix: {msg}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("up-tck-matrix: missing value for --format");
                    return ExitCode::from(2);
                }
            },
            other => {
                if let Some(val) = other.strip_prefix("--format=") {
                    match parse_format(val) {
                        Ok(parsed) => format = parsed,
                        Err(msg) => {
                            eprintln!("up-tck-matrix: {msg}");
                            return ExitCode::from(2);
                        }
                    }
                } else if let Some(val) = other.strip_prefix("--scenario=") {
                    scenario_path = Some(PathBuf::from(val));
                } else {
                    eprintln!("up-tck-matrix: unknown argument '{other}'");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if let Some(path) = scenario_path {
        if show_board || unwired_board {
            eprintln!("up-tck-matrix: --scenario cannot be combined with --board or --unwired");
            return ExitCode::from(2);
        }
        return match run_scenario_file(&path) {
            Ok((scenario, result)) => {
                print!("{}", render_scenario_result(&scenario, &result, format));
                if matches!(result.status, RowStatus::Pass { .. }) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("up-tck-matrix: scenario error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if !show_board {
        eprintln!("up-tck-matrix: specify --board or --scenario <PATH> (use --help for usage)");
        return ExitCode::from(2);
    }

    let board = if unwired_board {
        CapabilityBoard::evaluate(&UnwiredAdapter)
    } else {
        CapabilityBoard::evaluate(&LiveMatrixAdapter)
    };
    print!("{}", board.render(format));
    if !unwired_board && board.summary().fail > 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
