// SPDX-License-Identifier: Apache-2.0

//! CLI entrypoint for `up-tck-matrix`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use up_tck_matrix::evaluator::{CapabilityBoard, LiveMatrixAdapter, UnwiredAdapter};
use up_tck_matrix::ipc_smoke::{run_internal_ipc_fixture, run_live_streamer_ipc_smoke};
use up_tck_matrix::model::RowStatus;
use up_tck_matrix::render::{BoardFormat, render_ipc_smoke_only, render_scenario_result};
use up_tck_matrix::roles::run_internal_scenario_worker;
use up_tck_matrix::runner::run_scenario_file;

fn usage() -> &'static str {
    "Usage: up-tck-matrix [--board] [--unwired] [--scenario <PATH>] [--ipc-smoke [PATH] | ipc-smoke] [--streamer-bin <PATH>] [--format <markdown|json> | --json]\n\
     \n\
     Options:\n\
       --board                   Evaluate built-in declarative scenarios and print the 16-row board\n\
       --unwired                 With --board, skip live scenarios and print the 0/16 PASS unwired board (zero child spawns)\n\
       --scenario <PATH>         Run a single declarative scenario JSON file against its matching catalog row\n\
       --ipc-smoke [PATH]        Run live spawned up-streamer Unix IPC smoke + spawned-child break-test (LOCAL_IPC_ONLY)\n\
       ipc-smoke                 Subcommand alias for --ipc-smoke\n\
       --streamer-bin <PATH>     Explicit path to compiled up-streamer binary (overrides UP_STREAMER_BIN)\n\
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

    // Hidden internal child-process fixture mode used by `ipc_smoke` break-tests
    // so faulty children exercise the exact same spawn + ready-file + socket harness.
    if raw_args.first().map(String::as_str) == Some("--internal-ipc-fixture") {
        let Some(mode) = raw_args.get(1) else {
            eprintln!("up-tck-matrix: missing mode for --internal-ipc-fixture");
            return ExitCode::from(2);
        };
        return match run_internal_ipc_fixture(mode, &raw_args[2..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("up-tck-matrix fixture error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    // Hidden internal child-process worker mode used by the scenario runner so
    // safety endpoints and untrusted QM relays execute in distinct OS processes.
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
    let mut run_ipc_smoke = false;
    let mut streamer_bin: Option<PathBuf> = None;
    let mut format = BoardFormat::Markdown;
    let mut args = raw_args.into_iter().peekable();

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
            "--ipc-smoke" | "ipc-smoke" => {
                run_ipc_smoke = true;
                if args
                    .peek()
                    .is_some_and(|next| !next.starts_with('-') && next != "ipc-smoke")
                    && let Some(path) = args.next()
                {
                    streamer_bin = Some(PathBuf::from(path));
                }
            }
            "--streamer-bin" => match args.next() {
                Some(path) => streamer_bin = Some(PathBuf::from(path)),
                None => {
                    eprintln!("up-tck-matrix: missing value for --streamer-bin");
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
                } else if let Some(val) = other.strip_prefix("--ipc-smoke=") {
                    run_ipc_smoke = true;
                    streamer_bin = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--streamer-bin=") {
                    streamer_bin = Some(PathBuf::from(val));
                } else {
                    eprintln!("up-tck-matrix: unknown argument '{other}'");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if let Some(path) = scenario_path {
        if show_board || unwired_board || run_ipc_smoke || streamer_bin.is_some() {
            eprintln!(
                "up-tck-matrix: --scenario cannot be combined with --board, --unwired, --ipc-smoke, or --streamer-bin"
            );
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

    if !show_board && !run_ipc_smoke {
        eprintln!(
            "up-tck-matrix: specify --board, --scenario <PATH>, and/or --ipc-smoke (use --help for usage)"
        );
        return ExitCode::from(2);
    }

    if unwired_board && !show_board {
        eprintln!("up-tck-matrix: --unwired requires --board");
        return ExitCode::from(2);
    }

    if streamer_bin.is_some() && !run_ipc_smoke {
        eprintln!("up-tck-matrix: --streamer-bin requires --ipc-smoke");
        return ExitCode::from(2);
    }

    let ipc_report = if run_ipc_smoke {
        let resolved_path = streamer_bin.or_else(|| {
            env::var_os("UP_STREAMER_BIN")
                .filter(|raw| !raw.is_empty())
                .map(PathBuf::from)
        });
        let Some(bin_path) = resolved_path else {
            eprintln!(
                "up-tck-matrix: --ipc-smoke requires a compiled up-streamer binary via --ipc-smoke <PATH>, --streamer-bin <PATH>, or UP_STREAMER_BIN"
            );
            return ExitCode::from(2);
        };
        match run_live_streamer_ipc_smoke(&bin_path) {
            Ok(report) => Some(report),
            Err(err) => {
                eprintln!("up-tck-matrix: IPC_SMOKE FAIL: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    if show_board {
        let board = if unwired_board {
            CapabilityBoard::evaluate(&UnwiredAdapter)
        } else {
            CapabilityBoard::evaluate(&LiveMatrixAdapter)
        };
        print!(
            "{}",
            board.render_with_ipc_smoke(format, ipc_report.as_ref())
        );
        if !unwired_board && board.summary().fail > 0 {
            return ExitCode::FAILURE;
        }
    } else if let Some(report) = ipc_report.as_ref() {
        print!("{}", render_ipc_smoke_only(report, format));
    }
    ExitCode::SUCCESS
}
