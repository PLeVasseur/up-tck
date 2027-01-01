// SPDX-License-Identifier: Apache-2.0

//! CLI entrypoint for `up-tck-matrix`.

use std::process::ExitCode;

use up_tck_matrix::evaluator::{CapabilityBoard, DayOneUnwiredAdapter};
use up_tck_matrix::render::BoardFormat;

fn usage() -> &'static str {
    "Usage: up-tck-matrix --board [--format <markdown|json> | --json]\n\
     \n\
     Options:\n\
       --board                   Print the 16-row (M01..M16) capability board\n\
       --format <markdown|json>  Output format (default: markdown)\n\
       --json                    Shorthand for --format json\n\
       -h, --help                Print this usage message"
}

fn main() -> ExitCode {
    let mut show_board = false;
    let mut format = BoardFormat::Markdown;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{}", usage());
                return ExitCode::SUCCESS;
            }
            "--board" => {
                show_board = true;
            }
            "--json" => {
                format = BoardFormat::Json;
            }
            "--format" => match args.next().as_deref() {
                Some("markdown") => format = BoardFormat::Markdown,
                Some("json") => format = BoardFormat::Json,
                Some(other) => {
                    eprintln!(
                        "up-tck-matrix: unknown --format '{other}' (expected markdown or json)"
                    );
                    return ExitCode::from(2);
                }
                None => {
                    eprintln!("up-tck-matrix: missing value for --format");
                    return ExitCode::from(2);
                }
            },
            other => {
                if let Some(val) = other.strip_prefix("--format=") {
                    match val {
                        "markdown" => format = BoardFormat::Markdown,
                        "json" => format = BoardFormat::Json,
                        _ => {
                            eprintln!(
                                "up-tck-matrix: unknown --format '{val}' (expected markdown or json)"
                            );
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    eprintln!("up-tck-matrix: unknown argument '{other}'");
                    return ExitCode::from(2);
                }
            }
        }
    }

    if !show_board {
        eprintln!("up-tck-matrix: specify --board (use --help for usage)");
        return ExitCode::from(2);
    }

    let board = CapabilityBoard::evaluate(&DayOneUnwiredAdapter);
    print!("{}", board.render(format));
    ExitCode::SUCCESS
}
