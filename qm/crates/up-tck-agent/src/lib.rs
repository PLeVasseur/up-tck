// SPDX-License-Identifier: Apache-2.0

//! Fail-closed Rust Technology Compatibility Kit (TCK) control agent.
//!
//! Fixes the upstream `up-tck` Rust agent defects documented in `XCHK-11`:
//! - Accepts `--transport`, `--sdkname`, and `--manager` (default `127.0.0.5:33333`).
//! - Strictly validates `--transport` with zero silent fallback to socket.
//! - Decodes split and coalesced TCP JSON frames with bounded buffering.
//! - Returns explicit error statuses (`UNIMPLEMENTED`, `INVALID_ARGUMENT`,
//!   `FAILED_PRECONDITION`, `NOT_FOUND`, `ALREADY_EXISTS`) instead of `OK`
//!   for unknown, malformed, or unwired actions.

pub mod cli;
pub mod json;
pub mod protocol;
pub mod runner;
