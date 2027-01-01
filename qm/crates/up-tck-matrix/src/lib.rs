// SPDX-License-Identifier: Apache-2.0

//! Executable 2x2x2 + Streamer compatibility matrix (`M01..M16`), declarative
//! multi-process scenario harness, live `up-streamer` local IPC smoke runner,
//! and zero self-deception capability board renderer for `up-tck`.

pub mod catalog;
pub mod evaluator;
pub mod ipc_smoke;
pub mod model;
mod process_harness;
pub mod render;
pub mod roles;
pub mod runner;
pub mod scenario;
mod transports;
pub mod wires;

pub use evaluator::{LiveMatrixAdapter, UnwiredAdapter};
