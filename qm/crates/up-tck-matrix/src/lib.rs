// SPDX-License-Identifier: Apache-2.0

//! Executable 2x2x2 + Streamer compatibility matrix (`M01..M16`), declarative
//! multi-process scenario harness, and fail-closed capability board renderer
//! for `up-tck`.

pub mod catalog;
pub mod evaluator;
pub mod model;
mod process_harness;
pub mod render;
pub mod roles;
pub mod runner;
pub mod scenario;
mod transports;
pub mod wires;

pub use evaluator::{LiveMatrixAdapter, UnwiredAdapter};
pub use process_harness::PrivateTempDir;
