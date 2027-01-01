// SPDX-License-Identifier: Apache-2.0

//! Executable 2x2x2 + Streamer compatibility matrix (`M01..M16`), live
//! `up-streamer` local IPC smoke runner, and zero self-deception capability
//! board renderer for `up-tck`.

pub mod black_channel_iceoryx2_zenoh_probe;
pub mod catalog;
pub mod evaluator;
pub mod iceoryx2_protobuf_probe;
pub mod ipc_smoke;
pub mod model;
mod process_harness;
pub mod render;

pub use evaluator::{LiveMatrixAdapter, UnwiredAdapter};
