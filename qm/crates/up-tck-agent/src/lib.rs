// SPDX-License-Identifier: Apache-2.0

//! Fail-closed Rust Technology Compatibility Kit (TCK) control agent.
//!
//! Enforces strict fail-closed behavior for the `up-tck` Rust control agent:
//! - Accepts `--transport`, `--sdkname`, and `--manager` (default `127.0.0.5:33333`).
//! - Strictly validates `--transport` with zero silent fallback to legacy `socket`
//!   (legacy `socket` transport is explicitly rejected fail-closed).
//! - Decodes split and coalesced TCP JSON frames with per-object 1 MiB framing limits,
//!   matching 64-level parse/write depth limits, duplicate-key rejection, and exact
//!   64-bit unsigned integer preservation backed by `serde` and `serde_json`.
//! - Aligns request envelopes with upstream Behave fields (`authority_name`, nested
//!   `data.payload` as well as top-level `payload`).
//! - Returns explicit error statuses (`UNIMPLEMENTED`, `INVALID_ARGUMENT`,
//!   `FAILED_PRECONDITION`, `NOT_FOUND`, `ALREADY_EXISTS`) instead of `OK` for
//!   unknown, malformed, or unwired actions.
//! - Wires `--transport zenoh` onto real `Arc<dyn up_rust::UTransport>`
//!   (`up_transport_zenoh::ZenohTransport`) + `up_wire_protobuf::ProtobufAttributesCodec`
//!   with full `ListenerGuard` RAII teardown and `onreceive` push delivery; unwired
//!   transports (`iceoryx2`, `lola`, `mqtt5`) continue to fail closed with `UNIMPLEMENTED`.

#![forbid(unsafe_code)]

pub mod cli;
pub mod json;
pub mod protocol;
pub mod runner;
pub mod zenoh_backend;
