<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Unverified coverage:** `15/16` compatibility rows remain `NOT_RUN` (including `M08` cross-domain Black Channel until the QM streamer driver is wired), `0/16` rows have complete verification coverage (`M03` is `PARTIAL` with only `2-Proc` run), `3/8` advertised SDK capabilities (`QM Owned`, `QM Byte-Loan`, `QM Typed`) have zero shipping middleware implementors (`NOT_IMPLEMENTED`), and shipping transport/wire bindings remain `UNPROVED_IN_AENEAS`.
- **Board summary:** Compatibility `1/16 PASS` (`M03`, `0 FAIL`, `15 NOT_RUN`) · Capability Conformance `3/8 PASS` (`0 FAIL`, `2 NOT_RUN`, `3 NOT_IMPLEMENTED`) · Verification `0/16 COMPLETE` (`1 PARTIAL`, `15 NOT_RUN`). `M03` (`scenarios/direct-iceoryx2-protobuf.json`) drives `Iceoryx2ShmPublisher` and `Iceoryx2ShmSubscriber` strictly through generic `up_core::Tx` and `up_core::Rx` with a counting `GlobalAlloc` (`0` allocator calls in the connected steady-state hot window), pass-through API call counters, `Held` pointer-identity verification, 1-slot `/dev/shm` abort scrub readback, 1-bit E2E Profile 1 flip refusal, and `TraitPathRefusal`. Pass `--board --unwired` to render the zero-spawn `0/16 PASS` unwired board.
- **Unwired transport execution and `onreceive` / `socket` gaps:** `up-tck-agent` rejects legacy `socket` transport fail-closed at CLI parsing (no silent fallback), returns `UNIMPLEMENTED` (`12`) for unwired transport data-plane actions (`initialize_transport`, `send`, `registerlistener`, `unregisterlistener`), and does not yet emit unsolicited asynchronous `onreceive` notifications (`UNIMPLEMENTED` until transport backends are wired).
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. `up-tck-agent` enforces `#![forbid(unsafe_code)]`; `up-tck-matrix` enforces `unsafe_code = "deny"` with one narrow `GlobalAlloc` wrapper over `std::alloc::System` for steady-state allocation measurement. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Toolchain and lockfile: `qm/rust-toolchain.toml` pins `1.100.1` (MSRV `1.89`), and `qm/Cargo.lock` locks `serde 1.0.230`, `serde_json 1.0.157`, and the five unpatched Git-pinned fork repositories (`up-rust`, `up-wire-protobuf-rust`, `up-wire-e2e-rust`, `up-transport-iceoryx2-rust`, `up-transport-zenoh-rust`) unified onto a single `up-core` package identity with zero `[patch]` overrides.

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK control agent supporting `--transport <iceoryx2|lola|zenoh|mqtt5>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Uses `serde` + `serde_json` with per-object 1 MiB framing limits, matching 64-level parse/write depth limits, duplicate-key rejection, exact `u64` preservation, and Behave-aligned fields (`authority_name`, nested `data.payload`).
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model, mandatory compile-time shipping SDK trait-spine checks (`src/capability.rs` and `tests/trait_spine.rs`), `CountingSystemAlloc` + pass-through `Tx`/`Rx` API counters + `Held` pointer-identity instrumentation (`src/instrumentation.rs`), declarative JSON scenario schema (`src/scenario.rs` + `scenarios/direct-iceoryx2-protobuf.json`), generic `Tx`/`Rx` multi-process scenario runner (`src/runner.rs`), and separated Compatibility / Capability Conformance / Verification board renderer (`--board`, `--board --unwired`, `--scenario <PATH>`, Markdown or `--format json`).

## Commands

```sh
cargo +1.100.1 fmt --manifest-path qm/Cargo.toml --check
cargo +1.100.1 clippy --manifest-path qm/Cargo.toml --all-targets --locked -- -D warnings
cargo +1.100.1 test --manifest-path qm/Cargo.toml --locked
cargo +1.100.1 test --manifest-path qm/Cargo.toml --release --locked
cargo +1.100.1 pkgid --manifest-path qm/Cargo.toml --locked -p up-core
cargo deny --manifest-path qm/Cargo.toml --config deny.toml --locked check
RUSTDOCFLAGS="-D warnings" cargo +1.100.1 doc --manifest-path qm/Cargo.toml --locked --no-deps
cargo +1.100.1 run -q --manifest-path qm/Cargo.toml -p up-tck-matrix --locked -- --board --json >/dev/null
cargo +1.100.1 run -q --manifest-path qm/Cargo.toml -p up-tck-matrix --locked -- \
  --scenario qm/crates/up-tck-matrix/scenarios/direct-iceoryx2-protobuf.json --json >/dev/null
```
