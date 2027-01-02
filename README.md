<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Unverified coverage:** `10/16` compatibility rows remain `NOT_RUN`, `0/16` rows have complete verification coverage (`M01`, `M02`, `M03`, `M06`, `M08`, and `M09` are `PARTIAL` with only multi-process live runs executed; StaticVectors, Stateright, Miri, Loom, Kani, Aeneas, and ELF-QEMU remain unrun), `3/10` advertised SDK capabilities (`QM Owned`, `QM Byte-Loan`, `QM Typed`) have zero shipping middleware implementors (`NOT_IMPLEMENTED`), and shipping transport/wire/driver bindings remain `UNPROVED_IN_AENEAS`.
- **Board summary:** Compatibility `6/16 PASS` (`M01`, `M02`, `M03`, `M06`, `M08`, `M09`, `0 FAIL`, `10 NOT_RUN`) · Capability Conformance `7/10 PASS` (`0 FAIL`, `0 NOT_RUN`, `3 NOT_IMPLEMENTED`) · Verification `0/16 COMPLETE` (`6 PARTIAL`, `10 NOT_RUN`).
  - `M01` (`scenarios/direct-iceoryx2-native-plain.json`): 2-PID direct `iceoryx2` `Held` route over generic `up_core::{Tx, Rx}` + `up_wire_native` Plain admission & `NativeLease` (`0` hot allocs, `0` `copy_payload_into`, verified `Held` pointer identity and loan alignment/generation, extent mismatch, expired TTL, and `TraitPathRefusal`).
  - `M02` (`scenarios/direct-iceoryx2-native-e2e.json`): 2-PID direct `iceoryx2` `Held` route over `up_wire_e2e` Profile 1 multi-span protection + `up_wire_native::ProtectedLease` (`0` hot allocs, interior padding excluded from CRC, covered-span bit-flip `DATA_LOSS`, duplicate replay refusal with intact `ReplayWindow`, and `TraitPathRefusal`).
  - `M03` (`scenarios/direct-iceoryx2-protobuf.json`): 2-PID direct `iceoryx2` `Held` route over generic `up_core::{Tx, Rx}` + `up-wire-protobuf-core` + `up-wire-e2e` (`0` hot allocs, `Held` pointer identity, 1-slot `/dev/shm` abort scrub readback, 1-bit E2E flip refusal, and `TraitPathRefusal`).
  - `M06` (`scenarios/streamer-iceoryx2-native-e2e.json`): 3-PID safety streamer instantiating `up_streamer_core::ForwardDriver` directly over `iceoryx2` `SourceAccess` ingress -> `iceoryx2` `Held` egress (`1` `SourceAccess` `copy_payload_into` and `0` `Rx::payload` borrows on ingress, `0` `copy_payload_into` and verified `Held` pointer identity on egress, `0` hot allocs, cross-process `/dev/shm` `MidCopySourceMutation` rejected by receiver as `DATA_LOSS`, and `TraitPathRefusal`).
  - `M08` (`scenarios/black-channel-iceoryx2-zenoh-protobuf.json`): 4-PID cross-domain Black-Channel QM streamer bridging `iceoryx2` SHM (`up_core::{Tx, Rx}`) with `up-streamer` (`ShmToClassicDriver`, `ClassicInboxListener`, `ClassicToShmDriver`) over `up-transport-zenoh` (`Arc<dyn up_rust::UTransport>`) and `up-wire-protobuf` (`Arc<dyn up_rust::AttributesCodec>`) with byte-identical E2E payload and outer `UAttributes` preservation, `0` SHM hot allocs, and 8 planted-fault checks (Classic bit-flip, Zenoh key mutation, unknown Protobuf metadata, withheld ingress release, cancel before exposure, cancel after exposure with zero retry, forced Classic fallback on native loan, and `TraitPathRefusal`).
  - `M09` (`scenarios/black-channel-iceoryx2-zenoh-replay-restart.json`): Persistent safety endpoints with a live `ReplayWindow` across clean QM streamer worker retirement and respawn under strictly distinct replacement OS PIDs (`iceoryx2 <-> Zenoh <-> iceoryx2`), verifying pre-restart and post-restart byte-identical E2E frames and canonical outer `UAttributes`, per-frame per-hop copy-out budget (`<= 1` `SourceAccess` copy-out per frame, `0` `Held` copies, `0` SHM hot allocs), post-restart `Replay` refusal with intact seeded replay window and follow-up advancement, and post-restart `WrongDataId` refusal with intact seeded replay window and follow-up admission at the same counter.
  - Pass `--board --unwired` to render the zero-spawn `0/16 PASS` unwired board.
- **Transport execution and `socket` gaps:** `up-tck-agent` wires `--transport zenoh` onto live `Arc<dyn up_rust::UTransport>` (`up_transport_zenoh::ZenohTransport` + `up_wire_protobuf::ProtobufAttributesCodec`) with `initialize_transport`, `send`, `registerlistener`, `unregisterlistener` (dropping all retained `ListenerGuard`s), and unsolicited `onreceive` push delivery. Legacy `socket` transport is rejected fail-closed at CLI parsing (no silent fallback), and unwired transports (`iceoryx2`, `lola`, `mqtt5`) continue to return `UNIMPLEMENTED` (`12`) for data-plane actions.
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. `up-tck-agent` enforces `#![forbid(unsafe_code)]`; `up-tck-matrix` enforces `unsafe_code = "deny"` with one narrow `GlobalAlloc` wrapper over `std::alloc::System` for steady-state allocation measurement. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Toolchain and lockfile: `qm/rust-toolchain.toml` pins `1.100.1` (MSRV `1.89`), and `qm/Cargo.lock` locks `serde 1.0.230`, `serde_json 1.0.158`, and the seven unpatched Git-pinned fork repositories (`up-rust`, `up-wire-protobuf-rust`, `up-wire-e2e-rust`, `up-wire-native-rust`, `up-streamer-rust`, `up-transport-iceoryx2-rust`, `up-transport-zenoh-rust`) unified onto single `up-core` and `up-wire-e2e` package identities with zero `[patch]` overrides.

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK control agent supporting `--transport <iceoryx2|lola|zenoh|mqtt5>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Uses `serde` + `serde_json` with per-object 1 MiB framing limits, matching 64-level parse/write depth limits, duplicate-key rejection, exact `u64` preservation, and Behave-aligned fields (`authority_name`, nested `data.payload`).
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model, mandatory compile-time shipping SDK trait-spine checks (`src/capability.rs` and `tests/trait_spine.rs`), `CountingSystemAlloc` + pass-through `Tx`/`Rx` API counters + `Held` pointer-identity instrumentation (`src/instrumentation.rs`), declarative JSON scenario schema (`src/scenario.rs` + `scenarios/*.json`), generic `Tx`/`Rx` and `ForwardDriver` multi-process scenario runner (`src/runner.rs`), and separated Compatibility / Capability Conformance / Verification board renderer (`--board`, `--board --unwired`, `--scenario <PATH>`, Markdown or `--format json`).

## Commands

```sh
cargo +1.100.1 fmt --manifest-path qm/Cargo.toml --check
cargo +1.100.1 clippy --manifest-path qm/Cargo.toml --all-targets --locked -- -D warnings
cargo +1.100.1 test --manifest-path qm/Cargo.toml --locked
cargo +1.100.1 test --manifest-path qm/Cargo.toml --release --locked
cargo +1.100.1 pkgid --manifest-path qm/Cargo.toml --locked -p up-core
cargo +1.100.1 pkgid --manifest-path qm/Cargo.toml --locked -p up-wire-e2e
cargo deny --manifest-path qm/Cargo.toml --config deny.toml --locked check
RUSTDOCFLAGS="-D warnings" cargo +1.100.1 doc --manifest-path qm/Cargo.toml --locked --no-deps
cargo +1.100.1 run -q --manifest-path qm/Cargo.toml -p up-tck-matrix --locked -- --board --json >/dev/null
```
