<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Matrix pass count:** Compatibility `1/16 PASS` (`0 FAIL`, `15 NOT_RUN`) · Verification `0/16 COMPLETE` (`1 PARTIAL`, `15 NOT_RUN`). One declarative scenario is wired for live multi-process execution through the scenario harness (`scenarios/direct-iceoryx2-protobuf.json` for `M03` two-process `iceoryx2` Serialized Protobuf Plain + E2E Profile 1 + abort-scrub + 1-bit flip). Rows `M01..M02` and `M04..M16` (including `M08` cross-domain Black Channel, `LoLa`, Native zero-copy, Safety Streamer, MQTT5, replay/restart persistence, negative/RPC/L3 companion rows, and multi-subscriber fan-out) remain `NOT_RUN`. Verification stays `PARTIAL` on `M03` (`1/6: 2-Proc; not run: StaticVectors, Miri, Kani, Aeneas, ELF-QEMU`). Pass `--board --unwired` to render the zero-spawn `0/16 PASS` unwired board.
- **Unwired transport execution and `onreceive` / `socket` gaps:** `up-tck-agent` rejects legacy `socket` transport fail-closed at CLI parsing (no silent fallback), returns `UNIMPLEMENTED` (`12`) for unwired transport data-plane actions (`initialize_transport`, `send`, `registerlistener`, `unregisterlistener`), and does not yet emit unsolicited asynchronous `onreceive` notifications (`UNIMPLEMENTED` until transport backends are wired).
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock`, `unsafe_code = "forbid"`, and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Toolchain and lockfile: `qm/rust-toolchain.toml` pins `1.100.1` (MSRV `1.89`), and `qm/Cargo.lock` locks `serde 1.0.230`, `serde_json 1.0.157`, and the unpatched Git-pinned fork crates unified onto a single `up-core` package identity with zero `[patch]` overrides.

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK control agent supporting `--transport <iceoryx2|lola|zenoh|mqtt5>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Uses `serde` + `serde_json` with per-object 1 MiB framing limits, matching 64-level parse/write depth limits, duplicate-key rejection, exact `u64` preservation, and Behave-aligned fields (`authority_name`, nested `data.payload`).
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model, declarative JSON scenario schema (`src/scenario.rs` + `scenarios/*.json`), transport/wire/role modules (`src/transports/`, `src/wires/`, `src/roles/`), multi-process scenario runner (`src/runner.rs`, via `--internal-scenario-worker` and `--scenario <PATH>`), and capability board renderer (`--board`, `--board --unwired`, `--scenario <PATH>`, Markdown or `--format json`).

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
