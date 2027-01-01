<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Matrix pass count:** Compatibility `2/16 PASS` (`0 FAIL`, `14 NOT_RUN`) · Verification `0/16 COMPLETE` (`2 PARTIAL`, `14 NOT_RUN`). Two declarative scenarios are wired for live multi-process execution through the reusable scenario harness (`scenarios/direct-iceoryx2-protobuf.json` for `M03` two-process `iceoryx2` Serialized Protobuf Plain + E2E Profile 1 + abort-scrub + 1-bit flip, and `scenarios/black-channel-iceoryx2-zenoh.json` for `M08` four-process `iceoryx2 -> QM Streamer -> zenoh -> QM Streamer -> iceoryx2` Black Channel + bit-identical E2E payload and outer `UAttributes` metadata + Zenoh 1-bit flip). Rows `M01..M02`, `M04..M07`, and `M09..M16` (`LoLa`, Native zero-copy, Safety Streamer, MQTT5, replay/restart persistence, negative/RPC/L3 companion rows, and multi-subscriber fan-out) remain `NOT_RUN`. Verification stays `PARTIAL` on both wired rows (`M03`: `1/6: 2-Proc; not run: StaticVectors, Miri, Kani, Aeneas, ELF-QEMU`; `M08`: `1/5: 2-Proc; not run: StaticVectors, Stateright, Miri, Aeneas`). Pass `--board --unwired` to render the zero-spawn `0/16 PASS` unwired board.
- **Local IPC smoke (`LOCAL_IPC_ONLY`):** `up-tck-matrix --ipc-smoke <path-to-up-streamer>` runs real spawned faulty-child break-tests (`silent-drop` and `echo-leak`) through the exact same child-spawn + ready-file + Unix socket harness, spawns the target `up-streamer` child binary with bounded lifetime and bounded 64 KiB stdout/stderr capture, sends the disallowed-encoding frame followed by the valid frame before ingress shutdown and classifies leaks/deliveries from the complete ordered egress stream through EOF (no fixed silence sleep window), checks child refusal telemetry (`forwarded=1`, `refused=1`), binary SHA-256 provenance, and byte-for-byte opaque frame delivery, and separates volatile runtime diagnostics (`ipc_smoke_runtime`) from deterministic canonical JSON (`ipc_smoke`). This reports `LOCAL_IPC_ONLY` separately and makes zero safety, zero-copy, or SHM claims; unwired `M01..M02, M04..M07, M09..M16` stay `NOT_RUN`.
- **Unwired transport execution and `onreceive` / `socket` gaps:** `up-tck-agent` rejects legacy `socket` transport fail-closed at CLI parsing (no silent fallback), returns `UNIMPLEMENTED` (`12`) for unwired transport data-plane actions (`initialize_transport`, `send`, `registerlistener`, `unregisterlistener`), and does not yet emit unsolicited asynchronous `onreceive` notifications (`UNIMPLEMENTED` until transport backends are wired).
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock`, `unsafe_code = "forbid"`, and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Toolchain and lockfile: `qm/rust-toolchain.toml` pins `1.100.1` (MSRV `1.89`), and `qm/Cargo.lock` locks `serde 1.0.230`, `serde_json 1.0.157`, and the six unpatched Git-pinned fork crates (`up-core`, `up-wire-protobuf-core`, `up-wire-e2e`, `up-transport-iceoryx2`, `up-streamer`, `up-transport-zenoh`) unified onto a single `up-core` package identity with zero `[patch]` overrides.

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK control agent supporting `--transport <iceoryx2|lola|zenoh|mqtt5>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Uses `serde` + `serde_json` with per-object 1 MiB framing limits, matching 64-level parse/write depth limits, duplicate-key rejection, exact `u64` preservation, and Behave-aligned fields (`authority_name`, nested `data.payload`).
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model, declarative JSON scenario schema (`src/scenario.rs` + `scenarios/*.json`), reusable transport/wire/role modules (`src/transports/`, `src/wires/`, `src/roles/` with hard Black-Channel isolation in `src/roles/qm_relay.rs`), generic multi-process scenario runner (`src/runner.rs`, supporting both 2-PID direct and 4-PID Black-Channel topologies via `--internal-scenario-worker` and `--scenario <PATH>`), `LOCAL_IPC_ONLY` Unix socket smoke runner (`--ipc-smoke <PATH>` / `UP_STREAMER_BIN`), and capability board renderer (`--board`, `--board --unwired`, `--scenario <PATH>`, Markdown or `--format json`).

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
  --scenario qm/crates/up-tck-matrix/scenarios/black-channel-iceoryx2-zenoh.json --json >/dev/null
```

To run the ignored external `up-streamer` live IPC test against a compiled binary:

```sh
UP_STREAMER_BIN=/path/to/up-streamer \
  cargo +1.100.1 test --manifest-path qm/Cargo.toml --locked -- --ignored
```
