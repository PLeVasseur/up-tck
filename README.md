<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Matrix pass count:** `0/16 PASS` (`0 FAIL`, `16 NOT_RUN`). No live SHM (`iceoryx2`/`LoLa`), Zenoh, MQTT5, or `uSubscription` backend is wired into `M01..M16` yet. `planned_tools` metadata is rendered separately from `executed_tools` (empty on all `NOT_RUN` rows).
- **Local IPC smoke (`LOCAL_IPC_ONLY`):** `up-tck-matrix --ipc-smoke <path-to-up-streamer>` runs real spawned faulty-child break-tests (`silent-drop` and `echo-leak`) through the exact same child-spawn + ready-file + Unix socket harness, spawns the target `up-streamer` child binary with bounded lifetime and bounded 64 KiB stdout/stderr capture, checks disallowed-encoding zero-egress refusal, child refusal telemetry (`forwarded=1`, `refused=1`), binary SHA-256 provenance, and byte-for-byte opaque frame delivery. This reports `LOCAL_IPC_ONLY` separately and makes zero safety, zero-copy, or SHM claims; `M01..M16` stay `0/16 PASS`.
- **Unwired transport execution and `onreceive` / `socket` gaps:** `up-tck-agent` rejects legacy `socket` transport fail-closed at CLI parsing (no silent fallback), returns `UNIMPLEMENTED` (`12`) for Day-1 transport data-plane actions (`initialize_transport`, `send`, `registerlistener`, `unregisterlistener`), and does not yet emit unsolicited asynchronous `onreceive` notifications (`UNIMPLEMENTED` until Wave 1-2 transport backends are wired).
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

Toolchain and lockfile: `qm/rust-toolchain.toml` pins `1.100.1` (MSRV `1.89`), and `qm/Cargo.lock` pins offline-cached `serde 1.0.230` and `serde_json 1.0.157`.

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK control agent supporting `--transport <iceoryx2|lola|zenoh|mqtt5>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Uses `serde` + `serde_json` with per-object 1 MiB framing limits, matching 64-level parse/write depth limits, duplicate-key rejection, exact `u64` preservation, and Behave-aligned fields (`authority_name`, nested `data.payload`).
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model (enforcing Safety-only `iceoryx2`/`LoLa` boundaries, multi-recipient fan-out on `M16`, per-subcase coverage on combined rows, and observed-only scoring with zero self-reported pass booleans), `LOCAL_IPC_ONLY` Unix socket smoke runner (`--ipc-smoke <PATH>` / `UP_STREAMER_BIN`), and capability board renderer (`--board`, Markdown or `--format json`).

## Commands

```sh
cd qm
cargo fmt --check
cargo clippy --all-targets --offline --locked -- -D warnings
cargo test --offline --locked
cargo deny --offline check bans licenses sources
cargo run -q -p up-tck-matrix --offline --locked -- --board --json | python3 -m json.tool >/dev/null
```

To run the ignored external `up-streamer` live IPC test against a compiled binary:

```sh
UP_STREAMER_BIN=/path/to/up-streamer \
  cargo test --manifest-path qm/Cargo.toml --offline --locked -- --ignored
```
