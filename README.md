<!-- SPDX-License-Identifier: Apache-2.0 -->
# Eclipse uProtocol Technology Compatibility Kit (`up-tck`)

> `PRODUCTION = NO-GO` · `SILICON_QUALIFICATION = NO-GO` · `ASIL-B = NO-GO` · `QEMU_EMULATED_ONLY` · `PRODUCT_QUALIFICATION_PASS = false`

## Current Status (Defect-First)

- **Matrix pass count:** `0/16 PASS` (`0 FAIL`, `16 NOT_RUN`). No live SHM (`iceoryx2`/`LoLa`), Zenoh, MQTT5, or `uSubscription` backend is wired into `M01..M16` yet.
- **Local IPC smoke (`LOCAL_IPC_ONLY`):** `up-tck-matrix --ipc-smoke <path-to-up-streamer>` spawns the real compiled `up-streamer` child binary over Unix domain sockets, checks disallowed-encoding zero-egress refusal and byte-for-byte opaque frame delivery, and runs a planted-bug silent-drop and echo-leak break-test. This reports `LOCAL_IPC_ONLY` separately and makes zero safety, zero-copy, or SHM claims; `M01..M16` stay `0/16 PASS`.
- **Unwired transport execution:** `up-tck-agent` implements the fail-closed TCP JSON control protocol, CLI validation, and framing, and returns `UNIMPLEMENTED` for Day-1 transport data-plane actions until Wave 1-2 transport backends are connected.
- **Cross-language Behave harness:** Upstream Python Behave runner and foreign-peer interop tests are not yet ported to `proven-from-scratch`.

## Workspace Layout

`qm/` is the non-safety-critical Rust Edition 2024 `std` workspace with its own `Cargo.lock` and no formal extraction. QM denotes ISO 26262 Quality Management scope and makes no certification claim.

`up-tck` serves as the sole cross-layer integration fan-in sink for the 2x2x2 + Streamer compatibility matrix (MSRV `1.89`, compiled on `+1.100.1`, zero external dependencies in this slice):

- `qm/crates/up-tck-agent`: Fail-closed Rust TCK agent supporting `--transport <name>`, `--sdkname <name>`, and `--manager <addr:port>` (default `127.0.0.5:33333`). Rejects unknown transports with a non-zero exit code (no silent fallback to socket), parses split or coalesced TCP JSON frames, and returns explicit error statuses (`UNIMPLEMENTED` / `INVALID_ARGUMENT`) rather than `OK` for unknown or unimplemented actions.
- `qm/crates/up-tck-matrix`: Executable `M01..M16` 2x2x2 + Streamer compatibility matrix model, live `up-streamer` Unix socket IPC smoke runner (`--ipc-smoke <PATH>` / `UP_STREAMER_BIN`), and capability board renderer (`--board`, Markdown or `--format json`). Enforces zero self-deception scoring: every row stays `NOT_RUN` until executed, every positive delivery row requires `deliveries >= 1`, `sent == delivered`, and non-zero bytes, duplicate fault records and exact-copy violations fail, and any unrejected planted fault is demoted to `FAIL` (`FalseGreenDetected`).

## Commands

```sh
cargo +1.100.1 fmt --manifest-path qm/Cargo.toml --check
cargo +1.100.1 clippy --manifest-path qm/Cargo.toml --all-targets --offline -- -D warnings
UP_STREAMER_BIN=/home/pete/uprotocol/up-streamer-rust/qm/target/debug/up-streamer \
  cargo +1.100.1 test --manifest-path qm/Cargo.toml --offline
cargo +1.100.1 run --manifest-path qm/Cargo.toml -p up-tck-matrix -- \
  --ipc-smoke /home/pete/uprotocol/up-streamer-rust/qm/target/debug/up-streamer --board
```
