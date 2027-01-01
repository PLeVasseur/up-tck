// SPDX-License-Identifier: Apache-2.0

//! Live two-process Unix domain socket IPC compatibility smoke runner and
//! planted-bug break-test for an external compiled `up-streamer` child binary.
//!
//! Scope disclosure: this runner verifies `LOCAL_IPC_ONLY` opaque frame
//! forwarding across Unix domain sockets. It makes zero safety, zero-copy,
//! or SHM claims and leaves `M01..M16` untouched at `0/16 PASS` (`16 NOT_RUN`).

use std::env;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Standing scope badge for live Unix-socket IPC smoke receipts (`AST-02`).
pub const IPC_SMOKE_SCOPE: &str = "LOCAL_IPC_ONLY";

/// 4-byte framing magic and version 1 tag matching `up-streamer`'s `wire_frame.rs`.
pub const FRAME_MAGIC: [u8; 4] = *b"UPS\x01";

/// Fixed binary header size in bytes.
pub const FRAME_HEADER_LEN: usize = 32;

/// Upper bound on opaque metadata bytes accepted per IPC frame (64 KiB).
pub const MAX_IPC_METADATA_BYTES: usize = 64 * 1024;

/// Upper bound on opaque payload bytes accepted per IPC frame (16 MiB).
pub const MAX_IPC_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_SOURCE_KEY: u64 = 0x5443_4b01;
const ALLOWED_ENCODING_ID: u16 = 0x0002;
const DISALLOWED_ENCODING_ID: u16 = 0x00ff;
const DEFAULT_MAX_PAYLOAD: usize = 4096;
const DISALLOWED_SILENCE_WINDOW: Duration = Duration::from_millis(150);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);

/// One binary IPC frame matching `up-streamer`'s 32-byte big-endian wire header
/// followed by opaque `metadata` and `payload` byte sections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcFrame {
    /// Exact reserved-address key of the ingress source.
    pub source_key: u64,
    /// Serialized payload representation identifier.
    pub encoding_id: u16,
    /// Elapsed age in milliseconds since frame creation.
    pub age_ms: u32,
    /// Time to live in milliseconds (`0` disables expiry).
    pub ttl_ms: u32,
    /// Opaque ingress metadata bytes.
    pub metadata: Vec<u8>,
    /// Opaque ingress payload bytes.
    pub payload: Vec<u8>,
}

impl IpcFrame {
    /// Total encoded wire length in bytes, if representable in `usize`.
    #[must_use]
    pub fn encoded_len(&self) -> Option<usize> {
        FRAME_HEADER_LEN
            .checked_add(self.metadata.len())?
            .checked_add(self.payload.len())
    }
}

/// Failure modes for the live `up-streamer` IPC smoke runner and break-test.
#[derive(Debug)]
pub enum IpcSmokeError {
    /// Requested `up-streamer` binary path is missing, not a regular file, or not executable.
    MissingOrNonExecutableBinary { path: PathBuf, detail: String },
    /// Frame encoding or decoding failed.
    Framing(String),
    /// Local filesystem or socket I/O error.
    Io(String),
    /// Child process exited early or returned a non-zero exit status.
    ChildProcessFailed { status: String, stderr: String },
    /// Timed out waiting for child readiness or socket acceptance.
    Timeout(String),
    /// Receiver observed unexpected bytes after sending a disallowed-encoding frame.
    DisallowedFrameLeaked { observed_bytes: usize },
    /// Receiver observed zero frames when one valid frame was expected.
    MissingDelivery {
        expected_bytes: usize,
        observed_bytes: usize,
    },
    /// Receiver observed more than one frame when exactly one was expected.
    DuplicateDelivery {
        observed_frames: usize,
        observed_bytes: usize,
    },
    /// Delivered frame bytes or fields did not match the transmitted frame.
    FrameMismatch { detail: String },
    /// Planted-bug break-test unexpectedly passed instead of failing red.
    PlantedBugNotCaught { detail: String },
}

impl fmt::Display for IpcSmokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrNonExecutableBinary { path, detail } => write!(
                f,
                "missing or non-executable up-streamer binary '{}': {detail}",
                path.display()
            ),
            Self::Framing(msg) => write!(f, "IPC framing error: {msg}"),
            Self::Io(msg) => write!(f, "IPC I/O error: {msg}"),
            Self::ChildProcessFailed { status, stderr } => {
                write!(f, "up-streamer child failed ({status}): {stderr}")
            }
            Self::Timeout(msg) => write!(f, "IPC timeout: {msg}"),
            Self::DisallowedFrameLeaked { observed_bytes } => write!(
                f,
                "disallowed-encoding frame leaked {observed_bytes} bytes on egress (expected 0)"
            ),
            Self::MissingDelivery {
                expected_bytes,
                observed_bytes,
            } => write!(
                f,
                "missing delivery: expected 1 frame ({expected_bytes} wire bytes), observed 0 frames ({observed_bytes} raw bytes)"
            ),
            Self::DuplicateDelivery {
                observed_frames,
                observed_bytes,
            } => write!(
                f,
                "duplicate delivery: expected 1 frame, observed {observed_frames} frames ({observed_bytes} raw bytes)"
            ),
            Self::FrameMismatch { detail } => write!(f, "frame byte mismatch: {detail}"),
            Self::PlantedBugNotCaught { detail } => {
                write!(f, "planted-bug break-test was not caught: {detail}")
            }
        }
    }
}

impl Error for IpcSmokeError {}

/// Evidence produced by the planted-bug break-test proving that missing delivery
/// and echo-server leaks both fail red before trusting a live green run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlantedBugReceipt {
    /// Exact error diagnostic returned when the silent-drop socket delivered 0 bytes.
    pub silent_drop_error: String,
    /// Exact error diagnostic returned when the echo-leak socket forwarded a disallowed frame.
    pub echo_leak_error: String,
}

/// Verified receipt from a live `up-tck -> up-streamer` Unix socket smoke run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcSmokeReport {
    /// Scope classification (`LOCAL_IPC_ONLY`; no safety or zero-copy claim).
    pub scope: &'static str,
    /// Absolute or invoked path to the external compiled `up-streamer` binary.
    pub streamer_bin: PathBuf,
    /// OS PID of the `up-tck-matrix` sender/receiver harness process.
    pub tck_pid: u32,
    /// OS PID of the spawned `up-streamer` child process (distinct from `tck_pid`).
    pub streamer_pid: u32,
    /// Short git revision of `up-tck` (or `"unknown"` if outside a git repo).
    pub tck_revision: String,
    /// Short git revision of `up-streamer-rust` (or `"unknown"` if outside a git repo).
    pub streamer_revision: String,
    /// Egress bytes observed after transmitting the disallowed-encoding frame (must be `0`).
    pub disallowed_egress_bytes: usize,
    /// Valid frames delivered to the independent receiver (must be `1`).
    pub delivered_frames: usize,
    /// Total wire bytes delivered for the valid frame.
    pub wire_bytes: usize,
    /// Opaque metadata byte length verified equal byte-for-byte.
    pub metadata_bytes: usize,
    /// Opaque payload byte length verified equal byte-for-byte.
    pub payload_bytes: usize,
    /// Whether metadata, payload, and header matched byte-for-byte.
    pub byte_equal: bool,
    /// Planted-bug break-test diagnostics proving negative failure detection.
    pub planted_bug: PlantedBugReceipt,
    /// Telemetry summary emitted on stderr by the `up-streamer` child process.
    pub streamer_stderr: String,
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, IpcSmokeError> {
        let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = env::temp_dir().join(format!("up-tck-ipc-{label}-{pid}-{seq}"));
        fs::create_dir_all(&path).map_err(|err| {
            IpcSmokeError::Io(format!(
                "failed to create temp dir '{}': {err}",
                path.display()
            ))
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildKillGuard {
    child: Option<Child>,
}

impl ChildKillGuard {
    const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> Result<&mut Child, IpcSmokeError> {
        self.child
            .as_mut()
            .ok_or_else(|| IpcSmokeError::Io("child handle already consumed".to_owned()))
    }

    fn wait_with_output(mut self) -> Result<std::process::Output, IpcSmokeError> {
        let child = self
            .child
            .take()
            .ok_or_else(|| IpcSmokeError::Io("child handle already consumed".to_owned()))?;
        child
            .wait_with_output()
            .map_err(|err| IpcSmokeError::Io(format!("wait_with_output failed: {err}")))
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Validates that `bin_path` exists, is a regular file, and has Unix executable permission bits.
///
/// # Errors
///
/// Returns [`IpcSmokeError::MissingOrNonExecutableBinary`] when any check fails.
pub fn validate_executable_binary(bin_path: &Path) -> Result<PathBuf, IpcSmokeError> {
    if bin_path.as_os_str().is_empty() {
        return Err(IpcSmokeError::MissingOrNonExecutableBinary {
            path: bin_path.to_path_buf(),
            detail: "path is empty".to_owned(),
        });
    }
    let meta =
        fs::metadata(bin_path).map_err(|err| IpcSmokeError::MissingOrNonExecutableBinary {
            path: bin_path.to_path_buf(),
            detail: err.to_string(),
        })?;
    if !meta.is_file() {
        return Err(IpcSmokeError::MissingOrNonExecutableBinary {
            path: bin_path.to_path_buf(),
            detail: "path is not a regular file".to_owned(),
        });
    }
    if (meta.permissions().mode() & 0o111) == 0 {
        return Err(IpcSmokeError::MissingOrNonExecutableBinary {
            path: bin_path.to_path_buf(),
            detail: "file does not have executable permission bits set".to_owned(),
        });
    }
    Ok(fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf()))
}

/// Writes one [`IpcFrame`] using `up-streamer`'s `UPS\x01` 32-byte big-endian wire framing.
///
/// # Errors
///
/// Returns [`IpcSmokeError::Framing`] or [`IpcSmokeError::Io`] on cap violation or I/O failure.
pub fn write_frame<W: Write>(writer: &mut W, frame: &IpcFrame) -> Result<usize, IpcSmokeError> {
    if frame.metadata.len() > MAX_IPC_METADATA_BYTES {
        return Err(IpcSmokeError::Framing(format!(
            "metadata length {} exceeds cap {MAX_IPC_METADATA_BYTES}",
            frame.metadata.len()
        )));
    }
    if frame.payload.len() > MAX_IPC_PAYLOAD_BYTES {
        return Err(IpcSmokeError::Framing(format!(
            "payload length {} exceeds cap {MAX_IPC_PAYLOAD_BYTES}",
            frame.payload.len()
        )));
    }
    let metadata_len = u32::try_from(frame.metadata.len())
        .map_err(|_| IpcSmokeError::Framing("metadata length exceeds u32".to_owned()))?;
    let payload_len = u32::try_from(frame.payload.len())
        .map_err(|_| IpcSmokeError::Framing("payload length exceeds u32".to_owned()))?;

    let mut header = [0_u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&FRAME_MAGIC);
    header[4..12].copy_from_slice(&frame.source_key.to_be_bytes());
    header[12..14].copy_from_slice(&frame.encoding_id.to_be_bytes());
    header[14..16].copy_from_slice(&0_u16.to_be_bytes());
    header[16..20].copy_from_slice(&frame.age_ms.to_be_bytes());
    header[20..24].copy_from_slice(&frame.ttl_ms.to_be_bytes());
    header[24..28].copy_from_slice(&metadata_len.to_be_bytes());
    header[28..32].copy_from_slice(&payload_len.to_be_bytes());

    writer
        .write_all(&header)
        .and_then(|()| writer.write_all(&frame.metadata))
        .and_then(|()| writer.write_all(&frame.payload))
        .and_then(|()| writer.flush())
        .map_err(|err| IpcSmokeError::Io(format!("write_frame failed: {err}")))?;

    Ok(FRAME_HEADER_LEN + frame.metadata.len() + frame.payload.len())
}

/// Reads one [`IpcFrame`] from `reader`. Returns `Ok(None)` only on clean EOF at a frame boundary.
///
/// # Errors
///
/// Returns [`IpcSmokeError::Framing`] on bad magic, nonzero flags, truncation, or oversized lengths.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<IpcFrame>, IpcSmokeError> {
    let mut header = [0_u8; FRAME_HEADER_LEN];
    loop {
        match reader.read(&mut header[0..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(IpcSmokeError::Io(format!(
                    "read_frame header failed: {err}"
                )));
            }
        }
    }
    read_exact_checked(reader, &mut header[1..])?;

    let magic = [header[0], header[1], header[2], header[3]];
    if magic != FRAME_MAGIC {
        return Err(IpcSmokeError::Framing(format!(
            "bad IPC frame magic: {magic:02x?}"
        )));
    }

    let source_key = u64::from_be_bytes([
        header[4], header[5], header[6], header[7], header[8], header[9], header[10], header[11],
    ]);
    let encoding_id = u16::from_be_bytes([header[12], header[13]]);
    let flags = u16::from_be_bytes([header[14], header[15]]);
    if flags != 0 {
        return Err(IpcSmokeError::Framing(format!(
            "unsupported IPC frame flags: 0x{flags:04x}"
        )));
    }
    let age_ms = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let ttl_ms = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
    let metadata_len = usize::try_from(u32::from_be_bytes([
        header[24], header[25], header[26], header[27],
    ]))
    .map_err(|_| IpcSmokeError::Framing("metadata length exceeds usize".to_owned()))?;
    if metadata_len > MAX_IPC_METADATA_BYTES {
        return Err(IpcSmokeError::Framing(format!(
            "metadata length {metadata_len} exceeds cap {MAX_IPC_METADATA_BYTES}"
        )));
    }
    let payload_len = usize::try_from(u32::from_be_bytes([
        header[28], header[29], header[30], header[31],
    ]))
    .map_err(|_| IpcSmokeError::Framing("payload length exceeds usize".to_owned()))?;
    if payload_len > MAX_IPC_PAYLOAD_BYTES {
        return Err(IpcSmokeError::Framing(format!(
            "payload length {payload_len} exceeds cap {MAX_IPC_PAYLOAD_BYTES}"
        )));
    }

    let mut metadata = vec![0_u8; metadata_len];
    read_exact_checked(reader, &mut metadata)?;

    let mut payload = vec![0_u8; payload_len];
    read_exact_checked(reader, &mut payload)?;

    Ok(Some(IpcFrame {
        source_key,
        encoding_id,
        age_ms,
        ttl_ms,
        metadata,
        payload,
    }))
}

fn read_exact_checked<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), IpcSmokeError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => Err(IpcSmokeError::Framing(
            "unexpected EOF mid-frame".to_owned(),
        )),
        Err(err) => Err(IpcSmokeError::Io(format!("read_exact failed: {err}"))),
    }
}

/// Verifies that zero bytes arrive on `egress_stream` within `silence_window`
/// after sending a disallowed-encoding frame (catching echo servers).
///
/// # Errors
///
/// Returns [`IpcSmokeError::DisallowedFrameLeaked`] if any bytes arrive, or
/// [`IpcSmokeError::Io`] on unexpected early EOF or socket error.
pub fn verify_zero_egress_on_disallowed(
    egress_stream: &mut UnixStream,
    silence_window: Duration,
) -> Result<(), IpcSmokeError> {
    egress_stream
        .set_read_timeout(Some(silence_window))
        .map_err(|err| IpcSmokeError::Io(format!("set_read_timeout failed: {err}")))?;
    let mut probe = [0_u8; 64];
    loop {
        match egress_stream.read(&mut probe) {
            Ok(0) => {
                return Err(IpcSmokeError::Io(
                    "egress socket closed unexpectedly before valid frame".to_owned(),
                ));
            }
            Ok(n) => return Err(IpcSmokeError::DisallowedFrameLeaked { observed_bytes: n }),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(());
            }
            Err(err) => {
                return Err(IpcSmokeError::Io(format!(
                    "disallowed-frame silence check failed: {err}"
                )));
            }
        }
    }
}

/// Independent receiver-side observation check: reads until EOF on `egress_stream`
/// and requires exact 1 delivered frame with byte-for-byte header, metadata, and
/// payload equality against `expected`.
///
/// # Errors
///
/// Returns [`IpcSmokeError::MissingDelivery`], [`IpcSmokeError::DuplicateDelivery`],
/// [`IpcSmokeError::FrameMismatch`], [`IpcSmokeError::Framing`], or [`IpcSmokeError::Io`].
pub fn observe_single_frame(
    mut egress_stream: UnixStream,
    expected: &IpcFrame,
    timeout: Duration,
) -> Result<usize, IpcSmokeError> {
    egress_stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| IpcSmokeError::Io(format!("set_read_timeout failed: {err}")))?;
    let mut raw = Vec::new();
    egress_stream
        .read_to_end(&mut raw)
        .map_err(|err| IpcSmokeError::Io(format!("egress read_to_end failed: {err}")))?;

    let expected_wire_bytes = expected
        .encoded_len()
        .ok_or_else(|| IpcSmokeError::Framing("expected frame wire length overflow".to_owned()))?;
    let observed_bytes = raw.len();

    let mut cursor = Cursor::new(raw);
    let mut frames = Vec::new();
    while let Some(frame) = read_frame(&mut cursor)? {
        frames.push(frame);
    }

    if frames.is_empty() {
        return Err(IpcSmokeError::MissingDelivery {
            expected_bytes: expected_wire_bytes,
            observed_bytes,
        });
    }
    if frames.len() > 1 {
        return Err(IpcSmokeError::DuplicateDelivery {
            observed_frames: frames.len(),
            observed_bytes,
        });
    }

    let received = &frames[0];
    if received != expected {
        return Err(IpcSmokeError::FrameMismatch {
            detail: format!(
                "source_key={} vs {}, encoding={} vs {}, metadata_len={} vs {}, payload_len={} vs {}",
                received.source_key,
                expected.source_key,
                received.encoding_id,
                expected.encoding_id,
                received.metadata.len(),
                expected.metadata.len(),
                received.payload.len(),
                expected.payload.len(),
            ),
        });
    }
    if observed_bytes != expected_wire_bytes {
        return Err(IpcSmokeError::FrameMismatch {
            detail: format!(
                "wire byte count mismatch: expected {expected_wire_bytes}, observed {observed_bytes}"
            ),
        });
    }
    Ok(observed_bytes)
}

/// Runs the planted-bug break-test using the exact receiver verifiers:
/// 1. A silent-drop dummy egress socket closes with 0 bytes -> `observe_single_frame`
///    MUST fail red with [`IpcSmokeError::MissingDelivery`].
/// 2. An echo-server dummy egress socket forwards the disallowed-encoding frame ->
///    `verify_zero_egress_on_disallowed` MUST fail red with [`IpcSmokeError::DisallowedFrameLeaked`].
///
/// # Errors
///
/// Returns [`IpcSmokeError::PlantedBugNotCaught`] if either planted fault fails to trigger
/// its expected rejection, or [`IpcSmokeError::Io`] on local socket setup failure.
pub fn run_planted_bug_break_test(
    disallowed_frame: &IpcFrame,
    valid_frame: &IpcFrame,
) -> Result<PlantedBugReceipt, IpcSmokeError> {
    let tmp = TempDirGuard::new("breaktest")?;

    // Planted bug A: silent-drop socket (simulates a buggy streamer reporting success
    // while never writing bytes to egress).
    let silent_drop_error = {
        let sock_path = tmp.path().join("silent-drop.sock");
        let listener = UnixListener::bind(&sock_path)
            .map_err(|err| IpcSmokeError::Io(format!("bind silent-drop socket failed: {err}")))?;
        let peer = UnixStream::connect(&sock_path).map_err(|err| {
            IpcSmokeError::Io(format!("connect silent-drop socket failed: {err}"))
        })?;
        let (receiver_stream, _addr) = listener
            .accept()
            .map_err(|err| IpcSmokeError::Io(format!("accept silent-drop socket failed: {err}")))?;
        // Silent drop: shut down without writing any frame bytes.
        let _ = peer.shutdown(Shutdown::Write);
        drop(peer);

        match observe_single_frame(receiver_stream, valid_frame, IO_TIMEOUT) {
            Err(
                err @ IpcSmokeError::MissingDelivery {
                    observed_bytes: 0, ..
                },
            ) => err.to_string(),
            Err(other) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!("silent-drop produced unexpected error: {other}"),
                });
            }
            Ok(bytes) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!("silent-drop socket unexpectedly passed with {bytes} bytes"),
                });
            }
        }
    };

    // Planted bug B: echo server leaking a disallowed-encoding frame to egress.
    let echo_leak_error = {
        let sock_path = tmp.path().join("echo-leak.sock");
        let listener = UnixListener::bind(&sock_path)
            .map_err(|err| IpcSmokeError::Io(format!("bind echo-leak socket failed: {err}")))?;
        let mut peer = UnixStream::connect(&sock_path)
            .map_err(|err| IpcSmokeError::Io(format!("connect echo-leak socket failed: {err}")))?;
        let (mut receiver_stream, _addr) = listener
            .accept()
            .map_err(|err| IpcSmokeError::Io(format!("accept echo-leak socket failed: {err}")))?;
        write_frame(&mut peer, disallowed_frame)?;

        match verify_zero_egress_on_disallowed(&mut receiver_stream, DISALLOWED_SILENCE_WINDOW) {
            Err(err @ IpcSmokeError::DisallowedFrameLeaked { observed_bytes })
                if observed_bytes > 0 =>
            {
                err.to_string()
            }
            Err(other) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!("echo-leak produced unexpected error: {other}"),
                });
            }
            Ok(()) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail:
                        "echo-leak socket unexpectedly passed disallowed-encoding silence check"
                            .to_owned(),
                });
            }
        }
    };

    Ok(PlantedBugReceipt {
        silent_drop_error,
        echo_leak_error,
    })
}

fn await_ready_pid(
    ready_file: &Path,
    child: &mut Child,
    timeout: Duration,
) -> Result<u32, IpcSmokeError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(contents) = fs::read_to_string(ready_file) {
            for line in contents.lines() {
                if let Some(pid_text) = line.strip_prefix("pid=") {
                    return pid_text.trim().parse::<u32>().map_err(|err| {
                        IpcSmokeError::Io(format!(
                            "ready file '{}' has invalid pid '{pid_text}': {err}",
                            ready_file.display()
                        ))
                    });
                }
            }
            return Err(IpcSmokeError::Io(format!(
                "ready file '{}' missing pid= line",
                ready_file.display()
            )));
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|err| IpcSmokeError::Io(format!("try_wait failed: {err}")))?
        {
            return Err(IpcSmokeError::ChildProcessFailed {
                status: status.to_string(),
                stderr: "exited before publishing ready file".to_owned(),
            });
        }
        if Instant::now() >= deadline {
            return Err(IpcSmokeError::Timeout(format!(
                "timed out waiting for ready file '{}'",
                ready_file.display()
            )));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut Child,
    timeout: Duration,
) -> Result<UnixStream, IpcSmokeError> {
    listener
        .set_nonblocking(true)
        .map_err(|err| IpcSmokeError::Io(format!("set_nonblocking on listener failed: {err}")))?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                stream.set_nonblocking(false).map_err(|err| {
                    IpcSmokeError::Io(format!("set_nonblocking(false) on egress failed: {err}"))
                })?;
                return Ok(stream);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|e| IpcSmokeError::Io(format!("try_wait failed: {e}")))?
                {
                    return Err(IpcSmokeError::ChildProcessFailed {
                        status: status.to_string(),
                        stderr: "exited before egress connection accepted".to_owned(),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(IpcSmokeError::Timeout(
                        "timed out waiting for up-streamer egress connection".to_owned(),
                    ));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => {
                return Err(IpcSmokeError::Io(format!("egress accept failed: {err}")));
            }
        }
    }
}

fn detect_git_revision_near(start: &Path) -> String {
    let mut cur = if start.is_dir() {
        Some(start)
    } else {
        start.parent()
    };
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            if let Ok(output) = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                && output.status.success()
            {
                let rev = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if !rev.is_empty() {
                    return rev;
                }
            }
            break;
        }
        cur = dir.parent();
    }
    "unknown".to_owned()
}

fn detect_tck_revision() -> String {
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let rev = detect_git_revision_near(Path::new(manifest_dir));
        if rev != "unknown" {
            return rev;
        }
    }
    if let Ok(exe) = env::current_exe() {
        let rev = detect_git_revision_near(&exe);
        if rev != "unknown" {
            return rev;
        }
    }
    "unknown".to_owned()
}

fn default_disallowed_frame() -> IpcFrame {
    IpcFrame {
        source_key: DEFAULT_SOURCE_KEY,
        encoding_id: DISALLOWED_ENCODING_ID,
        age_ms: 5,
        ttl_ms: 1_000,
        metadata: vec![0xde, 0xad, 0x00, 0xfe],
        payload: b"up-tck-disallowed-encoding-must-emit-zero-bytes".to_vec(),
    }
}

fn default_valid_frame() -> IpcFrame {
    IpcFrame {
        source_key: DEFAULT_SOURCE_KEY,
        encoding_id: ALLOWED_ENCODING_ID,
        age_ms: 9,
        ttl_ms: 1_000,
        metadata: vec![0x00, 0xff, 0x81, 0x5a, 0xa5, 0x13, 0x37, 0x42],
        payload: b"up-tck-live-streamer-ipc-opaque-\x00\xff\xaa\x55-verify-exact".to_vec(),
    }
}

/// Executes the full live `up-tck -> up-streamer` Unix socket compatibility smoke test:
/// 1. Validates `streamer_bin` exists and is executable (fail-closed).
/// 2. Runs the planted-bug break-test proving silent-drop missing delivery and
///    echo-server leaks fail red.
/// 3. Binds the receiver Unix socket first, spawns the real compiled `up-streamer`
///    child process, awaits `--ready-file`, and verifies distinct OS PIDs.
/// 4. Sends a disallowed-encoding frame first and verifies 0 egress bytes arrive.
/// 5. Sends a valid opaque frame with unique binary metadata + payload and verifies
///    exact 1 frame received with byte-for-byte metadata and payload equality.
///
/// # Errors
///
/// Fails closed on any missing/non-executable binary, planted-bug break-test failure,
/// disallowed-frame leak, missing/duplicate delivery, byte mismatch, timeout, or non-zero
/// child exit.
pub fn run_live_streamer_ipc_smoke(streamer_bin: &Path) -> Result<IpcSmokeReport, IpcSmokeError> {
    let resolved_bin = validate_executable_binary(streamer_bin)?;
    let disallowed_frame = default_disallowed_frame();
    let valid_frame = default_valid_frame();

    // Prove our independent receiver verifiers fail red on planted silent-drop and echo bugs
    // before trusting the live green run.
    let planted_bug = run_planted_bug_break_test(&disallowed_frame, &valid_frame)?;

    let tmp = TempDirGuard::new("live")?;
    let ingress_sock = tmp.path().join("ingress.sock");
    let egress_sock = tmp.path().join("egress.sock");
    let ready_file = tmp.path().join("streamer.ready");

    // 1. Bind receiver Unix socket FIRST.
    let receiver_listener = UnixListener::bind(&egress_sock).map_err(|err| {
        IpcSmokeError::Io(format!(
            "failed to bind receiver egress socket '{}': {err}",
            egress_sock.display()
        ))
    })?;
    let tck_pid = std::process::id();

    // 2. Spawn the REAL compiled `up-streamer` child binary.
    let child = Command::new(&resolved_bin)
        .arg("--ingress-sock")
        .arg(&ingress_sock)
        .arg("--egress-sock")
        .arg(&egress_sock)
        .arg("--ready-file")
        .arg(&ready_file)
        .arg("--source-key")
        .arg(DEFAULT_SOURCE_KEY.to_string())
        .arg("--allowed-encoding")
        .arg(ALLOWED_ENCODING_ID.to_string())
        .arg("--max-payload")
        .arg(DEFAULT_MAX_PAYLOAD.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            IpcSmokeError::Io(format!(
                "failed to spawn up-streamer '{}': {err}",
                resolved_bin.display()
            ))
        })?;
    let mut child_guard = ChildKillGuard::new(child);

    // 3. Await atomic `--ready-file` and verify distinct OS PIDs.
    let ready_pid = await_ready_pid(&ready_file, child_guard.child_mut()?, IO_TIMEOUT)?;
    let streamer_pid = child_guard.child_mut()?.id();
    if ready_pid != streamer_pid {
        return Err(IpcSmokeError::Io(format!(
            "ready-file pid ({ready_pid}) does not match spawned child pid ({streamer_pid})"
        )));
    }
    if streamer_pid == tck_pid {
        return Err(IpcSmokeError::Io(format!(
            "streamer pid ({streamer_pid}) must differ from harness pid ({tck_pid})"
        )));
    }

    let mut egress_stream =
        accept_with_timeout(&receiver_listener, child_guard.child_mut()?, IO_TIMEOUT)?;
    let mut ingress_stream = UnixStream::connect(&ingress_sock).map_err(|err| {
        IpcSmokeError::Io(format!(
            "failed to connect to streamer ingress socket '{}': {err}",
            ingress_sock.display()
        ))
    })?;

    // 4. Send disallowed-encoding frame first and verify 0 egress bytes arrive (catches echo servers).
    write_frame(&mut ingress_stream, &disallowed_frame)?;
    verify_zero_egress_on_disallowed(&mut egress_stream, DISALLOWED_SILENCE_WINDOW)?;

    // 5. Send valid opaque frame and verify exact 1 frame received with byte-for-byte equality.
    let expected_clone = valid_frame.clone();
    let receiver_handle =
        thread::spawn(move || observe_single_frame(egress_stream, &expected_clone, IO_TIMEOUT));

    write_frame(&mut ingress_stream, &valid_frame)?;
    ingress_stream
        .shutdown(Shutdown::Write)
        .map_err(|err| IpcSmokeError::Io(format!("ingress shutdown failed: {err}")))?;
    drop(ingress_stream);

    let output = child_guard.wait_with_output()?;
    let streamer_stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        return Err(IpcSmokeError::ChildProcessFailed {
            status: output.status.to_string(),
            stderr: streamer_stderr,
        });
    }

    let wire_bytes = receiver_handle
        .join()
        .map_err(|_| IpcSmokeError::Io("receiver thread panicked".to_owned()))??;

    let tck_revision = detect_tck_revision();
    let streamer_revision = env::var("UP_STREAMER_REV")
        .ok()
        .filter(|val| !val.trim().is_empty())
        .unwrap_or_else(|| detect_git_revision_near(&resolved_bin));

    Ok(IpcSmokeReport {
        scope: IPC_SMOKE_SCOPE,
        streamer_bin: resolved_bin,
        tck_pid,
        streamer_pid,
        tck_revision,
        streamer_revision,
        disallowed_egress_bytes: 0,
        delivered_frames: 1,
        wire_bytes,
        metadata_bytes: valid_frame.metadata.len(),
        payload_bytes: valid_frame.payload.len(),
        byte_equal: true,
        planted_bug,
        streamer_stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_round_trip_and_malformed_rejection() {
        let frame = default_valid_frame();
        let mut buf = Vec::new();
        let written = write_frame(&mut buf, &frame).expect("write valid frame");
        assert_eq!(Some(written), frame.encoded_len());
        assert_eq!(written, buf.len());

        let mut cursor = Cursor::new(buf);
        let decoded = read_frame(&mut cursor)
            .expect("decode valid frame")
            .expect("frame present");
        assert_eq!(decoded, frame);
        assert_eq!(read_frame(&mut cursor).expect("clean eof"), None);

        // Bad magic must fail.
        let bad_magic = [0_u8; FRAME_HEADER_LEN];
        assert!(matches!(
            read_frame(&mut Cursor::new(&bad_magic)),
            Err(IpcSmokeError::Framing(_))
        ));

        // Nonzero reserved flags must fail.
        let mut bad_flags = [0_u8; FRAME_HEADER_LEN];
        bad_flags[0..4].copy_from_slice(&FRAME_MAGIC);
        bad_flags[14..16].copy_from_slice(&1_u16.to_be_bytes());
        assert!(matches!(
            read_frame(&mut Cursor::new(&bad_flags)),
            Err(IpcSmokeError::Framing(_))
        ));
    }

    #[test]
    fn binary_validation_fails_closed_on_missing_and_non_executable_files() {
        let missing = Path::new("/nonexistent/up-tck/up-streamer-missing");
        assert!(matches!(
            validate_executable_binary(missing),
            Err(IpcSmokeError::MissingOrNonExecutableBinary { .. })
        ));

        let tmp = TempDirGuard::new("nonexec").expect("temp dir");
        let nonexec = tmp.path().join("not-executable");
        fs::write(&nonexec, b"not-a-binary").expect("write dummy file");
        let mut perms = fs::metadata(&nonexec).expect("meta").permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&nonexec, perms).expect("chmod 0644");

        assert!(matches!(
            validate_executable_binary(&nonexec),
            Err(IpcSmokeError::MissingOrNonExecutableBinary { .. })
        ));
    }

    #[test]
    fn planted_bug_break_test_catches_silent_drop_and_echo_leak() {
        let receipt =
            run_planted_bug_break_test(&default_disallowed_frame(), &default_valid_frame())
                .expect("planted-bug break-test must catch silent drop and echo leak");
        assert!(receipt.silent_drop_error.contains("observed 0 frames"));
        assert!(receipt.echo_leak_error.contains("leaked"));
    }
}
