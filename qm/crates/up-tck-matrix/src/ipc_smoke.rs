// SPDX-License-Identifier: Apache-2.0

//! Live two-process Unix domain socket IPC compatibility smoke runner and
//! real spawned-child planted-bug break-test for an external compiled
//! `up-streamer` child binary.
//!
//! Scope disclosure: this runner verifies `LOCAL_IPC_ONLY` opaque frame
//! forwarding across Unix domain sockets. It makes zero safety, zero-copy,
//! or SHM claims and does not alter `M01..M16` matrix scoring.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Standing scope badge for live Unix-socket IPC smoke receipts.
pub const IPC_SMOKE_SCOPE: &str = "LOCAL_IPC_ONLY";

/// 4-byte framing magic and version 1 tag matching `up-streamer`'s `wire_frame.rs`.
pub const FRAME_MAGIC: [u8; 4] = *b"UPS\x01";

/// Fixed binary header size in bytes.
pub const FRAME_HEADER_LEN: usize = 32;

/// Upper bound on opaque metadata bytes accepted per IPC frame (64 KiB).
pub const MAX_IPC_METADATA_BYTES: usize = 64 * 1024;

/// Upper bound on opaque payload bytes accepted per IPC frame (16 MiB).
pub const MAX_IPC_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum captured stdout/stderr bytes per spawned child process (64 KiB).
pub const MAX_CHILD_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum raw egress bytes buffered during a single smoke receiver read (1 MiB).
const MAX_SMOKE_EGRESS_READ_BYTES: u64 = 1_048_576;

const DEFAULT_SOURCE_KEY: u64 = 0x5443_4b01;
const ALLOWED_ENCODING_ID: u16 = 0x0002;
const DISALLOWED_ENCODING_ID: u16 = 0x00ff;
const DEFAULT_MAX_PAYLOAD: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CHILD_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(5);

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);
static NEXT_PAYLOAD_NONCE: AtomicUsize = AtomicUsize::new(1);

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

/// Spawn specification shared by both real `up-streamer` binaries and internal
/// faulty-child break-test fixtures so both exercise the exact same harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildCommandSpec {
    /// Executable path to spawn.
    pub program: PathBuf,
    /// Optional leading arguments placed before `--ingress-sock` etc.
    pub prefix_args: Vec<String>,
}

impl ChildCommandSpec {
    /// Builds a direct executable command specification with no prefix arguments.
    #[must_use]
    pub fn direct(program: PathBuf) -> Self {
        Self {
            program,
            prefix_args: Vec::new(),
        }
    }

    /// Builds an internal fixture command specification (`<bin> --internal-ipc-fixture <mode>`).
    #[must_use]
    pub fn internal_fixture(fixture_bin: PathBuf, mode: &str) -> Self {
        Self {
            program: fixture_bin,
            prefix_args: vec!["--internal-ipc-fixture".to_owned(), mode.to_owned()],
        }
    }
}

/// Parsed refusal/forwarding telemetry emitted by a child streamer on stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamerTelemetry {
    /// Number of forwarded frames reported by the child.
    pub forwarded: u64,
    /// Number of refused frames reported by the child.
    pub refused: u64,
}

/// Distinct execution phase that exceeded its bounded deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutPhase {
    /// Timed out waiting for the child to publish its atomic ready file.
    ReadyFile,
    /// Timed out waiting for the child to connect to the receiver egress socket.
    EgressAccept,
    /// Timed out waiting for the child to exit after ingress shutdown.
    ChildExit,
    /// Timed out waiting for EOF on the receiver egress socket.
    EgressEof,
}

impl TimeoutPhase {
    /// Stable lowercase phase identifier for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadyFile => "ready_file",
            Self::EgressAccept => "egress_accept",
            Self::ChildExit => "child_exit",
            Self::EgressEof => "egress_eof",
        }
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
    /// Timed out waiting for child readiness, socket acceptance, child exit, or egress EOF.
    Timeout { phase: TimeoutPhase, detail: String },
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
    /// Child stderr telemetry did not report expected `forwarded=1` and `refused=1` counts.
    RefusalTelemetryMismatch { stderr: String, detail: String },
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
            Self::Timeout { phase, detail } => {
                write!(f, "IPC timeout ({}): {detail}", phase.as_str())
            }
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
            Self::RefusalTelemetryMismatch { stderr, detail } => write!(
                f,
                "child refusal telemetry check failed ({detail}); stderr: '{stderr}'"
            ),
            Self::PlantedBugNotCaught { detail } => {
                write!(f, "planted-bug break-test was not caught: {detail}")
            }
        }
    }
}

impl Error for IpcSmokeError {}

/// Evidence produced by spawning real faulty child processes through the exact
/// same child-spawn + ready-file + socket harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlantedBugReceipt {
    /// OS PID of the spawned `silent-drop` child process.
    pub silent_drop_child_pid: u32,
    /// Exact error diagnostic returned when the `silent-drop` child delivered 0 bytes.
    pub silent_drop_error: String,
    /// OS PID of the spawned `echo-leak` child process.
    pub echo_leak_child_pid: u32,
    /// Exact error diagnostic returned when the `echo-leak` child forwarded a disallowed frame.
    pub echo_leak_error: String,
}

/// Verified receipt from a live `up-tck -> up-streamer` Unix socket smoke run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcSmokeReport {
    /// Scope classification (`LOCAL_IPC_ONLY`; no safety or zero-copy claim).
    pub scope: &'static str,
    /// Canonical path to the external compiled `up-streamer` binary.
    pub streamer_bin: PathBuf,
    /// Lowercase hex SHA-256 digest of the executed `streamer_bin` file bytes.
    pub streamer_bin_sha256: String,
    /// OS PID of the `up-tck-matrix` sender/receiver harness process.
    pub tck_pid: u32,
    /// OS PID of the spawned `up-streamer` child process (distinct from `tck_pid`).
    pub streamer_pid: u32,
    /// Short git revision of `up-tck` (or `"unknown"` if outside a git repo).
    pub tck_revision: String,
    /// Inferred nearby git revision or `UP_STREAMER_REV` override (non-authoritative; see `streamer_bin_sha256`).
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
    /// Parsed refusal and forwarding counters emitted by the child process.
    pub telemetry: StreamerTelemetry,
    /// Spawned faulty-child break-test diagnostics proving negative failure detection.
    pub planted_bug: PlantedBugReceipt,
    /// Bounded stderr summary emitted by the `up-streamer` child process.
    pub streamer_stderr: String,
}

/// Exclusive temporary directory guard created with atomic `mkdir(2)` (`0o700`).
/// Never opens or recursively deletes a pre-existing directory.
#[derive(Debug)]
pub struct ExclusiveTempDir {
    path: PathBuf,
}

impl ExclusiveTempDir {
    /// Creates a brand-new exclusive temporary directory under `env::temp_dir()`.
    ///
    /// # Errors
    ///
    /// Returns [`IpcSmokeError::Io`] if creation fails or collides across all retries.
    pub fn new(label: &str) -> Result<Self, IpcSmokeError> {
        let base = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());

        for attempt in 0..1024_usize {
            let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("up-tck-ipc-{label}-{pid}-{nanos}-{seq}-{attempt}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(IpcSmokeError::Io(format!(
                        "failed to exclusively create temp dir '{}': {err}",
                        candidate.display()
                    )));
                }
            }
        }

        Err(IpcSmokeError::Io(format!(
            "exhausted exclusive temp dir creation retries for label '{label}'"
        )))
    }

    /// Path to the exclusively created temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ExclusiveTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct BoundedPipeRead {
    bytes: Vec<u8>,
    truncated: bool,
}

fn spawn_bounded_reader<R: Read + Send + 'static>(pipe: R) -> JoinHandle<BoundedPipeRead> {
    thread::spawn(move || {
        let cap_plus_one = (MAX_CHILD_OUTPUT_BYTES + 1) as u64;
        let mut buf = Vec::new();
        let _ = pipe.take(cap_plus_one).read_to_end(&mut buf);
        let truncated = buf.len() > MAX_CHILD_OUTPUT_BYTES;
        if truncated {
            buf.truncate(MAX_CHILD_OUTPUT_BYTES);
        }
        BoundedPipeRead {
            bytes: buf,
            truncated,
        }
    })
}

#[derive(Debug)]
struct BoundedChildOutput {
    status: ExitStatus,
    stderr_text: String,
}

/// RAII child guard that retains ownership of the `Child` handle across
/// bounded deadline waits, captures bounded stdout/stderr in joined reader
/// threads, and kills + reaps on timeout or early error.
struct ChildKillGuard {
    child: Option<Child>,
    pid: u32,
    stdout_reader: Option<JoinHandle<BoundedPipeRead>>,
    stderr_reader: Option<JoinHandle<BoundedPipeRead>>,
}

impl ChildKillGuard {
    fn new(mut child: Child) -> Self {
        let pid = child.id();
        let stdout_reader = child.stdout.take().map(spawn_bounded_reader);
        let stderr_reader = child.stderr.take().map(spawn_bounded_reader);
        Self {
            child: Some(child),
            pid,
            stdout_reader,
            stderr_reader,
        }
    }

    const fn pid(&self) -> u32 {
        self.pid
    }

    fn child_mut(&mut self) -> Result<&mut Child, IpcSmokeError> {
        self.child
            .as_mut()
            .ok_or_else(|| IpcSmokeError::Io("child handle already reaped".to_owned()))
    }

    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn join_readers(&mut self) -> (String, String) {
        let stdout = self
            .stdout_reader
            .take()
            .and_then(|h| h.join().ok())
            .map(format_bounded_pipe)
            .unwrap_or_default();
        let stderr = self
            .stderr_reader
            .take()
            .and_then(|h| h.join().ok())
            .map(format_bounded_pipe)
            .unwrap_or_default();
        (stdout, stderr)
    }

    fn wait_bounded(&mut self, timeout: Duration) -> Result<BoundedChildOutput, IpcSmokeError> {
        let deadline = Instant::now() + timeout;
        loop {
            let child = self.child_mut()?;
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    let (_stdout_text, stderr_text) = self.join_readers();
                    return Ok(BoundedChildOutput {
                        status,
                        stderr_text,
                    });
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        self.kill_and_reap();
                        let (_stdout, stderr) = self.join_readers();
                        return Err(IpcSmokeError::Timeout {
                            phase: TimeoutPhase::ChildExit,
                            detail: format!(
                                "child pid={} exceeded exit deadline ({} ms) and was killed and reaped (stderr='{}')",
                                self.pid,
                                timeout.as_millis(),
                                stderr.trim()
                            ),
                        });
                    }
                    thread::sleep(CHILD_WAIT_POLL_INTERVAL);
                }
                Err(err) => {
                    self.kill_and_reap();
                    let _ = self.join_readers();
                    return Err(IpcSmokeError::Io(format!("child try_wait failed: {err}")));
                }
            }
        }
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
        let _ = self.join_readers();
    }
}

fn format_bounded_pipe(read: BoundedPipeRead) -> String {
    let mut text = String::from_utf8_lossy(&read.bytes).trim().to_owned();
    if read.truncated {
        text.push_str(" [truncated at 64 KiB]");
    }
    text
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

/// Parses `forwarded=<N>` and `refused=<M>` counters from child stderr telemetry.
///
/// # Errors
///
/// Returns [`IpcSmokeError::RefusalTelemetryMismatch`] when either counter is missing
/// or non-numeric.
pub fn parse_streamer_telemetry(stderr: &str) -> Result<StreamerTelemetry, IpcSmokeError> {
    let mut forwarded: Option<u64> = None;
    let mut refused: Option<u64> = None;

    for raw_token in stderr.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = raw_token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '"'));
        if let Some(val) = token.strip_prefix("forwarded=") {
            forwarded = val.parse::<u64>().ok();
        } else if let Some(val) = token.strip_prefix("refused=") {
            refused = val.parse::<u64>().ok();
        }
    }

    match (forwarded, refused) {
        (Some(f), Some(r)) => Ok(StreamerTelemetry {
            forwarded: f,
            refused: r,
        }),
        _ => Err(IpcSmokeError::RefusalTelemetryMismatch {
            stderr: stderr.to_owned(),
            detail: "expected stderr telemetry containing forwarded=<n> and refused=<m>".to_owned(),
        }),
    }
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

/// Independent receiver-side observation check: reads the ordered egress
/// stream up to a strict byte cap through EOF and classifies any leaked
/// disallowed frame, missing delivery, duplicate delivery, or frame mismatch
/// from the complete stream without any fixed silence sleep window.
///
/// # Errors
///
/// Returns [`IpcSmokeError::DisallowedFrameLeaked`], [`IpcSmokeError::MissingDelivery`],
/// [`IpcSmokeError::DuplicateDelivery`], [`IpcSmokeError::FrameMismatch`],
/// [`IpcSmokeError::Framing`], [`IpcSmokeError::Timeout`], or [`IpcSmokeError::Io`].
pub fn observe_egress_stream(
    egress_stream: UnixStream,
    disallowed: &IpcFrame,
    expected: &IpcFrame,
    timeout: Duration,
) -> Result<usize, IpcSmokeError> {
    egress_stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| IpcSmokeError::Io(format!("set_read_timeout failed: {err}")))?;
    let mut raw = Vec::new();
    if let Err(err) = egress_stream
        .take(MAX_SMOKE_EGRESS_READ_BYTES)
        .read_to_end(&mut raw)
    {
        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            return Err(IpcSmokeError::Timeout {
                phase: TimeoutPhase::EgressEof,
                detail: format!("timed out waiting for egress EOF ({err})"),
            });
        }
        return Err(IpcSmokeError::Io(format!(
            "egress bounded read failed: {err}"
        )));
    }

    let expected_wire_bytes = expected
        .encoded_len()
        .ok_or_else(|| IpcSmokeError::Framing("expected frame wire length overflow".to_owned()))?;
    let observed_bytes = raw.len();

    let mut cursor = Cursor::new(raw);
    let mut frames = Vec::new();
    while let Some(frame) = read_frame(&mut cursor)? {
        frames.push(frame);
    }

    let leaked_disallowed_bytes: usize = frames
        .iter()
        .filter(|frame| *frame == disallowed || frame.encoding_id == disallowed.encoding_id)
        .filter_map(IpcFrame::encoded_len)
        .sum();
    if leaked_disallowed_bytes > 0 {
        return Err(IpcSmokeError::DisallowedFrameLeaked {
            observed_bytes: leaked_disallowed_bytes,
        });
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

/// Output captured from a single spawned child IPC smoke session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildSessionOutput {
    /// OS PID of the harness process.
    pub tck_pid: u32,
    /// OS PID of the spawned child process.
    pub child_pid: u32,
    /// Exact wire bytes delivered and verified equal.
    pub wire_bytes: usize,
    /// Parsed `forwarded`/`refused` counters emitted by the child.
    pub telemetry: StreamerTelemetry,
    /// Bounded stderr output captured from the child.
    pub child_stderr: String,
}

/// Spawns `child_cmd`, awaits its atomic `--ready-file`, verifies distinct OS
/// PIDs, sends `disallowed_frame` (requiring 0 egress bytes), sends
/// `valid_frame` (requiring exact 1 byte-equal frame), waits for child exit
/// within `timeout` (killing and reaping on timeout), joins all threads, and
/// validates `forwarded=1` and `refused=1` stderr telemetry.
///
/// # Errors
///
/// Fails closed on any spawn/ready/socket/leak/missing-delivery/mismatch/
/// timeout/telemetry error, returning `(child_pid_if_spawned, IpcSmokeError)`.
pub fn execute_child_session(
    child_cmd: &ChildCommandSpec,
    disallowed_frame: &IpcFrame,
    valid_frame: &IpcFrame,
    timeout: Duration,
) -> Result<ChildSessionOutput, (Option<u32>, IpcSmokeError)> {
    let tmp = ExclusiveTempDir::new("session").map_err(|err| (None, err))?;
    let ingress_sock = tmp.path().join("ingress.sock");
    let egress_sock = tmp.path().join("egress.sock");
    let ready_file = tmp.path().join("streamer.ready");

    // 1. Bind receiver Unix socket FIRST.
    let receiver_listener = UnixListener::bind(&egress_sock).map_err(|err| {
        (
            None,
            IpcSmokeError::Io(format!(
                "failed to bind receiver egress socket '{}': {err}",
                egress_sock.display()
            )),
        )
    })?;
    let tck_pid = std::process::id();

    // 2. Spawn the child process (real up-streamer or internal faulty-child fixture).
    let mut cmd = Command::new(&child_cmd.program);
    cmd.args(&child_cmd.prefix_args)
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
        .stderr(Stdio::piped());

    let child = cmd.spawn().map_err(|err| {
        (
            None,
            IpcSmokeError::Io(format!(
                "failed to spawn child '{}': {err}",
                child_cmd.program.display()
            )),
        )
    })?;
    let mut child_guard = ChildKillGuard::new(child);
    let child_pid = child_guard.pid();

    // 3. Await atomic `--ready-file` and verify distinct OS PIDs.
    let ready_pid = await_ready_pid(&ready_file, &mut child_guard, timeout)
        .map_err(|e| (Some(child_pid), e))?;
    if ready_pid != child_pid {
        return Err((
            Some(child_pid),
            IpcSmokeError::Io(format!(
                "ready-file pid ({ready_pid}) does not match spawned child pid ({child_pid})"
            )),
        ));
    }
    if child_pid == tck_pid {
        return Err((
            Some(child_pid),
            IpcSmokeError::Io(format!(
                "child pid ({child_pid}) must differ from harness pid ({tck_pid})"
            )),
        ));
    }

    let egress_stream = accept_with_timeout(&receiver_listener, &mut child_guard, timeout)
        .map_err(|e| (Some(child_pid), e))?;
    let mut ingress_stream = UnixStream::connect(&ingress_sock).map_err(|err| {
        (
            Some(child_pid),
            IpcSmokeError::Io(format!(
                "failed to connect to child ingress socket '{}': {err}",
                ingress_sock.display()
            )),
        )
    })?;

    // 4. Spawn receiver to read the complete ordered egress stream to EOF, then
    //    send disallowed-encoding frame followed by valid opaque frame and shut
    //    down ingress write side so leaks and deliveries are classified from the
    //    complete stream without any fixed silence sleep window.
    let disallowed_clone = disallowed_frame.clone();
    let expected_clone = valid_frame.clone();
    let egress_timeout = timeout.saturating_add(Duration::from_millis(500));
    let receiver_handle = thread::spawn(move || {
        observe_egress_stream(
            egress_stream,
            &disallowed_clone,
            &expected_clone,
            egress_timeout,
        )
    });

    if let Err(err) = write_frame(&mut ingress_stream, disallowed_frame)
        .and_then(|_| write_frame(&mut ingress_stream, valid_frame))
    {
        child_guard.kill_and_reap();
        let _ = receiver_handle.join();
        return Err((Some(child_pid), err));
    }
    if let Err(err) = ingress_stream.shutdown(Shutdown::Write) {
        child_guard.kill_and_reap();
        let _ = receiver_handle.join();
        return Err((
            Some(child_pid),
            IpcSmokeError::Io(format!("ingress shutdown failed: {err}")),
        ));
    }
    drop(ingress_stream);

    // 5. Bounded wait for child exit (kills and reaps on timeout), ALWAYS joining receiver_handle.
    let child_wait_res = child_guard.wait_bounded(timeout);
    let receiver_res = receiver_handle
        .join()
        .map_err(|_| IpcSmokeError::Io("receiver thread panicked".to_owned()));

    let output = child_wait_res.map_err(|e| (Some(child_pid), e))?;
    if !output.status.success() {
        return Err((
            Some(child_pid),
            IpcSmokeError::ChildProcessFailed {
                status: output.status.to_string(),
                stderr: output.stderr_text,
            },
        ));
    }

    let wire_bytes = receiver_res
        .and_then(|inner| inner)
        .map_err(|e| (Some(child_pid), e))?;

    // 6. Explicitly verify child refusal telemetry in the smoke path itself.
    let telemetry =
        parse_streamer_telemetry(&output.stderr_text).map_err(|e| (Some(child_pid), e))?;
    if telemetry.forwarded != 1 || telemetry.refused != 1 {
        return Err((
            Some(child_pid),
            IpcSmokeError::RefusalTelemetryMismatch {
                stderr: output.stderr_text,
                detail: format!(
                    "expected forwarded=1 and refused=1, observed forwarded={} refused={}",
                    telemetry.forwarded, telemetry.refused
                ),
            },
        ));
    }

    Ok(ChildSessionOutput {
        tck_pid,
        child_pid,
        wire_bytes,
        telemetry,
        child_stderr: output.stderr_text,
    })
}

/// Runs the real spawned-child planted-bug break-test using `fixture_bin` through
/// the exact same [`execute_child_session`] child-spawn + ready-file + socket harness:
/// 1. Spawns `silent-drop` child -> MUST fail red with [`IpcSmokeError::MissingDelivery`].
/// 2. Spawns `echo-leak` child -> MUST fail red with [`IpcSmokeError::DisallowedFrameLeaked`].
///
/// # Errors
///
/// Returns [`IpcSmokeError::PlantedBugNotCaught`] if either faulty child fails to trigger
/// its expected failure mode, or [`IpcSmokeError::MissingOrNonExecutableBinary`] if
/// `fixture_bin` is invalid.
pub fn run_planted_bug_break_test_with_fixture_bin(
    fixture_bin: &Path,
    disallowed_frame: &IpcFrame,
    valid_frame: &IpcFrame,
) -> Result<PlantedBugReceipt, IpcSmokeError> {
    let resolved_fixture = validate_executable_binary(fixture_bin)?;

    // Planted bug A: real spawned silent-drop child process.
    let silent_cmd = ChildCommandSpec::internal_fixture(resolved_fixture.clone(), "silent-drop");
    let (silent_drop_child_pid, silent_drop_error) =
        match execute_child_session(&silent_cmd, disallowed_frame, valid_frame, IO_TIMEOUT) {
            Err((
                Some(pid),
                err @ IpcSmokeError::MissingDelivery {
                    observed_bytes: 0, ..
                },
            )) => (pid, err.to_string()),
            Err((_, other)) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!("spawned silent-drop child produced unexpected error: {other}"),
                });
            }
            Ok(out) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!(
                        "spawned silent-drop child pid={} unexpectedly passed with {} bytes",
                        out.child_pid, out.wire_bytes
                    ),
                });
            }
        };

    // Planted bug B: real spawned echo-leak child process.
    let echo_cmd = ChildCommandSpec::internal_fixture(resolved_fixture, "echo-leak");
    let (echo_leak_child_pid, echo_leak_error) =
        match execute_child_session(&echo_cmd, disallowed_frame, valid_frame, IO_TIMEOUT) {
            Err((Some(pid), err @ IpcSmokeError::DisallowedFrameLeaked { observed_bytes }))
                if observed_bytes > 0 =>
            {
                (pid, err.to_string())
            }
            Err((_, other)) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!("spawned echo-leak child produced unexpected error: {other}"),
                });
            }
            Ok(out) => {
                return Err(IpcSmokeError::PlantedBugNotCaught {
                    detail: format!(
                        "spawned echo-leak child pid={} unexpectedly passed",
                        out.child_pid
                    ),
                });
            }
        };

    Ok(PlantedBugReceipt {
        silent_drop_child_pid,
        silent_drop_error,
        echo_leak_child_pid,
        echo_leak_error,
    })
}

fn await_ready_pid(
    ready_file: &Path,
    child_guard: &mut ChildKillGuard,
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
        if let Some(status) = child_guard
            .child_mut()?
            .try_wait()
            .map_err(|err| IpcSmokeError::Io(format!("try_wait failed: {err}")))?
        {
            child_guard.child = None;
            let (_stdout, stderr) = child_guard.join_readers();
            return Err(IpcSmokeError::ChildProcessFailed {
                status: status.to_string(),
                stderr: if stderr.is_empty() {
                    "exited before publishing ready file".to_owned()
                } else {
                    stderr
                },
            });
        }
        if Instant::now() >= deadline {
            return Err(IpcSmokeError::Timeout {
                phase: TimeoutPhase::ReadyFile,
                detail: format!(
                    "timed out waiting for ready file '{}'",
                    ready_file.display()
                ),
            });
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn accept_with_timeout(
    listener: &UnixListener,
    child_guard: &mut ChildKillGuard,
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
                if let Some(status) = child_guard
                    .child_mut()?
                    .try_wait()
                    .map_err(|e| IpcSmokeError::Io(format!("try_wait failed: {e}")))?
                {
                    child_guard.child = None;
                    let (_stdout, stderr) = child_guard.join_readers();
                    return Err(IpcSmokeError::ChildProcessFailed {
                        status: status.to_string(),
                        stderr: if stderr.is_empty() {
                            "exited before egress connection accepted".to_owned()
                        } else {
                            stderr
                        },
                    });
                }
                if Instant::now() >= deadline {
                    return Err(IpcSmokeError::Timeout {
                        phase: TimeoutPhase::EgressAccept,
                        detail: "timed out waiting for child egress connection".to_owned(),
                    });
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => {
                return Err(IpcSmokeError::Io(format!("egress accept failed: {err}")));
            }
        }
    }
}

/// Generates a fresh per-run disallowed-encoding frame with unique nonce bytes.
#[must_use]
pub fn fresh_disallowed_frame() -> IpcFrame {
    let nonce = next_run_nonce();
    let mut payload = b"up-tck-disallowed-encoding-zero-egress-".to_vec();
    payload.extend_from_slice(&nonce.to_be_bytes());
    IpcFrame {
        source_key: DEFAULT_SOURCE_KEY,
        encoding_id: DISALLOWED_ENCODING_ID,
        age_ms: 5,
        ttl_ms: 1_000,
        metadata: vec![0xde, 0xad, 0x00, 0xfe],
        payload,
    }
}

/// Generates a fresh per-run valid opaque frame with unique nonce bytes so a
/// hardcoded responder cannot fake byte-for-byte payload equality.
#[must_use]
pub fn fresh_valid_frame() -> IpcFrame {
    let nonce = next_run_nonce();
    let mut metadata = vec![0x00, 0xff, 0x81, 0x5a, 0xa5, 0x13, 0x37, 0x42];
    metadata.extend_from_slice(&nonce.to_be_bytes());
    let mut payload = b"up-tck-live-streamer-ipc-opaque-\x00\xff\xaa\x55-".to_vec();
    payload.extend_from_slice(&nonce.to_be_bytes());
    IpcFrame {
        source_key: DEFAULT_SOURCE_KEY,
        encoding_id: ALLOWED_ENCODING_ID,
        age_ms: 9,
        ttl_ms: 1_000,
        metadata,
        payload,
    }
}

fn next_run_nonce() -> u64 {
    let seq = NEXT_PAYLOAD_NONCE.fetch_add(1, Ordering::Relaxed) as u64;
    let pid = u64::from(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| u64::from(d.subsec_nanos()));
    (pid << 32) ^ (nanos << 8) ^ seq
}

fn resolve_self_matrix_binary() -> Result<PathBuf, IpcSmokeError> {
    let current = env::current_exe().map_err(|err| {
        IpcSmokeError::Io(format!("unable to resolve current executable path: {err}"))
    })?;
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "up-tck-matrix")
    {
        return validate_executable_binary(&current);
    }
    if let Some(deps_dir) = current.parent()
        && let Some(profile_dir) = deps_dir.parent()
    {
        let sibling = profile_dir.join("up-tck-matrix");
        if sibling.is_file() {
            return validate_executable_binary(&sibling);
        }
    }
    Err(IpcSmokeError::MissingOrNonExecutableBinary {
        path: current,
        detail: "could not locate up-tck-matrix binary for internal child-process break-test fixtures; pass fixture_bin explicitly via run_live_streamer_ipc_smoke_with_fixture".to_owned(),
    })
}

/// Executes the full live `up-tck -> up-streamer` Unix socket compatibility smoke test
/// using the current `up-tck-matrix` executable to spawn real faulty child fixtures.
///
/// # Errors
///
/// Fails closed on any binary validation, spawned break-test, disallowed-frame leak,
/// missing/duplicate delivery, byte mismatch, timeout, or refusal telemetry failure.
pub fn run_live_streamer_ipc_smoke(streamer_bin: &Path) -> Result<IpcSmokeReport, IpcSmokeError> {
    let fixture_bin = resolve_self_matrix_binary()?;
    run_live_streamer_ipc_smoke_with_fixture(streamer_bin, &fixture_bin)
}

/// Executes the full live `up-tck -> up-streamer` Unix socket compatibility smoke test
/// using an explicit `fixture_bin` (`up-tck-matrix`) for spawned faulty-child break-tests.
///
/// # Errors
///
/// Fails closed on any binary validation, spawned break-test, disallowed-frame leak,
/// missing/duplicate delivery, byte mismatch, timeout, or refusal telemetry failure.
pub fn run_live_streamer_ipc_smoke_with_fixture(
    streamer_bin: &Path,
    fixture_bin: &Path,
) -> Result<IpcSmokeReport, IpcSmokeError> {
    let resolved_bin = validate_executable_binary(streamer_bin)?;
    let streamer_bin_sha256 = sha256_file_hex(&resolved_bin)?;
    let disallowed_frame = fresh_disallowed_frame();
    let valid_frame = fresh_valid_frame();

    // 1. Spawn real faulty child processes (silent-drop + echo-leak) through the exact
    //    same child-spawn + ready-file + socket harness before trusting the live green run.
    let planted_bug =
        run_planted_bug_break_test_with_fixture_bin(fixture_bin, &disallowed_frame, &valid_frame)?;

    // 2. Run the target streamer binary through the exact same harness with fresh payloads.
    let cmd = ChildCommandSpec::direct(resolved_bin.clone());
    let live = execute_child_session(&cmd, &disallowed_frame, &valid_frame, IO_TIMEOUT)
        .map_err(|(_, err)| err)?;

    let tck_revision = detect_tck_revision();
    let streamer_revision = env::var("UP_STREAMER_REV")
        .ok()
        .filter(|val| !val.trim().is_empty())
        .unwrap_or_else(|| detect_git_revision_near(&resolved_bin));

    Ok(IpcSmokeReport {
        scope: IPC_SMOKE_SCOPE,
        streamer_bin: resolved_bin,
        streamer_bin_sha256,
        tck_pid: live.tck_pid,
        streamer_pid: live.child_pid,
        tck_revision,
        streamer_revision,
        disallowed_egress_bytes: 0,
        delivered_frames: 1,
        wire_bytes: live.wire_bytes,
        metadata_bytes: valid_frame.metadata.len(),
        payload_bytes: valid_frame.payload.len(),
        byte_equal: true,
        telemetry: live.telemetry,
        planted_bug,
        streamer_stderr: live.child_stderr,
    })
}

/// Internal child-process fixture entrypoint invoked via
/// `up-tck-matrix --internal-ipc-fixture <mode> --ingress-sock ...`.
///
/// Supported modes:
/// - `silent-drop`: accepts frames and drops all of them (0 egress bytes).
/// - `echo-leak`: echoes every frame including disallowed encodings to egress.
/// - `stuck-child`: reads ingress EOF then sleeps past deadline without exiting.
/// - `missing-refusal-telemetry`: filters correctly but reports `refused=0`.
/// - `valid-forwarder`: self-contained test fixture implementing the exact filter contract.
///
/// # Errors
///
/// Returns [`IpcSmokeError`] on invalid fixture flags, unknown mode, or local socket I/O errors.
pub fn run_internal_ipc_fixture(mode: &str, args: &[String]) -> Result<(), IpcSmokeError> {
    let cfg = parse_fixture_cli_args(args)?;
    let ingress_listener = UnixListener::bind(&cfg.ingress_sock).map_err(|err| {
        IpcSmokeError::Io(format!(
            "fixture failed to bind ingress socket '{}': {err}",
            cfg.ingress_sock.display()
        ))
    })?;
    let mut egress_stream = UnixStream::connect(&cfg.egress_sock).map_err(|err| {
        IpcSmokeError::Io(format!(
            "fixture failed to connect egress socket '{}': {err}",
            cfg.egress_sock.display()
        ))
    })?;

    // Publish ready file atomically via temp-file + rename.
    let tmp_ready = cfg.ready_file.with_extension("ready.tmp");
    fs::write(&tmp_ready, format!("pid={}\n", std::process::id())).map_err(|err| {
        IpcSmokeError::Io(format!(
            "fixture failed writing temp ready file '{}': {err}",
            tmp_ready.display()
        ))
    })?;
    fs::rename(&tmp_ready, &cfg.ready_file).map_err(|err| {
        IpcSmokeError::Io(format!(
            "fixture failed renaming ready file '{}': {err}",
            cfg.ready_file.display()
        ))
    })?;

    let (mut ingress_stream, _) = ingress_listener
        .accept()
        .map_err(|err| IpcSmokeError::Io(format!("fixture ingress accept failed: {err}")))?;

    match mode {
        "silent-drop" => {
            while read_frame(&mut ingress_stream)?.is_some() {}
            let _ = egress_stream.shutdown(Shutdown::Write);
            eprintln!("up-tck-fixture(silent-drop): forwarded=0 refused=1");
            Ok(())
        }
        "echo-leak" => {
            let mut forwarded = 0_u64;
            while let Some(frame) = read_frame(&mut ingress_stream)? {
                let _ = write_frame(&mut egress_stream, &frame)?;
                forwarded += 1;
            }
            let _ = egress_stream.shutdown(Shutdown::Write);
            eprintln!("up-tck-fixture(echo-leak): forwarded={forwarded} refused=0");
            Ok(())
        }
        "stuck-child" => {
            while read_frame(&mut ingress_stream)?.is_some() {}
            // Deliberately hang without closing egress or exiting so bounded wait must kill + reap.
            thread::sleep(Duration::from_secs(30));
            Ok(())
        }
        "missing-refusal-telemetry" | "valid-forwarder" => {
            let mut forwarded = 0_u64;
            let mut refused = 0_u64;
            while let Some(frame) = read_frame(&mut ingress_stream)? {
                let allowed = frame.source_key == cfg.source_key
                    && frame.encoding_id == cfg.allowed_encoding
                    && frame.payload.len() <= cfg.max_payload;
                if allowed {
                    let _ = write_frame(&mut egress_stream, &frame)?;
                    forwarded += 1;
                } else {
                    refused += 1;
                }
            }
            let _ = egress_stream.shutdown(Shutdown::Write);
            if mode == "missing-refusal-telemetry" {
                eprintln!("up-tck-fixture(missing-refusal): forwarded={forwarded} refused=0");
            } else {
                eprintln!(
                    "up-tck-fixture(valid-forwarder): forwarded={forwarded} refused={refused}"
                );
            }
            Ok(())
        }
        other => Err(IpcSmokeError::Io(format!(
            "unknown --internal-ipc-fixture mode '{other}'"
        ))),
    }
}

struct FixtureArgs {
    ingress_sock: PathBuf,
    egress_sock: PathBuf,
    ready_file: PathBuf,
    source_key: u64,
    allowed_encoding: u16,
    max_payload: usize,
}

fn parse_fixture_cli_args(args: &[String]) -> Result<FixtureArgs, IpcSmokeError> {
    let mut ingress_sock: Option<PathBuf> = None;
    let mut egress_sock: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut source_key: Option<u64> = None;
    let mut allowed_encoding: Option<u16> = None;
    let mut max_payload: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| IpcSmokeError::Io(format!("fixture missing value for {flag}")))?;
        match flag {
            "--ingress-sock" => ingress_sock = Some(PathBuf::from(val)),
            "--egress-sock" => egress_sock = Some(PathBuf::from(val)),
            "--ready-file" => ready_file = Some(PathBuf::from(val)),
            "--source-key" => {
                source_key = Some(val.parse::<u64>().map_err(|e| {
                    IpcSmokeError::Io(format!("fixture invalid --source-key '{val}': {e}"))
                })?);
            }
            "--allowed-encoding" => {
                allowed_encoding = Some(val.parse::<u16>().map_err(|e| {
                    IpcSmokeError::Io(format!("fixture invalid --allowed-encoding '{val}': {e}"))
                })?);
            }
            "--max-payload" => {
                max_payload = Some(val.parse::<usize>().map_err(|e| {
                    IpcSmokeError::Io(format!("fixture invalid --max-payload '{val}': {e}"))
                })?);
            }
            other => {
                return Err(IpcSmokeError::Io(format!(
                    "fixture unknown argument '{other}'"
                )));
            }
        }
        i += 2;
    }

    Ok(FixtureArgs {
        ingress_sock: ingress_sock
            .ok_or_else(|| IpcSmokeError::Io("fixture missing --ingress-sock".to_owned()))?,
        egress_sock: egress_sock
            .ok_or_else(|| IpcSmokeError::Io("fixture missing --egress-sock".to_owned()))?,
        ready_file: ready_file
            .ok_or_else(|| IpcSmokeError::Io("fixture missing --ready-file".to_owned()))?,
        source_key: source_key.unwrap_or(DEFAULT_SOURCE_KEY),
        allowed_encoding: allowed_encoding.unwrap_or(ALLOWED_ENCODING_ID),
        max_payload: max_payload.unwrap_or(DEFAULT_MAX_PAYLOAD),
    })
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

/// Computes lowercase hex FIPS 180-4 SHA-256 digest of a file for binary provenance.
fn sha256_file_hex(path: &Path) -> Result<String, IpcSmokeError> {
    let mut file = File::open(path).map_err(|err| {
        IpcSmokeError::Io(format!(
            "failed to open binary '{}' for sha256 provenance: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256State::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = file.read(&mut chunk).map_err(|err| {
            IpcSmokeError::Io(format!(
                "failed reading binary '{}' for sha256 provenance: {err}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            h: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0_u8; 32];
        for (idx, word) in self.h.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for (&word, &k) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_round_trip_and_malformed_rejection() {
        let frame = fresh_valid_frame();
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

        let bad_magic = [0_u8; FRAME_HEADER_LEN];
        assert!(matches!(
            read_frame(&mut Cursor::new(&bad_magic)),
            Err(IpcSmokeError::Framing(_))
        ));

        let mut bad_flags = [0_u8; FRAME_HEADER_LEN];
        bad_flags[0..4].copy_from_slice(&FRAME_MAGIC);
        bad_flags[14..16].copy_from_slice(&1_u16.to_be_bytes());
        assert!(matches!(
            read_frame(&mut Cursor::new(&bad_flags)),
            Err(IpcSmokeError::Framing(_))
        ));
    }

    #[test]
    fn exclusive_temp_dir_creates_0700_dir_and_removes_on_drop() {
        let path = {
            let guard = ExclusiveTempDir::new("unit").expect("create exclusive temp dir");
            let meta = fs::metadata(guard.path()).expect("stat temp dir");
            assert!(meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            guard.path().to_path_buf()
        };
        assert!(!path.exists(), "exclusive temp dir must be cleaned on drop");
    }

    #[test]
    fn binary_validation_and_telemetry_parser_fail_closed() {
        let missing = Path::new("/nonexistent/up-tck/up-streamer-missing");
        assert!(matches!(
            validate_executable_binary(missing),
            Err(IpcSmokeError::MissingOrNonExecutableBinary { .. })
        ));

        let tmp = ExclusiveTempDir::new("nonexec").expect("temp dir");
        let nonexec = tmp.path().join("not-executable");
        fs::write(&nonexec, b"abc").expect("write dummy file");
        let mut perms = fs::metadata(&nonexec).expect("meta").permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&nonexec, perms).expect("chmod 0644");

        assert!(matches!(
            validate_executable_binary(&nonexec),
            Err(IpcSmokeError::MissingOrNonExecutableBinary { .. })
        ));

        // Verify SHA-256 against NIST FIPS 180-4 test vector for "abc".
        let hex = sha256_file_hex(&nonexec).expect("sha256");
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let parsed = parse_streamer_telemetry("up-streamer: forwarded=1, refused=1")
            .expect("valid telemetry");
        assert_eq!(
            parsed,
            StreamerTelemetry {
                forwarded: 1,
                refused: 1
            }
        );
        assert!(matches!(
            parse_streamer_telemetry("up-streamer: forwarded=1"),
            Err(IpcSmokeError::RefusalTelemetryMismatch { .. })
        ));
    }

    #[test]
    fn fresh_frames_vary_between_invocations() {
        let a = fresh_valid_frame();
        let b = fresh_valid_frame();
        assert_ne!(a.payload, b.payload);
        assert_ne!(a.metadata, b.metadata);
    }

    #[test]
    fn bounded_pipe_reader_caps_output_at_64_kib() {
        let oversized = vec![b'x'; MAX_CHILD_OUTPUT_BYTES + 4096];
        let handle = spawn_bounded_reader(Cursor::new(oversized));
        let read = handle.join().expect("bounded reader joins");
        assert!(read.truncated);
        assert_eq!(read.bytes.len(), MAX_CHILD_OUTPUT_BYTES);
        let formatted = format_bounded_pipe(read);
        assert!(formatted.ends_with("[truncated at 64 KiB]"));
    }

    #[test]
    fn observe_egress_stream_classifies_complete_stream_without_silence_window() {
        let disallowed = fresh_disallowed_frame();
        let valid = fresh_valid_frame();

        // 1. Valid single frame passes.
        let (mut tx, rx) = UnixStream::pair().expect("socketpair");
        let expected_len = write_frame(&mut tx, &valid).expect("write valid");
        drop(tx);
        let observed = observe_egress_stream(rx, &disallowed, &valid, IO_TIMEOUT)
            .expect("single valid frame must pass");
        assert_eq!(observed, expected_len);

        // 2. Empty stream fails with MissingDelivery.
        let (tx, rx) = UnixStream::pair().expect("socketpair");
        drop(tx);
        assert!(matches!(
            observe_egress_stream(rx, &disallowed, &valid, IO_TIMEOUT),
            Err(IpcSmokeError::MissingDelivery {
                observed_bytes: 0,
                ..
            })
        ));

        // 3. Disallowed frame leaked before valid frame fails with DisallowedFrameLeaked.
        let (mut tx, rx) = UnixStream::pair().expect("socketpair");
        let leaked_len = write_frame(&mut tx, &disallowed).expect("write disallowed");
        write_frame(&mut tx, &valid).expect("write valid");
        drop(tx);
        assert!(matches!(
            observe_egress_stream(rx, &disallowed, &valid, IO_TIMEOUT),
            Err(IpcSmokeError::DisallowedFrameLeaked { observed_bytes }) if observed_bytes == leaked_len
        ));

        // 4. Duplicate valid frame fails with DuplicateDelivery.
        let (mut tx, rx) = UnixStream::pair().expect("socketpair");
        write_frame(&mut tx, &valid).expect("write valid 1");
        write_frame(&mut tx, &valid).expect("write valid 2");
        drop(tx);
        assert!(matches!(
            observe_egress_stream(rx, &disallowed, &valid, IO_TIMEOUT),
            Err(IpcSmokeError::DuplicateDelivery {
                observed_frames: 2,
                ..
            })
        ));

        // 5. Corrupted valid frame fails with FrameMismatch.
        let mut mutated = valid.clone();
        mutated.payload[0] ^= 0xff;
        let (mut tx, rx) = UnixStream::pair().expect("socketpair");
        write_frame(&mut tx, &mutated).expect("write mutated");
        drop(tx);
        assert!(matches!(
            observe_egress_stream(rx, &disallowed, &valid, IO_TIMEOUT),
            Err(IpcSmokeError::FrameMismatch { .. })
        ));
    }
}
