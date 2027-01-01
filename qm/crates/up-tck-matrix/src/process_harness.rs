// SPDX-License-Identifier: Apache-2.0

//! Shared multi-process harness primitives for `up-tck-matrix` live probes and
//! local IPC smoke runners.
//!
//! Centralizes bounded child-process lifecycle management (`ChildKillGuard`
//! with bounded 64 KiB stdout/stderr pipe readers and deadline waits),
//! private exclusive `0o700` temporary directories (`PrivateTempDir`),
//! executable binary resolution (`resolve_self_matrix_binary`), atomic
//! ready-file synchronization, and CLI flag/hex parsing helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum captured stdout/stderr bytes per spawned child process (64 KiB).
pub const MAX_CHILD_OUTPUT_BYTES: usize = 64 * 1024;

const CHILD_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const READY_FILE_POLL_INTERVAL: Duration = Duration::from_millis(2);

static NEXT_TEMP_ID: AtomicUsize = AtomicUsize::new(0);
static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

/// Exclusive private temporary directory guard created with atomic `mkdir(2)` (`0o700`)
/// under [`std::env::temp_dir()`]. Never opens or deletes a pre-existing directory,
/// and removes its created directory tree on drop.
#[derive(Debug)]
pub struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    /// Creates a brand-new exclusive `0o700` temporary directory under `env::temp_dir()`.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if directory creation fails or retries are exhausted.
    pub fn new(label: &str) -> io::Result<Self> {
        let base = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());

        for attempt in 0..1024_usize {
            let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("up-tck-{label}-{pid}-{nanos}-{seq}-{attempt}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "failed to exclusively create temp dir '{}': {err}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }

        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!("exhausted exclusive temp dir creation retries for label '{label}'"),
        ))
    }

    /// Path to the exclusively created temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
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

fn format_bounded_pipe(read: BoundedPipeRead) -> String {
    let mut text = String::from_utf8_lossy(&read.bytes).trim().to_owned();
    if read.truncated {
        text.push_str(" [truncated at 64 KiB]");
    }
    text
}

/// Exit status and bounded 64 KiB stdout/stderr captured from a spawned child.
#[derive(Debug)]
pub(crate) struct BoundedChildOutput {
    pub(crate) pid: u32,
    pub(crate) status: ExitStatus,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Failure modes while waiting on a guarded child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChildWaitError {
    AlreadyReaped {
        pid: u32,
    },
    Timeout {
        pid: u32,
        timeout_ms: u128,
        stderr: String,
    },
    Io {
        pid: u32,
        detail: String,
    },
}

impl fmt::Display for ChildWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyReaped { pid } => write!(f, "child pid={pid} already reaped"),
            Self::Timeout {
                pid,
                timeout_ms,
                stderr,
            } => write!(
                f,
                "child pid={pid} exceeded exit deadline ({timeout_ms} ms) and was killed and reaped (stderr='{}')",
                stderr.trim()
            ),
            Self::Io { pid, detail } => write!(f, "child pid={pid} try_wait failed: {detail}"),
        }
    }
}

/// RAII child-process guard that retains ownership across bounded deadline
/// waits, drains bounded 64 KiB stdout/stderr pipes in joined threads, and
/// kills + reaps on timeout, error, or early drop.
#[derive(Debug)]
pub(crate) struct ChildKillGuard {
    child: Option<Child>,
    pid: u32,
    stdout_reader: Option<JoinHandle<BoundedPipeRead>>,
    stderr_reader: Option<JoinHandle<BoundedPipeRead>>,
}

impl ChildKillGuard {
    pub(crate) fn new(mut child: Child) -> Self {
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

    pub(crate) const fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn kill_and_reap(&mut self) {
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

    pub(crate) fn try_take_exited(&mut self) -> Result<Option<BoundedChildOutput>, ChildWaitError> {
        let Some(child) = self.child.as_mut() else {
            return Err(ChildWaitError::AlreadyReaped { pid: self.pid });
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                let (stdout, stderr) = self.join_readers();
                Ok(Some(BoundedChildOutput {
                    pid: self.pid,
                    status,
                    stdout,
                    stderr,
                }))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                self.kill_and_reap();
                let _ = self.join_readers();
                Err(ChildWaitError::Io {
                    pid: self.pid,
                    detail: err.to_string(),
                })
            }
        }
    }

    pub(crate) fn wait_bounded(
        &mut self,
        timeout: Duration,
    ) -> Result<BoundedChildOutput, ChildWaitError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(output) = self.try_take_exited()? {
                return Ok(output);
            }
            if Instant::now() >= deadline {
                self.kill_and_reap();
                let (_stdout, stderr) = self.join_readers();
                return Err(ChildWaitError::Timeout {
                    pid: self.pid,
                    timeout_ms: timeout.as_millis(),
                    stderr,
                });
            }
            thread::sleep(CHILD_WAIT_POLL_INTERVAL);
        }
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
        let _ = self.join_readers();
    }
}

/// Waits for a pair of distinct spawned child processes under one shared
/// deadline, killing the peer immediately if the first child fails or times out.
pub(crate) fn wait_pair_bounded(
    mut first: ChildKillGuard,
    mut second: ChildKillGuard,
    timeout: Duration,
) -> Result<(BoundedChildOutput, BoundedChildOutput), String> {
    let deadline = Instant::now() + timeout;
    let first_pid = first.pid();
    let second_pid = second.pid();
    let harness_pid = std::process::id();
    if first_pid == second_pid || first_pid == harness_pid || second_pid == harness_pid {
        first.kill_and_reap();
        second.kill_and_reap();
        return Err(format!(
            "distinct OS PID invariant violated: harness={harness_pid}, first={first_pid}, second={second_pid}"
        ));
    }

    let first_out = match first.wait_bounded(deadline.saturating_duration_since(Instant::now())) {
        Ok(out) => out,
        Err(err) => {
            second.kill_and_reap();
            return Err(format!("first worker wait failed: {err}"));
        }
    };
    let second_out = second
        .wait_bounded(deadline.saturating_duration_since(Instant::now()))
        .map_err(|err| format!("second worker wait failed: {err}"))?;

    Ok((first_out, second_out))
}

/// Waits for a cohort of distinct spawned child processes under one shared
/// deadline, verifying all child PIDs are pairwise distinct and distinct from
/// the coordinator PID. If any child exits non-zero, errors, or times out,
/// kills and reaps all remaining children immediately.
pub(crate) fn wait_group_bounded(
    mut children: Vec<(&'static str, ChildKillGuard)>,
    timeout: Duration,
) -> Result<Vec<BoundedChildOutput>, String> {
    let harness_pid = std::process::id();
    let mut seen_pids = BTreeSet::new();
    seen_pids.insert(harness_pid);
    let mut dup_info: Option<(&'static str, u32)> = None;
    for &(label, ref guard) in &children {
        if !seen_pids.insert(guard.pid()) {
            dup_info = Some((label, guard.pid()));
            break;
        }
    }
    if let Some((label, dup)) = dup_info {
        for (_, g) in &mut children {
            g.kill_and_reap();
        }
        return Err(format!(
            "distinct OS PID invariant violated: duplicate pid={dup} on worker '{label}' (harness={harness_pid})"
        ));
    }

    let deadline = Instant::now() + timeout;
    let total = children.len();
    let mut outputs: Vec<Option<BoundedChildOutput>> = (0..total).map(|_| None).collect();
    let mut remaining = total;

    while remaining > 0 {
        for idx in 0..total {
            if outputs[idx].is_some() {
                continue;
            }
            let (label, guard) = &mut children[idx];
            match guard.try_take_exited() {
                Ok(Some(out)) => {
                    if !out.status.success() {
                        let fail_label = *label;
                        let fail_pid = out.pid;
                        let fail_status = out.status;
                        let fail_stderr = out.stderr.clone();
                        for (_, g) in &mut children {
                            g.kill_and_reap();
                        }
                        return Err(format!(
                            "{fail_label} pid={fail_pid} failed ({fail_status}): {fail_stderr}"
                        ));
                    }
                    outputs[idx] = Some(out);
                    remaining = remaining.saturating_sub(1);
                }
                Ok(None) => {}
                Err(err) => {
                    let fail_label = *label;
                    for (_, g) in &mut children {
                        g.kill_and_reap();
                    }
                    return Err(format!("{fail_label} wait failed: {err}"));
                }
            }
        }

        if remaining == 0 {
            break;
        }
        if Instant::now() >= deadline {
            let mut timed_out = Vec::new();
            for (idx, (label, guard)) in children.iter_mut().enumerate() {
                if outputs[idx].is_none() {
                    let pid = guard.pid();
                    guard.kill_and_reap();
                    let (_stdout, stderr) = guard.join_readers();
                    timed_out.push(format!("{label}(pid={pid}, stderr='{}')", stderr.trim()));
                }
            }
            return Err(format!(
                "worker cohort exceeded exit deadline ({} ms) and remaining workers were killed and reaped: {}",
                timeout.as_millis(),
                timed_out.join("; ")
            ));
        }
        thread::sleep(CHILD_WAIT_POLL_INTERVAL);
    }

    outputs
        .into_iter()
        .enumerate()
        .map(|(idx, opt)| opt.ok_or_else(|| format!("missing collected output for worker #{idx}")))
        .collect()
}

/// Executable file validation failure carrying target path and plain-text detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BinaryCheckError {
    pub(crate) path: PathBuf,
    pub(crate) detail: String,
}

impl fmt::Display for BinaryCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "missing or non-executable binary '{}': {}",
            self.path.display(),
            self.detail
        )
    }
}

/// Validates that `bin_path` exists, is a regular file, and has Unix executable permission bits.
pub(crate) fn validate_executable_file(bin_path: &Path) -> Result<PathBuf, BinaryCheckError> {
    if bin_path.as_os_str().is_empty() {
        return Err(BinaryCheckError {
            path: bin_path.to_path_buf(),
            detail: "path is empty".to_owned(),
        });
    }
    let meta = fs::metadata(bin_path).map_err(|err| BinaryCheckError {
        path: bin_path.to_path_buf(),
        detail: err.to_string(),
    })?;
    if !meta.is_file() {
        return Err(BinaryCheckError {
            path: bin_path.to_path_buf(),
            detail: "path is not a regular file".to_owned(),
        });
    }
    if (meta.permissions().mode() & 0o111) == 0 {
        return Err(BinaryCheckError {
            path: bin_path.to_path_buf(),
            detail: "file does not have executable permission bits set".to_owned(),
        });
    }
    Ok(fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf()))
}

/// Locates the compiled `up-tck-matrix` executable for spawning internal child
/// fixtures and two-process transport probe workers.
pub(crate) fn resolve_self_matrix_binary() -> Result<PathBuf, BinaryCheckError> {
    for env_key in ["UP_TCK_MATRIX_BIN", "CARGO_BIN_EXE_up-tck-matrix"] {
        if let Some(override_path) = env::var_os(env_key).filter(|v| !v.is_empty()) {
            return validate_executable_file(Path::new(&override_path));
        }
    }
    let current = env::current_exe().map_err(|err| BinaryCheckError {
        path: PathBuf::from("up-tck-matrix"),
        detail: format!("unable to resolve current executable path: {err}"),
    })?;
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "up-tck-matrix")
    {
        return validate_executable_file(&current);
    }
    for ancestor in current.ancestors().skip(1).take(6) {
        let candidate = ancestor.join("up-tck-matrix");
        if candidate.is_file() {
            return validate_executable_file(&candidate);
        }
    }
    Err(BinaryCheckError {
        path: current,
        detail: "could not locate up-tck-matrix binary for internal child-process workers"
            .to_owned(),
    })
}

/// Failure modes while waiting for a child process to publish its atomic ready file.
#[derive(Debug)]
pub(crate) enum ReadyWaitError {
    ChildExited(BoundedChildOutput),
    Timeout(String),
    Io(String),
}

/// Publishes a small readiness/sync marker file atomically via PID-scoped temp write + rename.
pub(crate) fn write_ready_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed creating parent directory '{}': {err}",
                parent.display()
            )
        })?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content)
        .map_err(|err| format!("failed writing temp ready file '{}': {err}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|err| format!("failed renaming ready file '{}': {err}", path.display()))?;
    Ok(())
}

/// Waits up to `timeout` for an atomic marker/ready file to appear and returns its UTF-8 text.
pub(crate) fn wait_for_ready_file(path: &Path, timeout: Duration) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            return Ok(content);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for ready file '{}'",
                path.display()
            ));
        }
        thread::sleep(READY_FILE_POLL_INTERVAL);
    }
}

/// Waits up to `timeout` for a guarded child process to publish its atomic ready file,
/// failing immediately if the child exits before publishing readiness.
pub(crate) fn wait_for_child_ready_file(
    path: &Path,
    child: &mut ChildKillGuard,
    timeout: Duration,
) -> Result<String, ReadyWaitError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            return Ok(content);
        }
        match child.try_take_exited() {
            Ok(Some(out)) => return Err(ReadyWaitError::ChildExited(out)),
            Ok(None) => {}
            Err(err) => return Err(ReadyWaitError::Io(err.to_string())),
        }
        if Instant::now() >= deadline {
            return Err(ReadyWaitError::Timeout(format!(
                "timed out waiting for ready file '{}'",
                path.display()
            )));
        }
        thread::sleep(READY_FILE_POLL_INTERVAL);
    }
}

/// Generates a unique per-run 64-bit nonce combining PID, monotonic sequence, and wall-clock nanos.
pub(crate) fn next_fresh_nonce() -> u64 {
    let seq = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| u64::from(d.subsec_nanos()));
    (pid << 32) ^ (nanos << 8) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Encodes `bytes` as lowercase hexadecimal ASCII.
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Decodes hexadecimal ASCII into raw bytes, rejecting odd lengths and non-hex characters.
pub(crate) fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(format!("odd hex string length {}", raw.len()));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = raw
            .get(idx)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| format!("invalid hex character at offset {idx}"))?;
        let lo = raw
            .get(idx + 1)
            .copied()
            .and_then(hex_nibble)
            .ok_or_else(|| format!("invalid hex character at offset {}", idx + 1))?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parses a `PREFIX k1=v1 k2=v2 ...` worker stdout line into a deterministic key-value map.
pub(crate) fn parse_kv_line(
    stdout: &str,
    prefix: &str,
) -> Result<BTreeMap<String, String>, String> {
    let line = stdout
        .lines()
        .find(|line| line.starts_with(prefix))
        .ok_or_else(|| format!("missing '{prefix}' line in worker output"))?;
    let mut map = BTreeMap::new();
    for token in line.split_whitespace().skip(1) {
        if let Some((k, v)) = token.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok(map)
}

/// Fetches a required key from a parsed worker key-value map.
pub(crate) fn require_kv<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str, String> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing key '{key}' in worker output"))
}

/// Looks up an optional `--flag <value>` pair in `args`, failing if `--flag` has no value.
pub(crate) fn parse_opt_flag_value<'a>(
    args: &'a [String],
    flag: &str,
) -> Result<Option<&'a str>, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            let val = iter
                .next()
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            return Ok(Some(val));
        }
    }
    Ok(None)
}

/// Looks up a required `--flag <value>` pair in `args`.
pub(crate) fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Result<&'a str, String> {
    parse_opt_flag_value(args, flag)?.ok_or_else(|| format!("missing required flag {flag}"))
}

/// Returns `true` if `flag` appears as a standalone CLI token in `args`.
pub(crate) fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

pub(crate) fn parse_u64_hex_flag(args: &[String], flag: &str) -> Result<u64, String> {
    let raw = parse_flag_value(args, flag)?;
    u64::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u64 for {flag}: {err}"))
}

pub(crate) fn parse_u16_hex_flag(args: &[String], flag: &str) -> Result<u16, String> {
    let raw = parse_flag_value(args, flag)?;
    u16::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u16 for {flag}: {err}"))
}

pub(crate) fn parse_opt_u16_hex_flag(args: &[String], flag: &str) -> Result<Option<u16>, String> {
    parse_opt_flag_value(args, flag)?
        .map(|raw| {
            u16::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u16 for {flag}: {err}"))
        })
        .transpose()
}

pub(crate) fn parse_opt_u32_hex_flag(args: &[String], flag: &str) -> Result<Option<u32>, String> {
    parse_opt_flag_value(args, flag)?
        .map(|raw| {
            u32::from_str_radix(raw, 16).map_err(|err| format!("invalid hex u32 for {flag}: {err}"))
        })
        .transpose()
}

pub(crate) fn parse_opt_u8_dec_flag(args: &[String], flag: &str) -> Result<Option<u8>, String> {
    parse_opt_flag_value(args, flag)?
        .map(|raw| {
            raw.parse::<u8>()
                .map_err(|err| format!("invalid u8 for {flag}: {err}"))
        })
        .transpose()
}

pub(crate) fn parse_u64_dec_flag(args: &[String], flag: &str, default: u64) -> Result<u64, String> {
    match parse_opt_flag_value(args, flag)? {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|err| format!("invalid u64 for {flag}: {err}")),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn private_temp_dir_creates_0700_dir_and_removes_on_drop() {
        let path = {
            let guard = PrivateTempDir::new("unit").expect("create private temp dir");
            let meta = fs::metadata(guard.path()).expect("stat temp dir");
            assert!(meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
            guard.path().to_path_buf()
        };
        assert!(!path.exists(), "private temp dir must be cleaned on drop");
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
    fn hex_roundtrip_and_flag_parsing_fail_closed() {
        let raw = [0x00_u8, 0x0f, 0xa5, 0xff];
        let encoded = encode_hex(&raw);
        assert_eq!(encoded, "000fa5ff");
        assert_eq!(decode_hex(&encoded).expect("decode valid hex"), raw);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());

        let args = vec![
            "--alpha".to_owned(),
            "hello".to_owned(),
            "--hex".to_owned(),
            "1a2b".to_owned(),
            "--dangling".to_owned(),
        ];
        assert_eq!(parse_flag_value(&args, "--alpha").expect("alpha"), "hello");
        assert_eq!(
            parse_opt_u16_hex_flag(&args, "--hex").expect("hex"),
            Some(0x1a2b)
        );
        assert_eq!(parse_u16_hex_flag(&args, "--hex").expect("u16 hex"), 0x1a2b);
        assert!(has_flag(&args, "--dangling"));
        assert!(!has_flag(&args, "--absent"));
        assert!(parse_flag_value(&args, "--missing").is_err());
        assert!(parse_opt_flag_value(&args, "--dangling").is_err());
    }

    #[test]
    fn atomic_ready_file_roundtrip_and_timeout() {
        let tmp = PrivateTempDir::new("ready-unit").expect("temp dir");
        let ready = tmp.path().join("nested").join("worker.ready");
        write_ready_file_atomic(&ready, "pid=42\n").expect("write ready file");
        let text = wait_for_ready_file(&ready, Duration::from_millis(200)).expect("read ready");
        assert_eq!(text, "pid=42\n");

        let missing = tmp.path().join("never.ready");
        assert!(wait_for_ready_file(&missing, Duration::from_millis(10)).is_err());
    }
}
