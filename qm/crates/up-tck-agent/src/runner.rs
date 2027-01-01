// SPDX-License-Identifier: Apache-2.0

//! Bounded synchronous TCP control loop for `up-tck-agent`.
//!
//! Current scope: emits the `initialize` handshake and synchronous request/reply
//! envelopes only. Unsolicited asynchronous `onreceive` push notifications from
//! live transport listeners are explicitly `UNIMPLEMENTED` until Wave 1-2
//! transport backends are wired into `up-tck`.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::json::{FrameError, JsonError, JsonFrameDecoder, JsonValue, to_json_string};
use crate::protocol::{AgentSession, Status, TransportBackend, UCode};

/// Default TCP connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TCP read/write timeout for bounded waits.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Socket I/O timeout configuration for an agent TCP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunConfig {
    /// Connect timeout when opening a TCP connection to the Test Manager.
    pub connect_timeout: Duration,
    /// Optional socket read timeout.
    pub read_timeout: Option<Duration>,
    /// Optional socket write timeout.
    pub write_timeout: Option<Duration>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: Some(DEFAULT_IO_TIMEOUT),
            write_timeout: Some(DEFAULT_IO_TIMEOUT),
        }
    }
}

/// Summary counters returned when a TCP session terminates cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStats {
    /// Number of decoded manager requests processed.
    pub requests_handled: u64,
}

/// Fail-closed TCP runner error.
#[derive(Debug)]
pub enum RunnerError {
    /// Underlying socket I/O failure.
    Io(io::Error),
    /// Incoming framing or JSON decode error.
    Frame(FrameError),
    /// Outgoing JSON serialization error.
    Serialize(JsonError),
    /// Peer closed TCP mid-frame leaving unclosed JSON bytes.
    TruncatedFrameAtEof,
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "TCP I/O error: {err}"),
            Self::Frame(err) => write!(f, "incoming JSON frame error: {err}"),
            Self::Serialize(err) => write!(f, "outgoing JSON serialization error: {err}"),
            Self::TruncatedFrameAtEof => {
                f.write_str("peer closed TCP connection with truncated JSON frame")
            }
        }
    }
}

impl std::error::Error for RunnerError {}

impl From<io::Error> for RunnerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<FrameError> for RunnerError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl From<JsonError> for RunnerError {
    fn from(value: JsonError) -> Self {
        Self::Serialize(value)
    }
}

fn write_json_line(stream: &mut TcpStream, value: &JsonValue) -> Result<(), RunnerError> {
    let mut encoded = to_json_string(value)?;
    encoded.push('\n');
    stream.write_all(encoded.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// Connects to `manager` and executes the TCK control loop until the manager closes
/// the socket or a fail-closed protocol/I/O error occurs.
///
/// # Errors
///
/// Returns [`RunnerError`] on connect failure, socket I/O error, framing error,
/// or truncated EOF.
pub fn connect_and_run<B: TransportBackend>(
    manager: SocketAddr,
    session: &mut AgentSession<B>,
    config: RunConfig,
) -> Result<SessionStats, RunnerError> {
    let stream = TcpStream::connect_timeout(&manager, config.connect_timeout)?;
    run_tcp_session(stream, session, config)
}

/// Runs the TCK control loop over an established `TcpStream`.
///
/// # Errors
///
/// Returns [`RunnerError`] on socket I/O error, framing error, duplicate keys,
/// serialization failure, or truncated EOF.
pub fn run_tcp_session<B: TransportBackend>(
    mut stream: TcpStream,
    session: &mut AgentSession<B>,
    config: RunConfig,
) -> Result<SessionStats, RunnerError> {
    stream.set_read_timeout(config.read_timeout)?;
    stream.set_write_timeout(config.write_timeout)?;
    let _ = stream.set_nodelay(true);

    let init_msg = session.initialize_message();
    write_json_line(&mut stream, &init_msg)?;

    let mut decoder = JsonFrameDecoder::new();
    let mut buf = [0u8; 4096];
    let mut requests_handled: u64 = 0;

    loop {
        let read_n = stream.read(&mut buf)?;
        if read_n == 0 {
            if decoder.has_pending_bytes() {
                return Err(RunnerError::TruncatedFrameAtEof);
            }
            return Ok(SessionStats { requests_handled });
        }

        if let Err(err) = decoder.push(&buf[..read_n]) {
            let status = Status::error(UCode::InvalidArgument, err.to_string());
            let resp = session.build_response("", "", &status);
            let _ = write_json_line(&mut stream, &resp);
            return Err(RunnerError::Frame(err));
        }

        loop {
            match decoder.next_frame() {
                Ok(Some(frame)) => {
                    let response = session.handle_message(&frame);
                    write_json_line(&mut stream, &response)?;
                    requests_handled = requests_handled.saturating_add(1);
                }
                Ok(None) => break,
                Err(err) => {
                    let status = Status::error(UCode::InvalidArgument, err.to_string());
                    let resp = session.build_response("", "", &status);
                    let _ = write_json_line(&mut stream, &resp);
                    return Err(RunnerError::Frame(err));
                }
            }
        }
    }
}
