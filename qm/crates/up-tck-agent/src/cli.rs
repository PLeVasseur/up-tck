// SPDX-License-Identifier: Apache-2.0

//! Strict fail-closed command-line argument parsing for `up-tck-agent`.
//!
//! Legacy `socket` transport is intentionally rejected (no silent fallback)
//! because it is outside the locked 2x2x2 transport architecture (`iceoryx2`,
//! `lola`, `zenoh`, `mqtt5`).

use std::fmt;
use std::net::SocketAddr;

/// Default Test Manager endpoint (`127.0.0.5:33333`, matching upstream Behave).
pub const DEFAULT_MANAGER_ADDR: &str = "127.0.0.5:33333";

/// Maximum accepted `--sdkname` byte length.
const MAX_SDK_NAME_LEN: usize = 128;

/// Explicitly supported transport identifiers for the 2x2x2 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// Safety SHM transport backed by `iceoryx2`.
    Iceoryx2,
    /// Safety SHM transport backed by Eclipse S-CORE `LoLa`.
    Lola,
    /// QM network transport backed by Zenoh.
    Zenoh,
    /// QM network transport backed by MQTT 5.
    Mqtt5,
}

impl TransportKind {
    /// Strictly parses a transport name. Unknown names (including legacy `socket`)
    /// are rejected fail-closed rather than silently defaulted.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::UnknownTransport`] when `raw` is not one of the four
    /// supported 2x2x2 transports.
    pub fn parse(raw: &str) -> Result<Self, CliError> {
        match raw {
            "iceoryx2" => Ok(Self::Iceoryx2),
            "lola" => Ok(Self::Lola),
            "zenoh" => Ok(Self::Zenoh),
            "mqtt5" => Ok(Self::Mqtt5),
            other => Err(CliError::UnknownTransport(other.to_owned())),
        }
    }

    /// Canonical lowercase name of this transport.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Iceoryx2 => "iceoryx2",
            Self::Lola => "lola",
            Self::Zenoh => "zenoh",
            Self::Mqtt5 => "mqtt5",
        }
    }
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated runtime configuration for `up-tck-agent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    /// Selected transport identifier.
    pub transport: TransportKind,
    /// Agent SDK name advertised in `initialize.data.SDK_name` (e.g. `rust_1`).
    pub sdk_name: String,
    /// Test Manager TCP socket address.
    pub manager: SocketAddr,
}

/// Fail-closed CLI parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// Caller requested `--help` / `-h`.
    HelpRequested,
    /// A required flag was omitted.
    MissingRequiredFlag(&'static str),
    /// A flag expected a following value that was missing.
    MissingFlagValue(String),
    /// An unrecognized flag or positional argument was supplied.
    UnknownArgument(String),
    /// A flag was supplied more than once.
    DuplicateFlag(&'static str),
    /// `--transport` did not match an explicit supported transport.
    UnknownTransport(String),
    /// `--sdkname` was empty, too long, or contained invalid characters.
    InvalidSdkName(String),
    /// `--manager` was not a valid `ip:port` socket address.
    InvalidManagerAddr(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HelpRequested => f.write_str(usage_text()),
            Self::MissingRequiredFlag(flag) => write!(f, "missing required argument: {flag}"),
            Self::MissingFlagValue(flag) => write!(f, "missing value for argument: {flag}"),
            Self::UnknownArgument(arg) => write!(f, "unknown argument: {arg}"),
            Self::DuplicateFlag(flag) => write!(f, "duplicate argument: {flag}"),
            Self::UnknownTransport(name) => write!(
                f,
                "unknown or unimplemented transport '{name}' (expected one of: iceoryx2, lola, zenoh, mqtt5; legacy socket transport and silent fallback are disabled)"
            ),
            Self::InvalidSdkName(name) => write!(
                f,
                "invalid --sdkname '{name}' (must be 1..={MAX_SDK_NAME_LEN} ASCII alphanumeric, '_' or '-' characters)"
            ),
            Self::InvalidManagerAddr(addr) => {
                write!(f, "invalid --manager socket address '{addr}'")
            }
        }
    }
}

impl std::error::Error for CliError {}

/// Usage summary printed for `--help`.
#[must_use]
pub const fn usage_text() -> &'static str {
    "Usage: up-tck-agent --transport <iceoryx2|lola|zenoh|mqtt5> --sdkname <name> [--manager <addr:port>]\n\
     \n\
     Options:\n\
       --transport <name>    Required transport backend (iceoryx2, lola, zenoh, mqtt5; legacy socket rejected)\n\
       --sdkname <name>      Required SDK instance name sent in initialize (e.g. rust_1)\n\
       --manager <addr:port> Test Manager address (default: 127.0.0.5:33333)\n\
       -h, --help            Print this usage message"
}

fn validate_sdk_name(raw: &str) -> Result<String, CliError> {
    if raw.is_empty()
        || raw.len() > MAX_SDK_NAME_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CliError::InvalidSdkName(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

fn next_flag_value<I>(
    flag_name: &str,
    inline: Option<String>,
    iter: &mut I,
) -> Result<String, CliError>
where
    I: Iterator<Item = String>,
{
    match inline {
        Some(v) => Ok(v),
        None => iter
            .next()
            .ok_or_else(|| CliError::MissingFlagValue(flag_name.to_owned())),
    }
}

/// Parses command-line arguments (excluding `argv[0]`) strictly without silent defaults
/// for `--transport` or `--sdkname`.
///
/// # Errors
///
/// Returns [`CliError`] if help is requested, any required flag is missing, a flag is
/// repeated or unrecognized, or `--transport`/`--sdkname`/`--manager` fails validation.
pub fn parse_args<I, S>(args: I) -> Result<CliConfig, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into);
    let mut transport: Option<TransportKind> = None;
    let mut sdk_name: Option<String> = None;
    let mut manager: Option<SocketAddr> = None;

    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            return Err(CliError::HelpRequested);
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v.to_owned())),
            None => (arg.as_str(), None),
        };

        match flag {
            "--transport" => {
                if transport.is_some() {
                    return Err(CliError::DuplicateFlag("--transport"));
                }
                let val = next_flag_value("--transport", inline_val, &mut iter)?;
                transport = Some(TransportKind::parse(&val)?);
            }
            "--sdkname" => {
                if sdk_name.is_some() {
                    return Err(CliError::DuplicateFlag("--sdkname"));
                }
                let val = next_flag_value("--sdkname", inline_val, &mut iter)?;
                sdk_name = Some(validate_sdk_name(&val)?);
            }
            "--manager" => {
                if manager.is_some() {
                    return Err(CliError::DuplicateFlag("--manager"));
                }
                let val = next_flag_value("--manager", inline_val, &mut iter)?;
                let parsed: SocketAddr =
                    val.parse().map_err(|_| CliError::InvalidManagerAddr(val))?;
                manager = Some(parsed);
            }
            _ => return Err(CliError::UnknownArgument(arg)),
        }
    }

    let transport = transport.ok_or(CliError::MissingRequiredFlag("--transport"))?;
    let sdk_name = sdk_name.ok_or(CliError::MissingRequiredFlag("--sdkname"))?;
    let manager = match manager {
        Some(addr) => addr,
        None => DEFAULT_MANAGER_ADDR
            .parse()
            .map_err(|_| CliError::InvalidManagerAddr(DEFAULT_MANAGER_ADDR.to_owned()))?,
    };

    Ok(CliConfig {
        transport,
        sdk_name,
        manager,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_to_33333_not_12345() {
        let cfg = parse_args(["--transport", "zenoh", "--sdkname", "rust_1"])
            .expect("valid CLI args should parse");
        assert_eq!(cfg.transport, TransportKind::Zenoh);
        assert_eq!(cfg.sdk_name, "rust_1");
        assert_eq!(cfg.manager.to_string(), "127.0.0.5:33333");
        assert_ne!(cfg.manager.port(), 12345);
    }

    #[test]
    fn parses_equals_syntax_and_custom_manager() {
        let cfg = parse_args([
            "--transport=iceoryx2",
            "--sdkname=rust_2",
            "--manager=127.0.0.1:41000",
        ])
        .expect("inline equals syntax should parse");
        assert_eq!(cfg.transport, TransportKind::Iceoryx2);
        assert_eq!(cfg.sdk_name, "rust_2");
        assert_eq!(cfg.manager.to_string(), "127.0.0.1:41000");
    }

    #[test]
    fn rejects_unknown_and_legacy_socket_transports() {
        for bad in ["socket", "bogus", "", "ZENOH", "vsomeip"] {
            let err = parse_args(["--transport", bad, "--sdkname", "rust_1"])
                .expect_err("unknown transport must fail closed");
            assert_eq!(err, CliError::UnknownTransport(bad.to_owned()));
        }
    }

    #[test]
    fn rejects_missing_sdkname_or_unknown_flag() {
        let missing = parse_args(["--transport", "mqtt5"]).expect_err("missing sdkname must fail");
        assert_eq!(missing, CliError::MissingRequiredFlag("--sdkname"));

        let unknown = parse_args(["--transport", "lola", "--sdkname", "rust_1", "--silent"])
            .expect_err("unknown flag must fail");
        assert_eq!(unknown, CliError::UnknownArgument("--silent".to_owned()));
    }
}
