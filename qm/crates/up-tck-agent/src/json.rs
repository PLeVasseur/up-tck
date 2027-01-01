// SPDX-License-Identifier: Apache-2.0

//! Strict RFC 8259 JSON codec and streaming object frame decoder backed by
//! `serde` and `serde_json`.
//!
//! Security and determinism invariants enforced on every frame:
//! - Exact per-object byte cap (`MAX_FRAME_BYTES = 1 MiB`), separating adjacent
//!   valid frames cleanly before rejecting oversized objects.
//! - Identical container depth limit (`MAX_JSON_DEPTH = 64`) on framing, parsing,
//!   and serialization (including empty innermost containers).
//! - Strict duplicate object key rejection at every nesting level.
//! - Exact `u64` and `i64` integer preservation via `serde_json::Number` (avoiding
//!   `f64` precision collisions above `i64::MAX`, e.g. `9223372036854775808` vs
//!   `9223372036854775809`).
//! - Deterministic sorted key order (`serde_json::Map` uses `BTreeMap` by default).

use std::collections::VecDeque;
use std::fmt;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};

/// Maximum JSON container nesting depth permitted during framing, parsing, and serialization.
///
/// Depth is counted by container nesting: a scalar has depth `0`, `[]` or `{}` has
/// depth `1`, and 64 nested containers is the maximum permitted depth; 65 is rejected.
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum byte length of a single incoming JSON object frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Canonical JSON value backed by `serde_json::Value` (`BTreeMap` object ordering
/// and exact `u64`/`i64` integer storage).
pub type JsonValue = serde_json::Value;

/// Canonical deterministic JSON object map (`serde_json::Map`).
pub type JsonMap = serde_json::Map<String, JsonValue>;

/// JSON parsing or serialization error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// Unexpected end of input while parsing.
    UnexpectedEof,
    /// Syntax or structural JSON error reported by `serde_json`.
    Syntax { detail: String },
    /// Trailing non-whitespace characters after the root value.
    TrailingData { detail: String },
    /// Nesting exceeded `MAX_JSON_DEPTH`.
    DepthLimitExceeded,
    /// Duplicate key encountered in a JSON object.
    DuplicateKey { key: String },
    /// Attempted to parse or serialize a non-finite floating-point value.
    NonFiniteFloat,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of JSON input"),
            Self::Syntax { detail } => write!(f, "JSON syntax error: {detail}"),
            Self::TrailingData { detail } => write!(f, "unexpected trailing JSON data: {detail}"),
            Self::DepthLimitExceeded => {
                write!(f, "JSON nesting exceeded limit ({MAX_JSON_DEPTH})")
            }
            Self::DuplicateKey { key } => write!(f, "duplicate JSON object key '{key}'"),
            Self::NonFiniteFloat => f.write_str("non-finite JSON float is not permitted"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Verifies that `value` does not exceed `MAX_JSON_DEPTH` container levels.
fn validate_value_depth(value: &JsonValue, current_depth: usize) -> Result<(), JsonError> {
    match value {
        JsonValue::Array(items) => {
            let next_depth = current_depth + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(JsonError::DepthLimitExceeded);
            }
            for item in items {
                validate_value_depth(item, next_depth)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            let next_depth = current_depth + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(JsonError::DepthLimitExceeded);
            }
            for val in map.values() {
                validate_value_depth(val, next_depth)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Serializes `value` into a compact deterministic RFC 8259 string, enforcing the
/// same `MAX_JSON_DEPTH` container limit as [`parse_json`].
///
/// # Errors
///
/// Returns [`JsonError::DepthLimitExceeded`] when nesting exceeds `MAX_JSON_DEPTH`
/// or [`JsonError::Syntax`] if `serde_json` serialization fails.
pub fn to_json_string(value: &JsonValue) -> Result<String, JsonError> {
    validate_value_depth(value, 0)?;
    serde_json::to_string(value).map_err(|err| JsonError::Syntax {
        detail: err.to_string(),
    })
}

/// Parses a single complete RFC 8259 JSON value with `serde_json`, rejecting
/// duplicate object keys, trailing data, and nesting deeper than `MAX_JSON_DEPTH`.
///
/// # Errors
///
/// Returns [`JsonError`] on malformed JSON, trailing data, duplicate keys, or
/// excessive container nesting.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut de = serde_json::Deserializer::from_str(input);
    let mut reject: Option<JsonError> = None;
    let seed = StrictJsonValueSeed {
        depth: 0,
        reject: &mut reject,
    };

    let value = match seed.deserialize(&mut de) {
        Ok(val) => val,
        Err(err) => {
            if let Some(strict_err) = reject {
                return Err(strict_err);
            }
            if err.is_eof() {
                return Err(JsonError::UnexpectedEof);
            }
            return Err(JsonError::Syntax {
                detail: err.to_string(),
            });
        }
    };

    de.end().map_err(|err| JsonError::TrailingData {
        detail: err.to_string(),
    })?;
    Ok(value)
}

struct StrictJsonValueSeed<'a> {
    depth: usize,
    reject: &'a mut Option<JsonError>,
}

impl<'de> DeserializeSeed<'de> for StrictJsonValueSeed<'_> {
    type Value = JsonValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJsonValueSeed<'_> {
    type Value = JsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid RFC 8259 JSON value without duplicate keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(JsonValue::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(JsonValue::Number(serde_json::Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(JsonValue::Number(serde_json::Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if let Some(num) = serde_json::Number::from_f64(v) {
            Ok(JsonValue::Number(num))
        } else {
            *self.reject = Some(JsonError::NonFiniteFloat);
            Err(E::custom("non-finite JSON float"))
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(JsonValue::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(JsonValue::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(JsonValue::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(JsonValue::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            *self.reject = Some(JsonError::DepthLimitExceeded);
            return Err(A::Error::custom("JSON depth limit exceeded"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictJsonValueSeed {
            depth: next_depth,
            reject: self.reject,
        })? {
            items.push(item);
        }
        Ok(JsonValue::Array(items))
    }

    fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            *self.reject = Some(JsonError::DepthLimitExceeded);
            return Err(A::Error::custom("JSON depth limit exceeded"));
        }
        let mut map = JsonMap::new();
        while let Some(key) = map_access.next_key::<String>()? {
            if map.contains_key(&key) {
                *self.reject = Some(JsonError::DuplicateKey { key });
                return Err(A::Error::custom("duplicate JSON object key"));
            }
            let val = map_access.next_value_seed(StrictJsonValueSeed {
                depth: next_depth,
                reject: self.reject,
            })?;
            map.insert(key, val);
        }
        Ok(JsonValue::Object(map))
    }
}

/// Streaming frame decoding error for TCP JSON control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// A single incoming JSON object exceeded `MAX_FRAME_BYTES`.
    FrameTooLarge { limit: usize },
    /// Frame did not begin with a JSON object `{`.
    InvalidFrameStart { byte: u8 },
    /// Container nesting exceeded `MAX_JSON_DEPTH`.
    DepthLimitExceeded,
    /// Frame bytes were not valid UTF-8.
    InvalidUtf8,
    /// Complete brace-delimited slice was invalid JSON or had duplicate keys.
    InvalidJson(JsonError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { limit } => {
                write!(f, "JSON frame exceeded maximum length of {limit} bytes")
            }
            Self::InvalidFrameStart { byte } => {
                write!(f, "expected JSON object '{{', found byte 0x{byte:02x}")
            }
            Self::DepthLimitExceeded => {
                write!(
                    f,
                    "JSON frame container depth exceeded limit ({MAX_JSON_DEPTH})"
                )
            }
            Self::InvalidUtf8 => f.write_str("JSON frame contained invalid UTF-8"),
            Self::InvalidJson(err) => write!(f, "invalid JSON frame: {err}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Incremental decoder that extracts top-level JSON objects (`{...}`) from a
/// byte stream regardless of TCP segmentation, coalescing, or newline delimiters.
///
/// Enforces `MAX_FRAME_BYTES` per individual JSON object rather than across
/// adjacent frames, so a 1 MiB object immediately followed by `{}` decodes as
/// two valid frames without false rejection.
#[derive(Debug, Default)]
pub struct JsonFrameDecoder {
    current: Vec<u8>,
    completed: VecDeque<Result<Vec<u8>, FrameError>>,
    brace_depth: usize,
    container_depth: usize,
    in_string: bool,
    escaped: bool,
    fatal_error: Option<FrameError>,
}

impl JsonFrameDecoder {
    /// Creates an empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds received TCP bytes into the incremental object framer.
    ///
    /// Separates completed top-level objects as bytes arrive so two adjacent
    /// valid objects (e.g. a full 1 MiB object followed by `{}`) are never
    /// rejected due to combined buffer length.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::FrameTooLarge`] immediately when the in-progress
    /// single object exceeds `MAX_FRAME_BYTES` and no earlier complete frame
    /// is queued ahead of it, or repeats an already-latched fatal framing error.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FrameError> {
        if let Some(err) = &self.fatal_error {
            return Err(err.clone());
        }

        for &b in chunk {
            if self.brace_depth == 0 {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    continue;
                }
                if b != b'{' {
                    let err = FrameError::InvalidFrameStart { byte: b };
                    self.fatal_error = Some(err.clone());
                    self.completed.push_back(Err(err));
                    return Ok(());
                }
                self.current.push(b);
                self.brace_depth = 1;
                self.container_depth = 1;
                continue;
            }

            if self.current.len() >= MAX_FRAME_BYTES {
                let err = FrameError::FrameTooLarge {
                    limit: MAX_FRAME_BYTES,
                };
                self.current.clear();
                self.brace_depth = 0;
                self.container_depth = 0;
                self.in_string = false;
                self.escaped = false;
                self.fatal_error = Some(err.clone());
                if self.completed.is_empty() {
                    return Err(err);
                }
                self.completed.push_back(Err(err));
                return Ok(());
            }

            self.current.push(b);

            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }

            match b {
                b'"' => self.in_string = true,
                b'{' => {
                    self.brace_depth += 1;
                    self.container_depth += 1;
                    if self.container_depth > MAX_JSON_DEPTH {
                        let err = FrameError::DepthLimitExceeded;
                        self.current.clear();
                        self.brace_depth = 0;
                        self.container_depth = 0;
                        self.fatal_error = Some(err.clone());
                        self.completed.push_back(Err(err));
                        return Ok(());
                    }
                }
                b'[' => {
                    self.container_depth += 1;
                    if self.container_depth > MAX_JSON_DEPTH {
                        let err = FrameError::DepthLimitExceeded;
                        self.current.clear();
                        self.brace_depth = 0;
                        self.container_depth = 0;
                        self.fatal_error = Some(err.clone());
                        self.completed.push_back(Err(err));
                        return Ok(());
                    }
                }
                b']' => {
                    if self.container_depth > self.brace_depth {
                        self.container_depth -= 1;
                    }
                }
                b'}' => {
                    self.brace_depth -= 1;
                    self.container_depth = self.container_depth.saturating_sub(1);
                    if self.brace_depth == 0 {
                        let frame_bytes = std::mem::take(&mut self.current);
                        self.container_depth = 0;
                        self.in_string = false;
                        self.escaped = false;
                        self.completed.push_back(Ok(frame_bytes));
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Returns `true` if unclosed frame bytes or undecoded frames remain buffered.
    #[must_use]
    pub fn has_pending_bytes(&self) -> bool {
        !self.current.is_empty() || !self.completed.is_empty()
    }

    /// Extracts and strictly parses the next complete top-level JSON object frame.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] on invalid start byte, oversized frame, depth overflow,
    /// invalid UTF-8, duplicate object keys, or invalid JSON syntax.
    pub fn next_frame(&mut self) -> Result<Option<JsonValue>, FrameError> {
        let Some(next) = self.completed.pop_front() else {
            return Ok(None);
        };
        let frame_bytes = next?;
        let text = std::str::from_utf8(&frame_bytes).map_err(|_| FrameError::InvalidUtf8)?;
        let value = parse_json(text).map_err(FrameError::InvalidJson)?;
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_escaped_strings_and_nested_objects() {
        let raw = r#"{"action":"send","data":{"msg":"line1\n\"quoted\"\\path\u0020ok","num":-42,"flag":true,"empty":null,"arr":[1,2.5,"a"]},"test_id":"t-1"}"#;
        let parsed = parse_json(raw).expect("valid JSON should parse");
        let emitted = to_json_string(&parsed).expect("emit should succeed");
        let reparsed = parse_json(&emitted).expect("reparse should succeed");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn preserves_exact_u64_values_above_i64_max_without_f64_collision() {
        let raw_a = r#"{"id":9223372036854775808}"#;
        let raw_b = r#"{"id":9223372036854775809}"#;
        let val_a = parse_json(raw_a).expect("parse u64 a");
        let val_b = parse_json(raw_b).expect("parse u64 b");
        assert_ne!(val_a, val_b);
        assert_eq!(
            val_a.get("id").and_then(JsonValue::as_u64),
            Some(9_223_372_036_854_775_808_u64)
        );
        assert_eq!(
            val_b.get("id").and_then(JsonValue::as_u64),
            Some(9_223_372_036_854_775_809_u64)
        );
        assert_eq!(to_json_string(&val_a).expect("emit a"), raw_a);
        assert_eq!(to_json_string(&val_b).expect("emit b"), raw_b);
    }

    #[test]
    fn rejects_duplicate_keys_at_top_level_and_nested_levels() {
        let dup_top = r#"{"action":"send","action":"bogus","test_id":"1"}"#;
        assert_eq!(
            parse_json(dup_top),
            Err(JsonError::DuplicateKey {
                key: "action".to_owned(),
            })
        );

        let dup_nested = r#"{"action":"registerlistener","data":{"ue_id":1,"ue_id":2}}"#;
        assert_eq!(
            parse_json(dup_nested),
            Err(JsonError::DuplicateKey {
                key: "ue_id".to_owned(),
            })
        );
    }

    #[test]
    fn parser_and_writer_enforce_matching_64_level_depth_limit() {
        fn nested_empty_arrays(levels: usize) -> JsonValue {
            let mut val = JsonValue::Array(Vec::new());
            for _ in 1..levels {
                val = JsonValue::Array(vec![val]);
            }
            val
        }

        let depth_64 = nested_empty_arrays(MAX_JSON_DEPTH);
        let emitted_64 = to_json_string(&depth_64).expect("depth 64 must serialize");
        let parsed_64 = parse_json(&emitted_64).expect("depth 64 must parse");
        assert_eq!(parsed_64, depth_64);

        let depth_65 = nested_empty_arrays(MAX_JSON_DEPTH + 1);
        assert_eq!(
            to_json_string(&depth_65),
            Err(JsonError::DepthLimitExceeded)
        );
        let raw_65 = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(parse_json(&raw_65), Err(JsonError::DepthLimitExceeded));
    }

    #[test]
    fn decoder_handles_one_byte_splits_and_coalesced_frames() {
        let stream =
            b"{\"action\":\"a\",\"text\":\"brace } \\\"inside\\\"\"}{\"action\":\"b\"}\n  {\"action\":\"c\"}\n";
        let mut decoder = JsonFrameDecoder::new();
        let mut frames = Vec::new();
        for byte in stream {
            decoder.push(&[*byte]).expect("push should succeed");
            while let Some(frame) = decoder.next_frame().expect("decode should succeed") {
                frames.push(frame);
            }
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(
            frames[0].get("action").and_then(JsonValue::as_str),
            Some("a")
        );
        assert_eq!(
            frames[0].get("text").and_then(JsonValue::as_str),
            Some("brace } \"inside\"")
        );
        assert_eq!(
            frames[1].get("action").and_then(JsonValue::as_str),
            Some("b")
        );
        assert_eq!(
            frames[2].get("action").and_then(JsonValue::as_str),
            Some("c")
        );
        assert!(!decoder.has_pending_bytes());
    }

    #[test]
    fn decoder_separates_exact_1mib_object_followed_immediately_by_second_object() {
        // AST-09 regression: 1,048,575 bytes pending + "}{}" MUST yield both valid frames!
        let prefix = b"{\"k\":\"";
        let suffix = b"\"}";
        let filler_len = MAX_FRAME_BYTES - prefix.len() - suffix.len();
        let mut frame_one = Vec::with_capacity(MAX_FRAME_BYTES);
        frame_one.extend_from_slice(prefix);
        frame_one.resize(prefix.len() + filler_len, b'a');
        frame_one.extend_from_slice(suffix);
        assert_eq!(frame_one.len(), MAX_FRAME_BYTES);

        let mut decoder = JsonFrameDecoder::new();
        decoder
            .push(&frame_one[..MAX_FRAME_BYTES - 1])
            .expect("push 1,048,575 pending bytes");
        assert!(decoder.next_frame().expect("incomplete").is_none());

        decoder
            .push(b"}{}")
            .expect("closing 1 MiB frame plus second frame must succeed");
        let first = decoder
            .next_frame()
            .expect("decode first frame")
            .expect("first 1 MiB frame present");
        let second = decoder
            .next_frame()
            .expect("decode second frame")
            .expect("second {} frame present");
        assert_eq!(
            first.get("k").and_then(JsonValue::as_str).map(str::len),
            Some(filler_len)
        );
        assert_eq!(second, JsonValue::Object(JsonMap::new()));
        assert!(decoder.next_frame().expect("drained").is_none());
        assert!(!decoder.has_pending_bytes());

        // Single object exceeding 1 MiB by 1 byte must still fail closed.
        let mut oversized = Vec::with_capacity(MAX_FRAME_BYTES + 1);
        oversized.extend_from_slice(prefix);
        oversized.resize(prefix.len() + filler_len + 1, b'a');
        oversized.extend_from_slice(suffix);
        assert_eq!(oversized.len(), MAX_FRAME_BYTES + 1);

        let mut bad_decoder = JsonFrameDecoder::new();
        let err = bad_decoder
            .push(&oversized)
            .expect_err("1 MiB + 1 byte object must fail closed");
        assert_eq!(
            err,
            FrameError::FrameTooLarge {
                limit: MAX_FRAME_BYTES,
            }
        );
    }

    #[test]
    fn decoder_rejects_non_object_start() {
        let mut decoder = JsonFrameDecoder::new();
        decoder.push(b"  [1, 2]").expect("push within limit");
        let err = decoder
            .next_frame()
            .expect_err("non-object frame start must fail");
        assert_eq!(err, FrameError::InvalidFrameStart { byte: b'[' });
    }
}
