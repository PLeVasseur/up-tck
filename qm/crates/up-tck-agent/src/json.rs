// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency RFC 8259 JSON parser, deterministic emitter, and streaming
//! object frame decoder for split and coalesced TCP reads.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum JSON container nesting depth permitted during decode and framing.
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum buffered byte length of a single incoming JSON object frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// JSON value AST with deterministic object key ordering (`BTreeMap`).
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact signed 64-bit integer.
    Integer(i64),
    /// Finite IEEE-754 floating-point number.
    Float(f64),
    /// UTF-8 JSON string.
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Deterministic JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Builds an empty JSON object.
    #[must_use]
    pub fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    /// Returns this value as a string slice if it is `JsonValue::String`.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns this value as an `i64` if it is `JsonValue::Integer`.
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns this value as an object map if it is `JsonValue::Object`.
    #[must_use]
    pub const fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Looks up a field on a `JsonValue::Object`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object().and_then(|map| map.get(key))
    }

    /// Serializes this JSON value into a compact deterministic RFC 8259 string.
    pub fn to_json_string(&self) -> Result<String, JsonError> {
        let mut out = String::new();
        self.write_json(&mut out, 0)?;
        Ok(out)
    }

    fn write_json(&self, out: &mut String, depth: usize) -> Result<(), JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Integer(v) => {
                use fmt::Write as _;
                let _ = write!(out, "{v}");
            }
            Self::Float(v) => {
                if !v.is_finite() {
                    return Err(JsonError::NonFiniteFloat);
                }
                use fmt::Write as _;
                let _ = write!(out, "{v}");
            }
            Self::String(s) => write_escaped_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_json(out, depth + 1)?;
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_escaped_string(k, out);
                    out.push(':');
                    v.write_json(out, depth + 1)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

fn write_escaped_string(raw: &str, out: &mut String) {
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// JSON parsing or serialization error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    /// Unexpected end of input while parsing.
    UnexpectedEof,
    /// Unexpected token or byte at offset.
    UnexpectedChar { offset: usize, detail: String },
    /// Trailing non-whitespace characters after root value.
    TrailingData { offset: usize },
    /// Nesting exceeded `MAX_JSON_DEPTH`.
    DepthLimitExceeded,
    /// Invalid string escape or Unicode surrogate pair.
    InvalidEscape { offset: usize },
    /// Invalid number literal.
    InvalidNumber { offset: usize },
    /// Attempted to serialize NaN or Infinity.
    NonFiniteFloat,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of JSON input"),
            Self::UnexpectedChar { offset, detail } => {
                write!(f, "JSON syntax error at byte {offset}: {detail}")
            }
            Self::TrailingData { offset } => {
                write!(f, "unexpected trailing JSON data at byte {offset}")
            }
            Self::DepthLimitExceeded => {
                write!(f, "JSON nesting exceeded limit ({MAX_JSON_DEPTH})")
            }
            Self::InvalidEscape { offset } => {
                write!(f, "invalid JSON escape sequence at byte {offset}")
            }
            Self::InvalidNumber { offset } => {
                write!(f, "invalid JSON number literal at byte {offset}")
            }
            Self::NonFiniteFloat => f.write_str("cannot serialize non-finite JSON float"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Parses a single complete RFC 8259 JSON value.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut parser = Parser::new(input);
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(JsonError::TrailingData { offset: parser.pos });
    }
    Ok(value)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), JsonError> {
        let end = self.pos + expected.len();
        if self.bytes.get(self.pos..end) == Some(expected) {
            self.pos = end;
            Ok(())
        } else {
            Err(JsonError::UnexpectedChar {
                offset: self.pos,
                detail: format!("expected '{}'", String::from_utf8_lossy(expected)),
            })
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(JsonError::UnexpectedChar {
                offset: self.pos,
                detail: format!("unexpected byte 0x{other:02x}"),
            }),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(_) => {
                    return Err(JsonError::UnexpectedChar {
                        offset: self.pos,
                        detail: "expected ',' or ']' in array".to_owned(),
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedChar {
                    offset: self.pos,
                    detail: "expected string key in object".to_owned(),
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::UnexpectedChar {
                    offset: self.pos,
                    detail: "expected ':' after object key".to_owned(),
                });
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(_) => {
                    return Err(JsonError::UnexpectedChar {
                        offset: self.pos,
                        detail: "expected ',' or '}' in object".to_owned(),
                    });
                }
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                let esc_start = self.pos;
                self.pos += 1;
                let esc = self.peek().ok_or(JsonError::UnexpectedEof)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex_u16(esc_start)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(JsonError::InvalidEscape { offset: esc_start });
                            }
                            self.pos += 2;
                            let low = self.parse_hex_u16(esc_start)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::InvalidEscape { offset: esc_start });
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined)
                                .ok_or(JsonError::InvalidEscape { offset: esc_start })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonError::InvalidEscape { offset: esc_start });
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or(JsonError::InvalidEscape { offset: esc_start })?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::InvalidEscape { offset: esc_start }),
                }
            } else if b < 0x20 {
                return Err(JsonError::UnexpectedChar {
                    offset: self.pos,
                    detail: "unescaped control character in string".to_owned(),
                });
            } else {
                let rest = &self.src[self.pos..];
                let ch = rest.chars().next().ok_or(JsonError::UnexpectedEof)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_hex_u16(&mut self, err_offset: usize) -> Result<u16, JsonError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .ok_or(JsonError::InvalidEscape { offset: err_offset })?;
        if !slice.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(JsonError::InvalidEscape { offset: err_offset });
        }
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| JsonError::InvalidEscape { offset: err_offset })?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber { offset: start }),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { offset: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber { offset: start });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.src[start..self.pos];
        if !is_float && let Ok(v) = token.parse::<i64>() {
            return Ok(JsonValue::Integer(v));
        }
        let v: f64 = token
            .parse()
            .map_err(|_| JsonError::InvalidNumber { offset: start })?;
        if !v.is_finite() {
            return Err(JsonError::InvalidNumber { offset: start });
        }
        Ok(JsonValue::Float(v))
    }
}

/// Streaming frame decoding error for TCP JSON control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Incoming buffered frame exceeded `MAX_FRAME_BYTES`.
    FrameTooLarge { limit: usize },
    /// Frame did not begin with a JSON object `{`.
    InvalidFrameStart { byte: u8 },
    /// Brace nesting exceeded `MAX_JSON_DEPTH`.
    DepthLimitExceeded,
    /// Frame bytes were not valid UTF-8.
    InvalidUtf8,
    /// Complete brace-delimited slice was invalid JSON.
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
                    "JSON frame brace depth exceeded limit ({MAX_JSON_DEPTH})"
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
#[derive(Debug, Default)]
pub struct JsonFrameDecoder {
    buf: Vec<u8>,
    scan_pos: usize,
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl JsonFrameDecoder {
    /// Creates an empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received TCP bytes to the internal bounded buffer.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FrameError> {
        if self.buf.len().saturating_add(chunk.len()) > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge {
                limit: MAX_FRAME_BYTES,
            });
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns `true` if non-whitespace unclosed frame bytes remain in the buffer.
    #[must_use]
    pub fn has_pending_bytes(&self) -> bool {
        self.buf
            .iter()
            .any(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    }

    /// Extracts the next complete top-level JSON object frame if available.
    pub fn next_frame(&mut self) -> Result<Option<JsonValue>, FrameError> {
        if self.depth == 0 {
            let leading_ws = self
                .buf
                .iter()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
            if leading_ws > 0 {
                self.buf.drain(..leading_ws);
                self.scan_pos = 0;
            }
            let Some(&first) = self.buf.first() else {
                return Ok(None);
            };
            if first != b'{' {
                return Err(FrameError::InvalidFrameStart { byte: first });
            }
        }

        while self.scan_pos < self.buf.len() {
            let b = self.buf[self.scan_pos];
            self.scan_pos += 1;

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
                    self.depth += 1;
                    if self.depth > MAX_JSON_DEPTH {
                        return Err(FrameError::DepthLimitExceeded);
                    }
                }
                b'}' => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        let frame_len = self.scan_pos;
                        let frame_bytes: Vec<u8> = self.buf.drain(..frame_len).collect();
                        self.scan_pos = 0;
                        self.in_string = false;
                        self.escaped = false;

                        let text = std::str::from_utf8(&frame_bytes)
                            .map_err(|_| FrameError::InvalidUtf8)?;
                        let value = parse_json(text).map_err(FrameError::InvalidJson)?;
                        return Ok(Some(value));
                    }
                }
                _ => {}
            }
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_escaped_strings_and_nested_objects() {
        let raw = r#"{"action":"send","data":{"msg":"line1\n\"quoted\"\\path\u0020ok","num":-42,"flag":true,"empty":null,"arr":[1,2.5,"a"]},"test_id":"t-1"}"#;
        let parsed = parse_json(raw).expect("valid JSON should parse");
        let emitted = parsed.to_json_string().expect("emit should succeed");
        let reparsed = parse_json(&emitted).expect("reparse should succeed");
        assert_eq!(parsed, reparsed);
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
    fn decoder_rejects_non_object_start() {
        let mut decoder = JsonFrameDecoder::new();
        decoder.push(b"  [1, 2]").expect("push within limit");
        let err = decoder
            .next_frame()
            .expect_err("non-object frame start must fail");
        assert_eq!(err, FrameError::InvalidFrameStart { byte: b'[' });
    }
}
