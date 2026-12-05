//! A minimal HTTP/1.1 framing for prover requests: one request and one response per
//! connection, `Content-Length` bodies, and every length checked before allocation.
//!
//! Routes:
//!
//! - `POST /prove`, body a postcard `AppendWitness`. Responses: 200 with a postcard
//!   `AppendProof`; 409 when the worker is already proving; 422 when the guest rejects the
//!   witness (deterministic, so retrying elsewhere is pointless); 400 for a malformed request;
//!   500 when the prover failed.
//! - `GET /health`: 200 `ok`.
//!
//! The monitoring port ([`crate::worker::serve_monitoring`]), plaintext and without witnesses:
//! `GET /healthz` 200 while the process runs; `GET /readyz` 200 once the proving key is loaded
//! and checked, 503 before; `GET /metrics` the Prometheus text format.

use std::io::{Read, Write};

use crate::{BODY_BYTES_MAX, HEAD_BYTES_MAX};

pub const STATUS_OK: u16 = 200;
pub const STATUS_MALFORMED: u16 = 400;
pub const STATUS_NOT_FOUND: u16 = 404;
pub const STATUS_BUSY: u16 = 409;
pub const STATUS_REJECTED: u16 = 422;
pub const STATUS_FAILED: u16 = 500;
pub const STATUS_UNAVAILABLE: u16 = 503;

/// A parsed request or response: the first line and the body.
#[derive(Debug)]
pub struct Message {
    pub first_line: String,
    pub body: Vec<u8>,
}

/// Reads one message: a head of at most `HEAD_BYTES_MAX` bytes ending in a blank line, then
/// exactly `Content-Length` body bytes, at most `BODY_BYTES_MAX`.
pub fn read_message(stream: &mut impl Read) -> Result<Message, String> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= HEAD_BYTES_MAX {
            return Err("message head too large".into());
        }
        let count = stream.read(&mut byte).map_err(|e| format!("read: {e}"))?;
        if count == 0 {
            return Err("connection closed before the head ended".into());
        }
        head.push(byte[0]);
    }
    assert!(head.len() <= HEAD_BYTES_MAX);
    let head = std::str::from_utf8(&head).map_err(|_| "message head is not UTF-8")?;
    let mut lines = head.split("\r\n");
    let first_line = lines.next().unwrap_or_default().to_string();
    let mut length = 0usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value
                .trim()
                .parse()
                .map_err(|_| "Content-Length is not a number")?;
        }
    }
    if length > BODY_BYTES_MAX {
        return Err(format!("body of {length} bytes exceeds {BODY_BYTES_MAX}"));
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("read body: {e}"))?;
    assert_eq!(body.len(), length);
    Ok(Message { first_line, body })
}

/// Writes a request with a body.
pub fn write_request(
    stream: &mut impl Write,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<()> {
    assert!(body.len() <= BODY_BYTES_MAX);
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: arbor-prover\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// Writes a response with a body.
pub fn write_response(stream: &mut impl Write, status: u16, body: &[u8]) -> std::io::Result<()> {
    write_response_typed(stream, status, None, body)
}

/// Writes a response with a body and, if given, its `Content-Type`.
pub fn write_response_typed(
    stream: &mut impl Write,
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    assert!(body.len() <= BODY_BYTES_MAX);
    let content_type = content_type.map_or(String::new(), |t| format!("Content-Type: {t}\r\n"));
    let head = format!(
        "HTTP/1.1 {status} {}\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// The status code of a response's first line.
pub fn status_of(message: &Message) -> Result<u16, String> {
    let mut parts = message.first_line.split(' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(format!("not an HTTP response: {:?}", message.first_line));
    }
    parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("bad status line: {:?}", message.first_line))
}

fn reason(status: u16) -> &'static str {
    match status {
        STATUS_OK => "OK",
        STATUS_MALFORMED => "Bad Request",
        STATUS_NOT_FOUND => "Not Found",
        STATUS_BUSY => "Conflict",
        STATUS_REJECTED => "Unprocessable Entity",
        STATUS_UNAVAILABLE => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_bounds_lengths() {
        let mut bytes = Vec::new();
        write_request(&mut bytes, "POST", "/prove", b"hello").unwrap();
        let message = read_message(&mut bytes.as_slice()).unwrap();
        assert_eq!(message.first_line, "POST /prove HTTP/1.1");
        assert_eq!(message.body, b"hello");

        // A claimed body above the limit is refused before allocation.
        let huge = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            BODY_BYTES_MAX + 1
        );
        assert!(read_message(&mut huge.as_bytes()).is_err());
        // A body shorter than claimed is an error, not a truncated message.
        let short = b"POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nhello";
        assert!(read_message(&mut short.as_slice()).is_err());
        // A head that never ends is cut off at the limit.
        let endless = vec![b'a'; HEAD_BYTES_MAX + 10];
        assert!(read_message(&mut endless.as_slice()).is_err());

        let mut response = Vec::new();
        write_response(&mut response, STATUS_BUSY, b"").unwrap();
        let message = read_message(&mut response.as_slice()).unwrap();
        assert_eq!(status_of(&message), Ok(STATUS_BUSY));
    }
}
