//! SSE (`text/event-stream`) and RFC 6455 WebSocket (`ws://` & `wss://`) stream clients
//! supporting both plain TCP and verified TLS (`https://` / `wss://`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::ops::ControlFlow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::ssl::SslStream;

use super::client::{ParsedUrl, read_response_body, read_response_head};
use super::tls::connect_tls;
use crate::error::{CliError, Result};

enum StreamTransport {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl Read for StreamTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for StreamTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn connect_transport(parsed: &ParsedUrl) -> Result<Option<StreamTransport>> {
    let tcp = match TcpStream::connect(parsed.connect_addr()) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;

    if matches!(parsed.scheme.as_str(), "https" | "wss") {
        let tls = connect_tls(parsed, tcp)?;
        Ok(Some(StreamTransport::Tls(Box::new(tls))))
    } else {
        Ok(Some(StreamTransport::Plain(tcp)))
    }
}

/// Streams SSE events (`event:` + `data:`) from `url` over HTTP or HTTPS, handling both plain
/// and chunked HTTP/1.1 responses. Returns `Ok(true)` if the stream connected with HTTP 2xx and
/// delivered events, or `Ok(false)` if the server returned 404/405/406/501 or could not connect.
pub fn stream_sse<F>(url: &str, mut on_event: F) -> Result<bool>
where
    F: FnMut(&str, &str) -> Result<ControlFlow<()>>,
{
    let parsed = ParsedUrl::parse(url)?;
    if parsed.scheme == "ws" || parsed.scheme == "wss" {
        return stream_ws(url, |text| on_event("message", text));
    }

    let Some(stream) = connect_transport(&parsed)? else {
        return Ok(false);
    };
    stream_sse_over_io(&parsed, stream, on_event)
}

/// Streams SSE events over an already-established `Read + Write` transport (plain or TLS).
pub fn stream_sse_over_io<RW, F>(parsed: &ParsedUrl, mut stream: RW, mut on_event: F) -> Result<bool>
where
    RW: Read + Write,
    F: FnMut(&str, &str) -> Result<ControlFlow<()>>,
{

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nUser-Agent: dinopkg/0.1.0\r\n\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = read_response_head(&mut reader)?;
    if matches!(status, 404 | 405 | 406 | 501) {
        return Ok(false);
    }
    if !(200..300).contains(&status) {
        let err_body = read_response_body(&mut reader, &headers).unwrap_or_default();
        return Err(CliError::Http {
            status,
            message: String::from_utf8_lossy(&err_body).into_owned(),
        });
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let mut line_reader = SseLineReader::new(reader, is_chunked);
    let mut current_event = String::from("message");
    let mut data_buf = String::new();

    loop {
        let Some(raw_line) = line_reader.next_line()? else {
            if !data_buf.is_empty() {
                let payload = data_buf.trim_end_matches('\n');
                let _ = on_event(&current_event, payload)?;
            }
            break;
        };
        let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
        if line.is_empty() {
            if !data_buf.is_empty() {
                let payload = data_buf.trim_end_matches('\n');
                let flow = on_event(&current_event, payload)?;
                current_event = String::from("message");
                data_buf.clear();
                if matches!(flow, ControlFlow::Break(())) {
                    break;
                }
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(ev) = line.strip_prefix("event:") {
            current_event = ev.trim().to_owned();
        } else if let Some(d) = line.strip_prefix("data:") {
            let trimmed = d.strip_prefix(' ').unwrap_or(d);
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(trimmed);
        }
    }

    Ok(true)
}

/// Connects to an RFC 6455 `ws://` or `wss://` (or `http://`/`https://` upgrade) endpoint
/// and streams text frames.
pub fn stream_ws<F>(url: &str, on_text: F) -> Result<bool>
where
    F: FnMut(&str) -> Result<ControlFlow<()>>,
{
    let parsed = ParsedUrl::parse(url)?;
    if !matches!(parsed.scheme.as_str(), "ws" | "wss" | "http" | "https") {
        return Ok(false);
    }

    let Some(stream) = connect_transport(&parsed)? else {
        return Ok(false);
    };
    stream_ws_over_io(&parsed, stream, on_text)
}

/// Streams RFC 6455 WebSocket frames over an already-established `Read + Write` transport.
pub fn stream_ws_over_io<RW, F>(parsed: &ParsedUrl, mut stream: RW, mut on_text: F) -> Result<bool>
where
    RW: Read + Write,
    F: FnMut(&str) -> Result<ControlFlow<()>>,
{

    let nonce_bytes = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0x55AA_1234)
        .to_le_bytes();
    let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        parsed.path_and_query,
        parsed.host_header(),
        ws_key
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let (status, _headers) = read_response_head(&mut reader)?;
    if status != 101 {
        return Ok(false);
    }

    loop {
        let mut head = [0u8; 2];
        if reader.read_exact(&mut head).is_err() {
            break;
        }
        let opcode = head[0] & 0x0F;
        let masked = (head[1] & 0x80) != 0;
        let mut len = u64::from(head[1] & 0x7F);
        if len == 126 {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            len = u64::from_be_bytes(ext);
        }
        if len > 16 * 1024 * 1024 {
            return Err(CliError::Http {
                status: 400,
                message: "WebSocket frame exceeds 16 MiB".to_owned(),
            });
        }
        let mask_key = if masked {
            let mut m = [0u8; 4];
            reader.read_exact(&mut m)?;
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload)?;
        if let Some(m) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }

        match opcode {
            0x1 => {
                let text = String::from_utf8_lossy(&payload);
                if matches!(on_text(&text)?, ControlFlow::Break(())) {
                    break;
                }
            }
            0x8 => break,
            0x9 => {
                // Reply with masked Pong frame (0x8A).
                let stream_mut = reader.get_mut();
                let _ = stream_mut.write_all(&[0x8A, 0x80, 0, 0, 0, 0]);
                let _ = stream_mut.flush();
            }
            _ => {}
        }
    }

    Ok(true)
}

struct SseLineReader<R> {
    reader: R,
    is_chunked: bool,
    chunk_buf: Vec<u8>,
    eof: bool,
}

impl<R: BufRead> SseLineReader<R> {
    fn new(reader: R, is_chunked: bool) -> Self {
        Self {
            reader,
            is_chunked,
            chunk_buf: Vec::new(),
            eof: false,
        }
    }

    fn next_line(&mut self) -> Result<Option<String>> {
        if !self.is_chunked {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line)?;
            return if n == 0 { Ok(None) } else { Ok(Some(line)) };
        }

        loop {
            if let Some(pos) = self.chunk_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.chunk_buf.drain(..=pos).collect();
                return Ok(Some(String::from_utf8_lossy(&line_bytes).into_owned()));
            }
            if self.eof {
                if self.chunk_buf.is_empty() {
                    return Ok(None);
                }
                let rem = core::mem::take(&mut self.chunk_buf);
                return Ok(Some(String::from_utf8_lossy(&rem).into_owned()));
            }

            let mut size_line = String::new();
            if self.reader.read_line(&mut size_line)? == 0 {
                self.eof = true;
                continue;
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() {
                continue;
            }
            let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| CliError::Http {
                status: 502,
                message: format!("invalid SSE chunk size '{hex_part}'"),
            })?;
            if chunk_len == 0 {
                self.eof = true;
                continue;
            }
            let mut data = vec![0u8; chunk_len];
            self.reader.read_exact(&mut data)?;
            self.chunk_buf.extend_from_slice(&data);
            let mut crlf = [0u8; 2];
            let _ = self.reader.read_exact(&mut crlf);
        }
    }
}
