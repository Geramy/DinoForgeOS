use std::net::SocketAddr;
use std::path::PathBuf;

use http::Method;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::db::RegistryDb;
use crate::error::{HubError, Result};
use crate::pki::HubPki;
use crate::routes::{HubState, ParsedHttpRequest, dispatch_http};
use crate::verifier::VerificationDispatcher;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 192 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HubConfig {
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub origin: String,
    pub max_body_bytes: usize,
    pub pki_dir: Option<PathBuf>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            data_dir: PathBuf::from("./dinopkg-hub-data"),
            origin: "hub.dinoforgeos.local/log/v1".to_owned(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            pki_dir: None,
        }
    }
}

/// Runs the `dinopkg-hub` HTTP/SSE/WebSocket server on an already-bound `TcpListener`.
pub async fn serve_listener<D: VerificationDispatcher>(
    listener: TcpListener,
    state: HubState<D>,
    max_body_bytes: usize,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_stream(stream, st, max_body_bytes).await;
        });
    }
}

/// Binds a `TcpListener` and serves `dinopkg-hub` indefinitely.
pub async fn bind_and_serve<D: VerificationDispatcher>(
    addr: SocketAddr,
    db: RegistryDb,
    dispatcher: D,
    max_body_bytes: usize,
) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let state = HubState::new(db, dispatcher);
    tokio::spawn(async move {
        let _ = serve_listener(listener, state, max_body_bytes).await;
    });
    Ok(local_addr)
}

/// Binds a `TcpListener` with 5-Tier X.509 PKI enabled and serves indefinitely.
pub async fn bind_and_serve_with_pki<D: VerificationDispatcher>(
    addr: SocketAddr,
    db: RegistryDb,
    dispatcher: D,
    pki: HubPki,
    max_body_bytes: usize,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let state = HubState::with_pki(db, dispatcher, pki)?;
    tokio::spawn(async move {
        let _ = serve_listener(listener, state, max_body_bytes).await;
    });
    Ok(local_addr)
}

/// Handles a single HTTP/1.1, SSE, or RFC 6455 WebSocket connection over any async stream.
pub async fn handle_stream<D, S>(
    mut stream: S,
    state: HubState<D>,
    max_body_bytes: usize,
) -> std::io::Result<()>
where
    D: VerificationDispatcher,
    S: AsyncRead + AsyncWrite + Unpin,
{
    match read_http_request(&mut stream, max_body_bytes).await {
        Ok(Some(req)) => dispatch_http(state, req, stream).await,
        Ok(None) => Ok(()),
        Err(err) => {
            let status = err.status_code();
            let body = err.to_json_bytes();
            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("Error"),
                body.len()
            );
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&body).await?;
            stream.flush().await
        }
    }
}

async fn read_http_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body_bytes: usize,
) -> Result<Option<ParsedHttpRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HubError::BadRequest("HTTP headers exceed 64 KiB".to_owned()));
        }
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(HubError::BadRequest("unexpected EOF while reading headers".to_owned()));
        }
        buf.extend_from_slice(&scratch[..n]);
    };

    let head_bytes = &buf[..header_end];
    let remainder = &buf[header_end + 4..];

    let head_str = core::str::from_utf8(head_bytes)
        .map_err(|_| HubError::BadRequest("non-UTF8 HTTP request header".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HubError::BadRequest("missing HTTP request line".to_owned()))?;

    let mut parts = request_line.split_whitespace();
    let method_str = parts
        .next()
        .ok_or_else(|| HubError::BadRequest("missing HTTP method".to_owned()))?;
    let target = parts
        .next()
        .ok_or_else(|| HubError::BadRequest("missing HTTP request target".to_owned()))?;
    let _version = parts
        .next()
        .ok_or_else(|| HubError::BadRequest("missing HTTP version".to_owned()))?;

    let method = method_str
        .parse::<Method>()
        .map_err(|_| HubError::BadRequest(format!("invalid HTTP method '{method_str}'")))?;

    let (path, query) = target
        .split_once('?')
        .map_or_else(|| (target.to_owned(), String::new()), |(p, q)| (p.to_owned(), q.to_owned()));

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| HubError::BadRequest(format!("malformed header line '{line}'")))?;
        let key = k.trim().to_owned();
        let val = v.trim().to_owned();
        if key.eq_ignore_ascii_case("content-length") {
            let len: usize = val
                .parse()
                .map_err(|_| HubError::BadRequest("invalid Content-Length".to_owned()))?;
            content_length = Some(len);
        } else if key.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        headers.push((key, val));
    }

    let body = if is_chunked {
        read_chunked_body(stream, remainder, max_body_bytes).await?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(HubError::PayloadTooLarge(format!(
                "Content-Length {len} exceeds maximum {max_body_bytes}"
            )));
        }
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        if remainder.len() >= len {
            body.extend_from_slice(&remainder[..len]);
        } else {
            body.extend_from_slice(remainder);
            let remaining = len - body.len();
            let start = body.len();
            body.resize(len, 0);
            if remaining > 0 {
                stream.read_exact(&mut body[start..]).await?;
            }
        }
        body
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>> {
    let mut raw = initial.to_vec();
    let mut out = Vec::new();
    let mut cursor = 0usize;

    loop {
        while find_crlf(&raw[cursor..]).is_none() {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(HubError::BadRequest("unexpected EOF in chunked body".to_owned()));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        let crlf_rel = find_crlf(&raw[cursor..]).unwrap();
        let size_line = core::str::from_utf8(&raw[cursor..cursor + crlf_rel])
            .map_err(|_| HubError::BadRequest("non-UTF8 chunk size".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HubError::BadRequest("invalid chunk size hex".to_owned()))?;
        cursor += crlf_rel + 2;

        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(HubError::PayloadTooLarge(
                "chunked body exceeds max_body_bytes".to_owned(),
            ));
        }

        while raw.len() - cursor < chunk_len + 2 {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(HubError::BadRequest("truncated chunk payload".to_owned()));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        out.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len;
        if &raw[cursor..cursor + 2] != b"\r\n" {
            return Err(HubError::BadRequest("missing CRLF after chunk".to_owned()));
        }
        cursor += 2;
    }

    Ok(out)
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}
