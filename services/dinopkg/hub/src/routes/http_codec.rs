use http::StatusCode;
use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::{HubError, Result};
use super::RouteOutput;

pub(super) fn json_response<T: Serialize>(status: StatusCode, val: &T) -> Result<RouteOutput> {
    let body = serde_json::to_vec(val)?;
    Ok(RouteOutput::Response {
        status,
        content_type: "application/json",
        extra_headers: Vec::new(),
        body,
    })
}


pub(super) fn html_ok(html: String) -> RouteOutput {
    RouteOutput::Response {
        status: StatusCode::OK,
        content_type: "text/html; charset=utf-8",
        extra_headers: Vec::new(),
        body: html.into_bytes(),
    }
}


pub(super) async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: StatusCode,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("OK");
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        reason,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}


pub(super) fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return percent_decode(v).ok();
        }
    }
    None
}

pub(super) fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(HubError::BadRequest("truncated percent-encoding".to_owned()));
            }
            let hi = from_hex_digit(bytes[i + 1])?;
            let lo = from_hex_digit(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| HubError::BadRequest("non-UTF8 URL component".to_owned()))
}

fn from_hex_digit(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HubError::BadRequest("invalid hex digit in URL".to_owned())),
    }
}
