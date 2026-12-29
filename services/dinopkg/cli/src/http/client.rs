//! Minimal HTTP/1.1 URL parser and request/response helpers.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use super::tls::curl_request;
use crate::error::{CliError, Result};

pub const DEFAULT_HUB_URL: &str = "https://hub.dinoforge.org";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            CliError::InvalidArg(format!("URL '{raw}' must include scheme (http:// or https://)"))
        })?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => {
                return Err(CliError::InvalidArg(format!(
                    "unsupported URL scheme '{scheme}'"
                )));
            }
        };

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(CliError::InvalidArg(format!("URL '{raw}' missing host")));
        }

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let close = stripped.find(']').ok_or_else(|| {
                CliError::InvalidArg(format!("invalid IPv6 host in URL '{raw}'"))
            })?;
            let host = &stripped[..close];
            let after = &stripped[close + 1..];
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| {
                    CliError::InvalidArg(format!("invalid port in URL '{raw}'"))
                })?
            } else {
                default_port
            };
            (host.to_owned(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p.parse::<u16>().map_err(|_| {
                CliError::InvalidArg(format!("invalid port in URL '{raw}'"))
            })?;
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), default_port)
        };

        Ok(Self {
            scheme,
            host,
            port,
            path_and_query: path_and_query.to_owned(),
        })
    }

    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

pub fn join_url(base: &str, path: &str) -> String {
    let b = base.trim_end_matches('/');
    let p = path.trim_start_matches('/');
    format!("{b}/{p}")
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub fn post_json<T: Serialize>(url: &str, payload: &T) -> Result<HttpResponse> {
    let body = serde_json::to_vec(payload)?;
    let resp = http_request(
        "POST",
        url,
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(CliError::Http {
            status: resp.status,
            message: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    Ok(resp)
}

pub fn get_json(url: &str) -> Result<Value> {
    let resp = http_request("GET", url, &[("Accept", "application/json")], None)?;
    if !(200..300).contains(&resp.status) {
        return Err(CliError::Http {
            status: resp.status,
            message: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    Ok(serde_json::from_slice(&resp.body)?)
}

pub fn get_bytes(url: &str) -> Result<HttpResponse> {
    http_request("GET", url, &[], None)
}

pub fn http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let parsed = ParsedUrl::parse(url)?;
    if parsed.scheme == "https" {
        return curl_request(method, url, extra_headers, body);
    }

    let mut stream = TcpStream::connect(parsed.connect_addr())?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: dinopkg/0.1.0\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    if let Some(b) = body {
        stream.write_all(b)?;
    }
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = read_response_head(&mut reader)?;
    let resp_body = read_response_body(&mut reader, &headers)?;

    Ok(HttpResponse {
        status,
        headers,
        body: resp_body,
    })
}

pub(super) fn read_response_head<R: BufRead>(
    reader: &mut R,
) -> Result<(u16, BTreeMap<String, String>)> {
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(CliError::Http {
            status: 502,
            message: "empty HTTP response from server".to_owned(),
        });
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CliError::Http {
            status: 502,
            message: format!("malformed HTTP status line: {}", status_line.trim()),
        })?;

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line)?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers))
}

pub(super) fn read_response_body<R: BufRead>(
    reader: &mut R,
    headers: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line)? == 0 {
                break;
            }
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| CliError::Http {
                status: 502,
                message: format!("invalid HTTP chunk size '{hex_part}'"),
            })?;
            if chunk_len == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            let mut buf = vec![0u8; chunk_len];
            reader.read_exact(&mut buf)?;
            out.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        return Ok(out);
    }

    if let Some(len_str) = headers.get("content-length")
        && let Ok(len) = len_str.trim().parse::<usize>()
    {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        return Ok(buf);
    }

    let mut out = Vec::new();
    reader.read_to_end(&mut out)?;
    Ok(out)
}
