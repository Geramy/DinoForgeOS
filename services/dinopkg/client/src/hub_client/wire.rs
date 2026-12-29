use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::TcpStream;
use std::ops::ControlFlow;
use std::process::{Command, Stdio};
use std::time::Duration;

use super::types::HttpResponse;
use crate::error::{ClientError, IoContextExt, Result, ensure_dir_tree};

/// Parses raw HTTP/1.1 wire response bytes into [`HttpResponse`].
pub fn parse_http_response_wire(raw: &[u8]) -> Result<HttpResponse> {
    let mut reader = BufReader::new(Cursor::new(raw));
    let (status, headers) = read_head(&mut reader)?;
    let body = read_body(&mut reader, &headers)?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Parses a `text/event-stream` HTTP/1.1 wire stream from any `BufRead`.
pub fn parse_sse_stream_wire<R: BufRead, F>(mut reader: R, mut on_data: F) -> Result<bool>
where
    F: FnMut(&str) -> Result<ControlFlow<()>>,
{
    let (status, _headers) = read_head(&mut reader)?;
    if !(200..300).contains(&status) {
        return Ok(false);
    }

    let mut data_buf = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).io_ctx(|| "read SSE stream line".to_owned())? == 0 {
            if !data_buf.is_empty() {
                let _ = on_data(data_buf.trim_end_matches('\n'))?;
            }
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            if !data_buf.is_empty() {
                let flow = on_data(data_buf.trim_end_matches('\n'))?;
                data_buf.clear();
                if matches!(flow, ControlFlow::Break(())) {
                    break;
                }
            }
        } else if let Some(d) = trimmed.strip_prefix("data:") {
            let payload = d.strip_prefix(' ').unwrap_or(d);
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(payload);
        }
    }
    Ok(true)
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            ClientError::InvalidArg(format!("URL '{raw}' missing scheme"))
        })?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => {
                return Err(ClientError::InvalidArg(format!(
                    "unsupported URL scheme '{scheme}'"
                )));
            }
        };
        let (authority, path_and_query) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':')
            && !authority.ends_with(']')
        {
            let port = p
                .parse::<u16>()
                .map_err(|_| ClientError::InvalidArg(format!("invalid port in '{raw}'")))?;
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

    fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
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
    let addr = parsed.addr();
    let mut stream = TcpStream::connect(&addr)
        .io_ctx(|| format!("tcp connect '{addr}' for '{url}'"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .io_ctx(|| format!("set_read_timeout on '{addr}'"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .io_ctx(|| format!("set_write_timeout on '{addr}'"))?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: dino/0.1.0\r\n",
        parsed.path_and_query, addr
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .io_ctx(|| format!("write HTTP request headers to '{addr}'"))?;
    if let Some(b) = body {
        stream
            .write_all(b)
            .io_ctx(|| format!("write HTTP request body to '{addr}'"))?;
    }
    stream.flush().io_ctx(|| format!("flush TCP stream '{addr}'"))?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = read_head(&mut reader)?;
    let resp_body = read_body(&mut reader, &headers)?;
    Ok(HttpResponse {
        status,
        headers,
        body: resp_body,
    })
}

pub(super) fn stream_sse<F>(url: &str, on_data: F) -> Result<bool>
where
    F: FnMut(&str) -> Result<ControlFlow<()>>,
{
    let parsed = ParsedUrl::parse(url)?;
    if parsed.scheme == "https" {
        return Ok(false);
    }
    let addr = parsed.addr();
    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .io_ctx(|| format!("set_read_timeout on SSE '{addr}'"))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, addr
    );
    stream
        .write_all(req.as_bytes())
        .io_ctx(|| format!("write SSE request to '{addr}'"))?;
    stream.flush().io_ctx(|| format!("flush SSE stream '{addr}'"))?;

    parse_sse_stream_wire(BufReader::new(stream), on_data)
}

fn read_head<R: BufRead>(reader: &mut R) -> Result<(u16, BTreeMap<String, String>)> {
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .io_ctx(|| "read HTTP status line".to_owned())?
        == 0
    {
        return Err(ClientError::Http {
            status: 502,
            message: "empty HTTP response".to_owned(),
        });
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ClientError::Http {
            status: 502,
            message: format!("invalid HTTP status line: {}", status_line.trim()),
        })?;
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader
            .read_line(&mut line)
            .io_ctx(|| "read HTTP header line".to_owned())?
            == 0
            || line == "\r\n"
            || line == "\n"
        {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers))
}

fn read_body<R: BufRead>(reader: &mut R, headers: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            if reader
                .read_line(&mut size_line)
                .io_ctx(|| "read chunked size line".to_owned())?
                == 0
            {
                break;
            }
            let hex_len = size_line.split(';').next().unwrap_or("").trim();
            let len = usize::from_str_radix(hex_len, 16).unwrap_or(0);
            if len == 0 {
                break;
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .io_ctx(|| format!("read HTTP chunk ({len} bytes)"))?;
            out.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        return Ok(out);
    }
    if let Some(cl) = headers.get("content-length")
        && let Ok(len) = cl.trim().parse::<usize>()
    {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .io_ctx(|| format!("read HTTP body ({len} bytes)"))?;
        return Ok(buf);
    }
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .io_ctx(|| "read HTTP body to EOF".to_owned())?;
    Ok(out)
}

fn resolve_curl_bin() -> String {
    if let Ok(bin) = std::env::var("DINO_CURL_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    for candidate in [
        "/bin/curl-tls",
        "/usr/bin/curl-tls",
        "/bin/curl",
        "/usr/bin/curl",
    ] {
        if std::path::Path::new(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    "curl".to_owned()
}

fn curl_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let _ = ensure_dir_tree(std::path::Path::new("/tmp"));
    let curl_bin = resolve_curl_bin();
    let mut cmd = Command::new(&curl_bin);
    cmd.arg("-sS")
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n%{http_code}");
    let root = std::env::var("DINO_PKG_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/"));
    if let Ok(ca_env) = std::env::var("DINO_CA_BUNDLE")
        && std::path::Path::new(&ca_env).is_file()
    {
        cmd.arg("--cacert").arg(ca_env);
    } else if let Some(ca_bundle) = crate::verify::ca_certificates_bundle_path(&root)
        .or_else(|| crate::verify::ca_certificates_bundle_path(std::path::Path::new("/")))
    {
        cmd.arg("--cacert").arg(ca_bundle);
    }
    for (k, v) in extra_headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    if body.is_some() {
        cmd.arg("--data-binary").arg("@-").stdin(Stdio::piped());
    }
    cmd.arg(url).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .io_ctx(|| format!("spawn '{curl_bin}' for '{url}'"))?;
    if let Some(b) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(b)
            .io_ctx(|| format!("write stdin to '{curl_bin}' for '{url}'"))?;
    }
    let output = child
        .wait_with_output()
        .io_ctx(|| format!("wait_with_output '{curl_bin}' for '{url}'"))?;
    if !output.status.success() {
        return Err(ClientError::Http {
            status: 502,
            message: format!(
                "{curl_bin} exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        });
    }
    let split = output
        .stdout
        .iter()
        .rposition(|&b| b == b'\n')
        .unwrap_or(output.stdout.len());
    let status = String::from_utf8_lossy(&output.stdout[split..])
        .trim()
        .parse::<u16>()
        .unwrap_or(200);
    Ok(HttpResponse {
        status,
        headers: BTreeMap::new(),
        body: output.stdout[..split].to_vec(),
    })
}
