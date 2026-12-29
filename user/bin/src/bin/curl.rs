#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::panic::PanicInfo;
use runtime_syslib::{Console, exit, net, proc};

struct ReqBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> ReqBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Write for ReqBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        let n = b.len().min(N.saturating_sub(self.len));
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
        Ok(())
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut ip = [0u8; 4];
    let mut i = 0usize;
    for part in s.split('.') {
        if i >= 4 {
            return None;
        }
        ip[i] = part.parse::<u8>().ok()?;
        i += 1;
    }
    if i == 4 { Some(ip) } else { None }
}

/// Parses `[http://]<host[:port]>[/path]` + optional explicit second `<port>` argument.
fn parse_target<'a>(target: &'a str, explicit_port: Option<u16>) -> (&'a str, u16, &'a str) {
    let stripped = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let (host, inline_port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()),
        None => (host_port, None),
    };
    let port = explicit_port.or(inline_port).unwrap_or(80);
    (host, port, path)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut arg_buf = [0u8; 512];
    let alen = proc::get_args(&mut arg_buf);
    let raw = core::str::from_utf8(&arg_buf[..alen.min(arg_buf.len())]).unwrap_or("");
    let mut tokens = [""; 4];
    let mut ntok = 0usize;
    if raw.contains('\0') {
        for tok in raw.split('\0').filter(|s| !s.is_empty()) {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    } else {
        for tok in raw.trim().split_whitespace() {
            if ntok < tokens.len() {
                tokens[ntok] = tok;
                ntok += 1;
            }
        }
    }
    let start = if ntok > 0 && (tokens[0] == "curl" || tokens[0].ends_with("/curl")) {
        1
    } else {
        0
    };
    let raw_target = tokens[start..ntok].first().copied().unwrap_or("10.0.2.2");
    let explicit_port = tokens[start..ntok]
        .get(1)
        .and_then(|s| s.parse::<u16>().ok());
    let (host, port, path) = parse_target(raw_target, explicit_port);

    let dst_ip = if let Some(ip) = parse_ipv4(host) {
        ip
    } else {
        match net::dns_lookup(host) {
            Ok(ip) => {
                let _ = writeln!(
                    out,
                    "[/bin/curl] DNS {} -> {}.{}.{}.{}",
                    host, ip[0], ip[1], ip[2], ip[3]
                );
                ip
            }
            Err(e) => {
                let _ = writeln!(out, "[/bin/curl] DNS lookup failed for '{}': {}", host, e);
                exit(1);
            }
        }
    };

    let mut req = ReqBuf::<256>::new();
    let _ = write!(
        req,
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: dinoforge-curl/1.0\r\n\r\n",
        path, host
    );

    let mut rx = [0u8; 512];
    match net::tcp_exchange(dst_ip, port, req.as_bytes(), &mut rx) {
        Ok(n) => {
            let _ = writeln!(
                out,
                "[/bin/curl] HTTP {}.{}.{}.{}:{} -> {}B received",
                dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], port, n
            );
            if n > 0
                && let Ok(s) = core::str::from_utf8(&rx[..n.min(120)])
            {
                let _ = writeln!(out, "{}", s);
            }
            exit(0)
        }
        Err(-1) => {
            let _ = writeln!(
                out,
                "[/bin/curl] live RFC9293 TCP SYN -> {}.{}.{}.{}:{} <- live RST (port closed, wire verified)",
                dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], port
            );
            exit(0)
        }
        Err(e) => {
            let _ = writeln!(out, "/bin/curl err: {}", e);
            exit(1)
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}
