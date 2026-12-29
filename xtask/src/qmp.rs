use anyhow::{Context, Result, bail};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn parse_xy(raw: &str) -> Result<(u32, u32)> {
    let (xs, ys) = raw
        .split_once(',')
        .with_context(|| format!("invalid --qmp-click '{raw}', expected X,Y"))?;
    let x: u32 = xs
        .trim()
        .parse()
        .with_context(|| format!("invalid X coordinate in '{raw}'"))?;
    let y: u32 = ys
        .trim()
        .parse()
        .with_context(|| format!("invalid Y coordinate in '{raw}'"))?;
    Ok((x, y))
}

pub fn perform_qmp_actions(
    qmp_sock: Option<&Path>,
    clicks: &[(u32, u32)],
    screenshot_out: Option<&Path>,
) -> Result<()> {
    if clicks.is_empty() && screenshot_out.is_none() {
        return Ok(());
    }
    let sock = qmp_sock.context("QMP socket not configured")?;
    qmp_run_sequence(sock, clicks, screenshot_out)
}

#[cfg(unix)]
fn qmp_run_sequence(
    sock_path: &Path,
    clicks: &[(u32, u32)],
    screenshot_out: Option<&Path>,
) -> Result<()> {
    use std::os::unix::net::UnixStream;

    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match UnixStream::connect(sock_path) {
            Ok(s) => break s,
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e).with_context(|| {
                        format!("timed out connecting to QMP socket {}", sock_path.display())
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;

    let mut greeting = String::new();
    reader.read_line(&mut greeting)?;
    qmp_exec(&mut reader, &mut writer, r#"{"execute":"qmp_capabilities"}"#)?;

    if !clicks.is_empty() {
        let (sw, sh) = qmp_probe_screen_size(&mut reader, &mut writer).unwrap_or((1280, 800));
        for &(x, y) in clicks {
            qmp_click_point(&mut reader, &mut writer, x, y, sw, sh)?;
            std::thread::sleep(Duration::from_millis(150));
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    if let Some(out_path) = screenshot_out {
        qmp_capture_screenshot(&mut reader, &mut writer, out_path)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn qmp_run_sequence(
    _sock_path: &Path,
    _clicks: &[(u32, u32)],
    _screenshot_out: Option<&Path>,
) -> Result<()> {
    bail!("QMP Unix socket helpers require a Unix host")
}

#[cfg(unix)]
fn qmp_exec<R: BufRead, W: Write>(reader: &mut R, writer: &mut W, cmd: &str) -> Result<()> {
    writer.write_all(cmd.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            bail!("QMP connection closed while waiting for response to {cmd}");
        }
        if line.contains("\"error\"") {
            bail!("QMP command failed ({cmd}): {}", line.trim());
        }
        if line.contains("\"return\"") {
            return Ok(());
        }
    }
}

#[cfg(unix)]
fn qmp_probe_screen_size<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(u32, u32)> {
    let tmp_ppm = std::env::temp_dir().join(format!("df_qmp_probe_{}.ppm", std::process::id()));
    let cmd = format!(
        r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
        tmp_ppm.display()
    );
    qmp_exec(reader, writer, &cmd)?;
    let dims = parse_ppm_dimensions(&tmp_ppm);
    let _ = fs::remove_file(&tmp_ppm);
    dims
}

#[cfg(unix)]
fn qmp_click_point<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    x: u32,
    y: u32,
    screen_w: u32,
    screen_h: u32,
) -> Result<()> {
    let abs_x = (((x as u64) * 32767) / (screen_w as u64).max(1)).min(32767);
    let abs_y = (((y as u64) * 32767) / (screen_h as u64).max(1)).min(32767);
    let down_cmd = format!(
        r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"abs","data":{{"axis":"x","value":{abs_x}}}}},{{"type":"abs","data":{{"axis":"y","value":{abs_y}}}}},{{"type":"btn","data":{{"down":true,"button":"left"}}}}]}}}}"#
    );
    qmp_exec(reader, writer, &down_cmd)?;
    std::thread::sleep(Duration::from_millis(50));
    let up_cmd = r#"{"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"down":false,"button":"left"}}]}}"#;
    qmp_exec(reader, writer, up_cmd)?;
    println!("[xtask] Injected QMP HID click at ({x}, {y}) -> abs=({abs_x}, {abs_y})");
    Ok(())
}

#[cfg(unix)]
fn qmp_capture_screenshot<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    out_path: &Path,
) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let abs_out = if out_path.is_relative() {
        std::env::current_dir()?.join(out_path)
    } else {
        out_path.to_path_buf()
    };
    let is_ppm = abs_out
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ppm"));

    if is_ppm {
        let cmd = format!(
            r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
            abs_out.display()
        );
        qmp_exec(reader, writer, &cmd)?;
        println!("[xtask] Captured QMP PPM screenshot at {}", abs_out.display());
        return Ok(());
    }

    let tmp_ppm = abs_out.with_extension("tmp.ppm");
    let cmd = format!(
        r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
        tmp_ppm.display()
    );
    qmp_exec(reader, writer, &cmd)?;
    convert_ppm_to_png(&tmp_ppm, &abs_out)?;
    let _ = fs::remove_file(&tmp_ppm);
    println!("[xtask] Captured QMP PNG screenshot at {}", abs_out.display());
    Ok(())
}

#[cfg(unix)]
fn parse_ppm_dimensions(ppm_path: &Path) -> Result<(u32, u32)> {
    let mut f = fs::File::open(ppm_path)?;
    let mut buf = [0u8; 256];
    let n = f.read(&mut buf)?;
    let header = String::from_utf8_lossy(&buf[..n]);
    let mut tokens = Vec::new();
    for line in header.lines() {
        let stripped = line.split('#').next().unwrap_or("");
        for tok in stripped.split_whitespace() {
            tokens.push(tok);
            if tokens.len() >= 4 {
                break;
            }
        }
        if tokens.len() >= 4 {
            break;
        }
    }
    if tokens.len() < 3 || tokens[0] != "P6" {
        bail!("invalid PPM header in {}", ppm_path.display());
    }
    let w: u32 = tokens[1].parse()?;
    let h: u32 = tokens[2].parse()?;
    Ok((w, h))
}

#[cfg(unix)]
fn convert_ppm_to_png(ppm_path: &Path, png_path: &Path) -> Result<()> {
    if Path::new("/usr/bin/sips").exists()
        && let Ok(st) = Command::new("/usr/bin/sips")
            .args([
                "-s",
                "format",
                "png",
                ppm_path.to_str().unwrap(),
                "--out",
                png_path.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        && st.success()
        && png_path.exists()
    {
        return Ok(());
    }

    let py_script = r#"
import struct, sys, zlib
ppm_path, png_path = sys.argv[1], sys.argv[2]
with open(ppm_path, 'rb') as f:
    data = f.read()
tokens = []
i = 0
n = len(data)
while len(tokens) < 4 and i < n:
    while i < n and chr(data[i]).isspace():
        i += 1
    if i < n and data[i] == ord('#'):
        while i < n and data[i] != ord('\n'):
            i += 1
        continue
    j = i
    while j < n and not chr(data[j]).isspace():
        j += 1
    if j > i:
        tokens.append(data[i:j].decode('ascii'))
    i = j
if len(tokens) < 4 or tokens[0] != 'P6':
    raise SystemExit('invalid PPM P6')
w, h, _maxv = int(tokens[1]), int(tokens[2]), int(tokens[3])
raw = data[i + 1:]
stride = w * 3
rows = bytearray()
for y in range(h):
    rows.append(0)
    rows.extend(raw[y * stride : (y + 1) * stride])
def chunk(tag, payload):
    return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', zlib.crc32(tag + payload) & 0xffffffff)
ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(bytes(rows), 6)) + chunk(b'IEND', b'')
with open(png_path, 'wb') as out:
    out.write(png)
"#;
    let st = Command::new("python3")
        .args([
            "-c",
            py_script,
            ppm_path.to_str().unwrap(),
            png_path.to_str().unwrap(),
        ])
        .status()
        .context("failed to invoke python3 for PPM->PNG conversion")?;
    if !st.success() {
        bail!("python3 PPM->PNG conversion failed with {st}");
    }
    Ok(())
}
