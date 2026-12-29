use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::db::RegistryDb;
use super::{StreamBroker, StreamItem, is_terminal_status};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Computes `Sec-WebSocket-Accept` per RFC 6455 §4.2.2 (`Base64(SHA-1(key + GUID))`).
pub fn compute_websocket_accept(client_key: &str) -> String {
    let combined = format!("{}{}", client_key.trim(), WS_GUID);
    let digest = sha1_digest(combined.as_bytes());
    BASE64_STD.encode(digest)
}

/// Upgrades the connection to RFC 6455 WebSocket and streams live `GateEvent` JSON text frames.
pub async fn serve_ws<S>(
    mut stream: S,
    db: &RegistryDb,
    broker: &StreamBroker,
    submission_id: &str,
    ws_key: &str,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut rx = broker.subscribe(submission_id);
    let sub = match db.get_submission(submission_id) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let body = b"{\"error\":\"submission not found\",\"status\":404}";
            let hdr = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
            return stream.flush().await;
        }
        Err(_) => {
            let body = b"{\"error\":\"database error\",\"status\":500}";
            let hdr = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(body).await?;
            return stream.flush().await;
        }
    };

    let accept = compute_websocket_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await?;
    stream.flush().await?;

    let history = db
        .get_submission_events(submission_id)
        .ok()
        .flatten()
        .unwrap_or_default();
    let replayed = history.len();

    for ev in &history {
        let json = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_owned());
        write_ws_frame(&mut stream, 0x1, json.as_bytes()).await?;
    }

    if is_terminal_status(&sub.status) {
        write_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes()).await?;
        return stream.flush().await;
    }

    let mut read_buf = [0u8; 2];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(StreamItem::Event { seq, event }) => {
                        if seq >= replayed {
                            let json = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_owned());
                            write_ws_frame(&mut stream, 0x1, json.as_bytes()).await?;
                        }
                    }
                    Ok(StreamItem::Terminal { .. }) => {
                        write_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes()).await?;
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        write_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes()).await?;
                        break;
                    }
                }
            }
            res = stream.read_exact(&mut read_buf) => {
                match res {
                    Ok(_) => {
                        let opcode = read_buf[0] & 0x0F;
                        let masked = (read_buf[1] & 0x80) != 0;
                        let len7 = (read_buf[1] & 0x7F) as u64;
                        let payload_len = match len7 {
                            126 => {
                                let mut ext = [0u8; 2];
                                stream.read_exact(&mut ext).await?;
                                u16::from_be_bytes(ext) as usize
                            }
                            127 => {
                                let mut ext = [0u8; 8];
                                stream.read_exact(&mut ext).await?;
                                let len64 = u64::from_be_bytes(ext);
                                usize::try_from(len64.min(64 * 1024)).unwrap_or(64 * 1024)
                            }
                            n => n as usize,
                        };
                        let mut mask_key = [0u8; 4];
                        if masked {
                            stream.read_exact(&mut mask_key).await?;
                        }
                        let mut payload = vec![0u8; payload_len.min(64 * 1024)];
                        if !payload.is_empty() {
                            stream.read_exact(&mut payload).await?;
                            if masked {
                                for (i, b) in payload.iter_mut().enumerate() {
                                    *b ^= mask_key[i % 4];
                                }
                            }
                        }
                        match opcode {
                            0x8 => {
                                write_ws_frame(&mut stream, 0x8, &1000u16.to_be_bytes()).await?;
                                break;
                            }
                            0x9 => {
                                write_ws_frame(&mut stream, 0xA, &payload).await?;
                            }
                            _ => {}
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    stream.flush().await
}

/// Writes an unmasked server-to-client RFC 6455 WebSocket frame.
pub async fn write_ws_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    stream.write_all(&header).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}


fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}
