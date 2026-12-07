// SPDX-License-Identifier: CC0-1.0

//! The server side of a WebSocket (RFC 6455) after the HTTP upgrade, presented as a
//! plain byte stream: binary messages in, binary messages out. Used for AMQP over
//! WebSocket (`Sec-WebSocket-Protocol: AMQPWSB10`).

use base64::Engine as _;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The `Sec-WebSocket-Accept` value for a `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.trim().as_bytes());
    h.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= u16::MAX as usize => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// Bridge an upgraded WebSocket connection to a byte stream; the returned end
/// reads what the client sends and writes what goes back to it.
pub fn bridge<IO>(io: IO) -> DuplexStream
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut ws_rd, ws_wr) = tokio::io::split(io);
    let (mut app_rd, mut app_wr) = tokio::io::split(ours);
    let ws_wr = std::sync::Arc::new(tokio::sync::Mutex::new(ws_wr));
    let pong_wr = ws_wr.clone();
    // Client → application.
    tokio::spawn(async move {
        loop {
            let mut h = [0u8; 2];
            if ws_rd.read_exact(&mut h).await.is_err() {
                break;
            }
            let opcode = h[0] & 0x0f;
            let masked = h[1] & 0x80 != 0;
            let mut len = (h[1] & 0x7f) as u64;
            if len == 126 {
                let mut b = [0u8; 2];
                if ws_rd.read_exact(&mut b).await.is_err() {
                    break;
                }
                len = u16::from_be_bytes(b) as u64;
            } else if len == 127 {
                let mut b = [0u8; 8];
                if ws_rd.read_exact(&mut b).await.is_err() {
                    break;
                }
                len = u64::from_be_bytes(b);
            }
            let mut mask = [0u8; 4];
            if masked && ws_rd.read_exact(&mut mask).await.is_err() {
                break;
            }
            if len > 64 * 1024 * 1024 {
                break;
            }
            let mut payload = vec![0u8; len as usize];
            if ws_rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match opcode {
                0..=2 => {
                    if app_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                8 => {
                    let _ = pong_wr.lock().await.write_all(&frame(8, &payload)).await;
                    break;
                }
                9 => {
                    let _ = pong_wr.lock().await.write_all(&frame(10, &payload)).await;
                }
                _ => {}
            }
        }
        let _ = app_wr.shutdown().await;
    });
    // Application → client.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut w = ws_wr.lock().await;
                    if w.write_all(&frame(2, &buf[..n])).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let mut w = ws_wr.lock().await;
        let _ = w.write_all(&frame(8, &1000u16.to_be_bytes())).await;
        let _ = w.shutdown().await;
    });
    theirs
}

#[cfg(test)]
mod tests {
    #[test]
    fn accept() {
        assert_eq!(super::accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }
}
