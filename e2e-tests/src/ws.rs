use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::{connect_with_timeout, find_header_end, parse_status_and_headers};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// WebSocket JSON envelope emitted by `tracebox` on `/ws/live`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEnvelope {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub payload: Value,
}

/// Decoded RFC 6455 WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>),
}

/// Pure-Rust RFC 6455 WebSocket client built on `std::net::TcpStream`.
pub struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
    fragmented_opcode: Option<u8>,
    fragmented_payload: Vec<u8>,
}

impl WsClient {
    /// Connects to a `ws://host:port/path` endpoint and verifies the RFC 6455 handshake.
    pub fn connect(ws_url: &str, timeout: Duration) -> Result<Self, String> {
        let (authority, path) = parse_ws_url(ws_url)?;
        let mut stream = connect_with_timeout(&authority, timeout)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("failed to set WS read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("failed to set WS write timeout: {e}"))?;

        let key = generate_ws_key();
        let expected_accept = compute_ws_accept(&key);

        let handshake = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {authority}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .map_err(|e| format!("failed to write WebSocket handshake: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush WebSocket handshake: {e}"))?;

        let mut buf = Vec::with_capacity(2048);
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            let mut tmp = [0u8; 2048];
            match stream.read(&mut tmp) {
                Ok(0) => return Err("unexpected EOF during WebSocket handshake".to_string()),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("WebSocket handshake read error: {e}")),
            }
        };

        let (status, headers) = parse_status_and_headers(&buf[..header_end])?;
        if status != 101 {
            return Err(format!("expected HTTP 101 Switching Protocols, got {status}"));
        }
        let upgrade_ok = headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if !upgrade_ok {
            return Err("missing or invalid Upgrade: websocket header".to_string());
        }
        let connection_ok = headers
            .get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"));
        if !connection_ok {
            return Err("missing Connection: Upgrade header".to_string());
        }
        let accept = headers
            .get("sec-websocket-accept")
            .ok_or_else(|| "missing Sec-WebSocket-Accept header".to_string())?;
        if accept.trim() != expected_accept {
            return Err(format!(
                "Sec-WebSocket-Accept mismatch: expected '{expected_accept}', got '{}'",
                accept.trim()
            ));
        }

        let leftover = buf.split_off(header_end + 4);
        Ok(Self {
            stream,
            buf: leftover,
            fragmented_opcode: None,
            fragmented_payload: Vec::new(),
        })
    }

    pub fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send_frame(0x1, text.as_bytes())
    }

    pub fn send_binary(&mut self, data: &[u8]) -> Result<(), String> {
        self.send_frame(0x2, data)
    }

    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send_frame(0x9, payload)
    }

    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send_frame(0xA, payload)
    }

    pub fn close(&mut self) -> Result<(), String> {
        let code = 1000u16.to_be_bytes();
        match self.send_frame(0x8, &code) {
            Ok(()) => Ok(()),
            Err(e) if e.contains("BrokenPipe") || e.contains("ConnectionReset") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn read_message(&mut self) -> Result<WsMessage, String> {
        loop {
            let (fin, opcode, payload) = match self.read_raw_frame() {
                Ok(frame) => frame,
                Err(e) => {
                    self.fragmented_opcode = None;
                    self.fragmented_payload.clear();
                    return Err(e);
                }
            };
            match opcode {
                0x8 => {
                    self.fragmented_opcode = None;
                    self.fragmented_payload.clear();
                    let code = if payload.len() >= 2 {
                        Some(u16::from_be_bytes([payload[0], payload[1]]))
                    } else {
                        None
                    };
                    return Ok(WsMessage::Close(code));
                }
                0x9 => {
                    let _ = self.send_pong(&payload);
                    return Ok(WsMessage::Ping(payload));
                }
                0xA => {
                    return Ok(WsMessage::Pong(payload));
                }
                0x1 | 0x2 => {
                    if self.fragmented_opcode.is_some() {
                        self.fragmented_opcode = None;
                        self.fragmented_payload.clear();
                        return Err(
                            "received new data frame while fragmented message in progress"
                                .to_string(),
                        );
                    }
                    if fin {
                        return decode_data_message(opcode, payload);
                    }
                    self.fragmented_opcode = Some(opcode);
                    self.fragmented_payload = payload;
                }
                0x0 => {
                    let orig_opcode = match self.fragmented_opcode {
                        Some(op) => op,
                        None => {
                            self.fragmented_payload.clear();
                            return Err(
                                "received WebSocket continuation frame without initial frame"
                                    .to_string(),
                            );
                        }
                    };
                    self.fragmented_payload.extend_from_slice(&payload);
                    if fin {
                        self.fragmented_opcode = None;
                        let complete = std::mem::take(&mut self.fragmented_payload);
                        return decode_data_message(orig_opcode, complete);
                    }
                }
                other => {
                    self.fragmented_opcode = None;
                    self.fragmented_payload.clear();
                    return Err(format!("unsupported WebSocket opcode: 0x{other:02x}"));
                }
            }
        }
    }

    pub fn read_text(&mut self) -> Result<String, String> {
        loop {
            match self.read_message()? {
                WsMessage::Text(text) => return Ok(text),
                WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                WsMessage::Binary(b) => {
                    return Err(format!("expected WebSocket text frame, got {} binary bytes", b.len()));
                }
                WsMessage::Close(code) => {
                    return Err(format!("WebSocket closed before text frame arrived (code={code:?})"));
                }
            }
        }
    }

    pub fn read_json_envelope(&mut self) -> Result<WsEnvelope, String> {
        let text = self.read_text()?;
        serde_json::from_str(&text)
            .map_err(|e| format!("failed to parse WsEnvelope JSON: {e}; text={text}"))
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));

        let len = payload.len();
        if len <= 125 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }

        let mask = next_mask_key();
        frame.extend_from_slice(&mask);
        for (idx, byte) in payload.iter().enumerate() {
            frame.push(*byte ^ mask[idx % 4]);
        }

        self.stream
            .write_all(&frame)
            .map_err(|e| format!("failed to write WebSocket frame: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("failed to flush WebSocket frame: {e}"))?;
        Ok(())
    }

    fn read_raw_frame(&mut self) -> Result<(bool, u8, Vec<u8>), String> {
        let head = self.read_exact_bytes(2)?;
        let fin = (head[0] & 0x80) != 0;
        let opcode = head[0] & 0x0F;
        let masked = (head[1] & 0x80) != 0;
        let len7 = head[1] & 0x7F;

        let payload_len: usize = match len7 {
            0..=125 => len7 as usize,
            126 => {
                let ext = self.read_exact_bytes(2)?;
                u16::from_be_bytes([ext[0], ext[1]]) as usize
            }
            127 => {
                let ext = self.read_exact_bytes(8)?;
                let len64 = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
                usize::try_from(len64)
                    .map_err(|_| format!("WebSocket frame too large: {len64}"))?
            }
            _ => unreachable!(),
        };

        let mask_key = if masked {
            let k = self.read_exact_bytes(4)?;
            Some([k[0], k[1], k[2], k[3]])
        } else {
            None
        };

        let mut payload = self.read_exact_bytes(payload_len)?;
        if let Some(key) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= key[i % 4];
            }
        }

        Ok((fin, opcode, payload))
    }

    fn read_exact_bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() < n {
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => {
                    return Err(format!(
                        "unexpected EOF reading WebSocket frame (needed {n}, buffered {})",
                        self.buf.len()
                    ))
                }
                Ok(read_n) => self.buf.extend_from_slice(&tmp[..read_n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("WebSocket read error: {e}")),
            }
        }
        let out: Vec<u8> = self.buf.drain(..n).collect();
        Ok(out)
    }
}

fn decode_data_message(opcode: u8, payload: Vec<u8>) -> Result<WsMessage, String> {
    match opcode {
        0x1 => {
            let text = String::from_utf8(payload)
                .map_err(|e| format!("invalid UTF-8 in WebSocket text frame: {e}"))?;
            Ok(WsMessage::Text(text))
        }
        0x2 => Ok(WsMessage::Binary(payload)),
        other => Err(format!("unexpected data opcode 0x{other:02x}")),
    }
}

pub(crate) fn parse_ws_url(ws_url: &str) -> Result<(String, String), String> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("unsupported WebSocket URL (expected ws://): {ws_url}"))?;
    let (authority_part, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority_part.is_empty() {
        return Err(format!("missing host in WebSocket URL: {ws_url}"));
    }
    let authority =
        crate::http::normalize_authority_with_default_port(authority_part, 80, ws_url)?;
    let path = if path_part.is_empty() { "/" } else { path_part };
    Ok((authority, path.to_string()))
}

fn next_mask_key() -> [u8; 4] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5A5A_5A5A);
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos ^ (seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ u64::from(std::process::id());
    [
        (mixed & 0xFF) as u8,
        ((mixed >> 8) & 0xFF) as u8,
        ((mixed >> 16) & 0xFF) as u8,
        ((mixed >> 24) & 0xFF) as u8,
    ]
}

fn generate_ws_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut raw = [0u8; 16];
    let hi = (nanos as u64) ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let lo = ((nanos >> 64) as u64) ^ (u64::from(pid) << 32) ^ seq;
    raw[..8].copy_from_slice(&hi.to_le_bytes());
    raw[8..].copy_from_slice(&lo.to_le_bytes());
    base64_encode(&raw)
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value for a client `Sec-WebSocket-Key`.
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WS_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WS_GUID);
    let digest = sha1_digest(combined.as_bytes());
    base64_encode(&digest)
}

/// Pure-Rust RFC 3174 SHA-1 implementation (used strictly for RFC 6455 WebSocket handshake).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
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

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust RFC 4648 Base64 encoder.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
