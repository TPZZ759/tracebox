//! Pure-Rust RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) Initial Packet Decryptor,
//! Bounded Multi-Datagram `CRYPTO` Frame Reassembler, and Shared TLS 1.3 ClientHello
//! / PQC `X25519MLKEM768` (`0x11EC`) / BSD-3 Core `JA4` Parser.
//!
//! All crypto primitives (`aes 0.9`, `aes-gcm 0.11`, `hkdf 0.13`, `sha2 0.11`) are
//! dual-licensed `MIT OR Apache-2.0`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use aes::cipher::{Array as CipherArray, BlockCipherEncrypt, KeyInit as CipherKeyInit};
use aes::Aes128;
use aes_gcm::aead::{array::Array as AeadArray, Aead, Payload};
use aes_gcm::Aes128Gcm;
use hkdf::Hkdf;
use sha2::Sha256;

/// QUIC v1 (RFC 9001) version & Initial salt.
pub const QUIC_VERSION_V1: u32 = 0x0000_0001;
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v2 (RFC 9369) version & Initial salt.
pub const QUIC_VERSION_V2: u32 = 0x6b33_43cf;
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// IANA TLS NamedGroup codepoint for `X25519MLKEM768` hybrid post-quantum KEM.
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
/// Expected hybrid key share size for `X25519MLKEM768` (`1184` ML-KEM-768 + `32` X25519).
pub const X25519_MLKEM768_SHARE_BYTES: usize = 1216;

/// Bounded per-stream reassembly cap (8 KB) & active stream cap (256).
pub const REASSEMBLY_MAX_BYTES: usize = 8192;
pub const REASSEMBLY_MAX_STREAMS: usize = 256;
pub const REASSEMBLY_IDLE_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub sni: Option<String>,
    pub ja4: String,
    pub tls_version: String,
    pub alpn: Option<String>,
    pub pqc_x25519mlkem768: bool,
    pub pqc_key_share_bytes: Option<usize>,
    pub supported_groups: Vec<u16>,
}

#[inline]
pub fn is_grease(val: u16) -> bool {
    (val & 0x0F0F) == 0x0A0A && ((val >> 8) == (val & 0xFF))
}

pub fn sha256_trunc12(input: &str) -> String {
    use sha2::Digest;
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn tls_ver_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn tls_ver_label(code: &str) -> &'static str {
    match code {
        "13" => "TLS 1.3",
        "12" => "TLS 1.2",
        "11" => "TLS 1.1",
        "10" => "TLS 1.0",
        "s3" => "SSL 3.0",
        _ => "TLS",
    }
}

fn format_ja4_alpn(proto: &str) -> String {
    let bytes = proto.as_bytes();
    if bytes.is_empty() {
        return "00".to_string();
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        format!("{:x}{:x}", (first >> 4) & 0x0F, last & 0x0F)
    }
}

/// Shared TLS `ClientHello` handshake parser (`0x01 <u24 len> ...`).
///
/// Accepts raw TLS Handshake message bytes (without the 5-byte TLS record header),
/// making it usable identically by TCP record-based TLS (`transport = 't'`) and
/// QUIC `CRYPTO` frame-based TLS (`transport = 'q'`).
pub fn parse_tls_client_hello_handshake(
    hs: &[u8],
    transport: char,
) -> Option<TlsClientHelloInfo> {
    // Handshake header (4) + legacy_version (2) + random (32) = 38 bytes minimum
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }

    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = if hs_len >= 34 && 4 + hs_len <= hs.len() {
        4 + hs_len
    } else {
        hs.len()
    };
    let buf = &hs[..end];

    let mut version_code = tls_ver_code(u16::from_be_bytes([buf[4], buf[5]]));
    let mut pos = 38usize;
    if pos >= buf.len() {
        return None;
    }

    // Session ID
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > buf.len() {
        return None;
    }

    // Cipher Suites
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > buf.len() {
        return None;
    }

    let mut ciphers: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i + 1 < cs_len {
        let c = u16::from_be_bytes([buf[pos + i], buf[pos + i + 1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
        i += 2;
    }
    pos += cs_len;

    // Compression Methods
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let mut sni: Option<String> = None;
    let mut alpn_raw: Option<String> = None;
    let mut alpn_code = String::from("00");
    let mut ext_types: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut supported_groups: Vec<u16> = Vec::new();
    let mut pqc_x25519mlkem768 = false;
    let mut pqc_key_share_bytes: Option<usize> = None;

    if pos + 2 <= buf.len() {
        let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(buf.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let body = &buf[pos..pos + ext_len];

            if !is_grease(ext_type) {
                ext_types.push(ext_type);
            }

            match ext_type {
                // Server Name Indication (0x0000)
                0x0000 if body.len() >= 5 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let list_end = (2 + list_len).min(body.len());
                    let mut p = 2usize;
                    while p + 3 <= list_end {
                        let name_type = body[p];
                        let name_len = u16::from_be_bytes([body[p + 1], body[p + 2]]) as usize;
                        p += 3;
                        if p + name_len > list_end {
                            break;
                        }
                        if name_type == 0 && name_len > 0 {
                            if let Ok(host) = std::str::from_utf8(&body[p..p + name_len]) {
                                let clean = host.trim();
                                if !clean.is_empty()
                                    && clean.bytes().all(|b| b.is_ascii_graphic())
                                {
                                    sni = Some(clean.to_string());
                                    break;
                                }
                            }
                        }
                        p += name_len;
                    }
                }
                // ALPN (0x0010)
                0x0010 if body.len() >= 3 => {
                    let first_len = body[2] as usize;
                    if first_len > 0 && 3 + first_len <= body.len() {
                        if let Ok(proto) = std::str::from_utf8(&body[3..3 + first_len]) {
                            alpn_code = format_ja4_alpn(proto);
                            alpn_raw = Some(proto.to_string());
                        }
                    }
                }
                // Supported Versions (0x002b)
                0x002b if body.len() >= 3 => {
                    let list_len = body[0] as usize;
                    let list_end = (1 + list_len).min(body.len());
                    let mut best = 0u16;
                    let mut j = 1usize;
                    while j + 1 < list_end {
                        let v = u16::from_be_bytes([body[j], body[j + 1]]);
                        if !is_grease(v) && v > best && v <= 0x0304 {
                            best = v;
                        }
                        j += 2;
                    }
                    if best != 0 {
                        version_code = tls_ver_code(best);
                    }
                }
                // Signature Algorithms (0x000d)
                0x000d if body.len() >= 4 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let list_end = (2 + list_len).min(body.len());
                    let mut j = 2usize;
                    while j + 1 < list_end {
                        sig_algs.push(u16::from_be_bytes([body[j], body[j + 1]]));
                        j += 2;
                    }
                }
                // Supported Groups (0x000a)
                0x000a if body.len() >= 4 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let list_end = (2 + list_len).min(body.len());
                    let mut j = 2usize;
                    while j + 1 < list_end {
                        let g = u16::from_be_bytes([body[j], body[j + 1]]);
                        if !is_grease(g) {
                            supported_groups.push(g);
                            if g == GROUP_X25519_MLKEM768 {
                                pqc_x25519mlkem768 = true;
                            }
                        }
                        j += 2;
                    }
                }
                // Key Share (0x0033)
                0x0033 if body.len() >= 2 => {
                    let shares_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let shares_end = (2 + shares_len).min(body.len());
                    let mut j = 2usize;
                    while j + 4 <= shares_end {
                        let group = u16::from_be_bytes([body[j], body[j + 1]]);
                        let ke_len = u16::from_be_bytes([body[j + 2], body[j + 3]]) as usize;
                        j += 4;
                        if j + ke_len > shares_end {
                            break;
                        }
                        if group == GROUP_X25519_MLKEM768 {
                            pqc_x25519mlkem768 = true;
                            pqc_key_share_bytes = Some(ke_len);
                        }
                        j += ke_len;
                    }
                }
                _ => {}
            }

            pos += ext_len;
        }
    }

    let sni_char = if sni.is_some() { 'd' } else { 'i' };
    let c_cnt = ciphers.len().min(99);
    let e_cnt = ext_types.len().min(99);
    let ja4_a = format!("{transport}{version_code}{sni_char}{c_cnt:02}{e_cnt:02}{alpn_code}");

    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let cs_str = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_trunc12(&cs_str);

    let mut filtered_exts: Vec<u16> = ext_types
        .into_iter()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    filtered_exts.sort_unstable();
    let ext_str = filtered_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_str = sig_algs
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let c_input = if sig_str.is_empty() {
        ext_str
    } else if ext_str.is_empty() {
        format!("_{sig_str}")
    } else {
        format!("{ext_str}_{sig_str}")
    };
    let ja4_c = sha256_trunc12(&c_input);

    Some(TlsClientHelloInfo {
        sni,
        ja4: format!("{ja4_a}_{ja4_b}_{ja4_c}"),
        tls_version: tls_ver_label(version_code).to_string(),
        alpn: alpn_raw,
        pqc_x25519mlkem768,
        pqc_key_share_bytes,
        supported_groups,
    })
}

// ============================================================================
// RFC 9001 / RFC 9369 QUIC Initial Key Derivation & AEAD Decryption
// ============================================================================

#[derive(Debug, Clone)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let label_len = 6usize.checked_add(label.len())?;
    if label_len > 255 || out.len() > u16::MAX as usize {
        return None;
    }
    let mut info = Vec::with_capacity(4 + label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    prk.expand(&info, out).ok()
}

pub fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let (salt, key_lbl, iv_lbl, hp_lbl): (&[u8; 20], &[u8], &[u8], &[u8]) = match version {
        QUIC_VERSION_V1 => (&QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_VERSION_V2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key",
            b"quicv2 iv",
            b"quicv2 hp",
        ),
        _ => return None,
    };

    let (_, initial_prk) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_secret)?;

    let cis_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&cis_hkdf, key_lbl, &mut key)?;
    hkdf_expand_label(&cis_hkdf, iv_lbl, &mut iv)?;
    hkdf_expand_label(&cis_hkdf, hp_lbl, &mut hp)?;

    Some(QuicInitialKeys { key, iv, hp })
}

pub fn read_quic_varint(buf: &[u8], offset: &mut usize) -> Option<u64> {
    if *offset >= buf.len() {
        return None;
    }
    let first = buf[*offset];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *offset + len > buf.len() {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for b in &buf[*offset + 1..*offset + len] {
        val = (val << 8) | (*b as u64);
    }
    *offset += len;
    Some(val)
}

#[derive(Debug, Clone)]
pub struct DecryptedQuicInitial {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub packet_number: u64,
    pub crypto_chunks: Vec<(u64, Vec<u8>)>,
}

/// Checks if a UDP datagram looks like a QUIC v1 or v2 Initial Long Header packet.
#[inline]
pub fn is_quic_initial_candidate(pkt: &[u8]) -> bool {
    if pkt.len() < 24 || (pkt[0] & 0x80) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let pkt_type = (pkt[0] & 0x30) >> 4;
    (version == QUIC_VERSION_V1 && pkt_type == 0) || (version == QUIC_VERSION_V2 && pkt_type == 1)
}

/// Decrypts the first QUIC v1/v2 Initial packet in a UDP datagram (supporting coalesced packets)
/// and extracts any `CRYPTO` (`0x06`) frame chunks `(offset, bytes)`.
pub fn decrypt_quic_initial_packet(pkt: &[u8]) -> Result<DecryptedQuicInitial, &'static str> {
    if pkt.len() < 24 {
        return Err("quic_packet_too_short");
    }
    if (pkt[0] & 0x80) == 0 {
        return Err("not_long_header");
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let pkt_type = (pkt[0] & 0x30) >> 4;
    match (version, pkt_type) {
        (QUIC_VERSION_V1, 0) | (QUIC_VERSION_V2, 1) => {}
        _ => return Err("not_quic_v1_v2_initial"),
    }

    let mut pos = 5usize;
    let dcid_len = *pkt.get(pos).ok_or("truncated_dcid_len")? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len >= pkt.len() {
        return Err("invalid_dcid");
    }
    let dcid = pkt[pos..pos + dcid_len].to_vec();
    pos += dcid_len;

    let scid_len = *pkt.get(pos).ok_or("truncated_scid_len")? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > pkt.len() {
        return Err("invalid_scid");
    }
    pos += scid_len;

    let token_len = read_quic_varint(pkt, &mut pos).ok_or("invalid_token_len")? as usize;
    if pos + token_len > pkt.len() {
        return Err("truncated_token");
    }
    pos += token_len;

    let payload_len = read_quic_varint(pkt, &mut pos).ok_or("invalid_payload_len")? as usize;
    let pn_offset = pos;
    if payload_len < 20 || pn_offset + payload_len > pkt.len() {
        return Err("truncated_quic_payload");
    }

    let sample_start = pn_offset + 4;
    if sample_start + 16 > pkt.len() {
        return Err("truncated_hp_sample");
    }

    let keys = derive_client_initial_keys(version, &dcid).ok_or("key_derivation_failed")?;

    // Header protection removal (AES-128-ECB over 16-byte sample)
    let hp_cipher = Aes128::new(&CipherArray::from(keys.hp));
    let mut mask = CipherArray::from({
        let mut s = [0u8; 16];
        s.copy_from_slice(&pkt[sample_start..sample_start + 16]);
        s
    });
    hp_cipher.encrypt_block(&mut mask);

    let first_byte = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_byte & 0x03) as usize) + 1;
    if pn_offset + pn_len + 16 > pn_offset + payload_len {
        return Err("invalid_pn_or_tag_bounds");
    }

    let mut pn_bytes = [0u8; 4];
    for i in 0..pn_len {
        pn_bytes[i] = pkt[pn_offset + i] ^ mask[1 + i];
    }
    let mut packet_number = 0u64;
    for b in &pn_bytes[..pn_len] {
        packet_number = (packet_number << 8) | (*b as u64);
    }

    // Reconstruct unprotected header AAD
    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.push(first_byte);
    aad.extend_from_slice(&pkt[1..pn_offset]);
    aad.extend_from_slice(&pn_bytes[..pn_len]);

    // Nonce = iv XOR padded packet number
    let mut nonce = keys.iv;
    for i in 0..pn_len {
        nonce[12 - pn_len + i] ^= pn_bytes[i];
    }

    let ct_start = pn_offset + pn_len;
    let ct_end = pn_offset + payload_len;
    let aead = Aes128Gcm::new(&AeadArray::from(keys.key));
    let plaintext = aead
        .decrypt(
            &AeadArray::from(nonce),
            Payload {
                msg: &pkt[ct_start..ct_end],
                aad: &aad,
            },
        )
        .map_err(|_| "aead_decrypt_failed")?;

    let crypto_chunks = parse_quic_crypto_frames(&plaintext);
    Ok(DecryptedQuicInitial {
        version,
        dcid,
        packet_number,
        crypto_chunks,
    })
}

fn parse_quic_crypto_frames(plain: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos < plain.len() {
        let Some(frame_type) = read_quic_varint(plain, &mut pos) else {
            break;
        };
        match frame_type {
            // PADDING (0x00) & PING (0x01)
            0x00 | 0x01 => {}
            // ACK (0x02 / 0x03)
            0x02 | 0x03 => {
                let Some(_) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let Some(_) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let Some(ack_range_cnt) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let Some(_) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let mut ok = true;
                for _ in 0..ack_range_cnt.min(64) {
                    if read_quic_varint(plain, &mut pos).is_none()
                        || read_quic_varint(plain, &mut pos).is_none()
                    {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        if read_quic_varint(plain, &mut pos).is_none() {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                }
            }
            // CRYPTO (0x06)
            0x06 => {
                let Some(offset) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let Some(len) = read_quic_varint(plain, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > plain.len() {
                    break;
                }
                chunks.push((offset, plain[pos..pos + len].to_vec()));
                pos += len;
            }
            // CONNECTION_CLOSE (0x1c / 0x1d)
            0x1c | 0x1d => break,
            _ => break,
        }
    }
    chunks
}

// ============================================================================
// Bounded Multi-Datagram QUIC CRYPTO Reassembler (`8192` B, `256` streams, 15s)
// ============================================================================

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct QuicStreamKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub dcid: Vec<u8>,
}

struct QuicCryptoStream {
    buf: Vec<u8>,
    /// Sorted, disjoint half-open intervals `[start, end)` covered in `buf`.
    ranges: Vec<(usize, usize)>,
    total_stored: usize,
    contributing_chunks: usize,
    last_updated: Instant,
    emitted: bool,
}

impl QuicCryptoStream {
    fn new(now: Instant) -> Self {
        Self {
            buf: Vec::new(),
            ranges: Vec::new(),
            total_stored: 0,
            contributing_chunks: 0,
            last_updated: now,
            emitted: false,
        }
    }

    /// Inserts `[start, start + data.len())` into `buf` only for uncovered positions
    /// and coalesces `ranges`, updating `total_stored` to the unique covered byte count.
    fn merge_chunk(&mut self, start: usize, data: &[u8]) {
        let end = start + data.len();
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }

        let mut pos = start;
        let mut added_new_bytes = false;
        for &(r_start, r_end) in &self.ranges {
            if r_end <= pos {
                continue;
            }
            if r_start >= end {
                break;
            }
            if pos < r_start {
                let write_end = r_start.min(end);
                self.buf[pos..write_end].copy_from_slice(&data[(pos - start)..(write_end - start)]);
                added_new_bytes = true;
            }
            pos = pos.max(r_end).min(end);
            if pos >= end {
                break;
            }
        }
        if pos < end {
            self.buf[pos..end].copy_from_slice(&data[(pos - start)..(end - start)]);
            added_new_bytes = true;
        }

        if added_new_bytes {
            self.contributing_chunks = self.contributing_chunks.saturating_add(1);
        }

        self.ranges.push((start, end));
        self.ranges.sort_unstable_by_key(|r| (r.0, r.1));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.ranges = merged;
        self.total_stored = self.ranges.iter().map(|(s, e)| e - s).sum();
    }

    fn contiguous_prefix_len(&self) -> usize {
        match self.ranges.first() {
            Some(&(0, end)) => end,
            _ => 0,
        }
    }
}

pub struct QuicCryptoReassembler {
    streams: HashMap<QuicStreamKey, QuicCryptoStream>,
    pub overflow_drops: u64,
}

impl Default for QuicCryptoReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicCryptoReassembler {
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            overflow_drops: 0,
        }
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.streams
            .retain(|_, s| now.saturating_duration_since(s.last_updated) <= REASSEMBLY_IDLE_TTL);
    }

    /// Inserts decrypted `CRYPTO` chunks and returns `(TlsClientHelloInfo, was_multi_packet)`
    /// once a full `ClientHello` handshake is contiguous from offset `0`.
    pub fn insert_chunks(
        &mut self,
        key: QuicStreamKey,
        chunks: &[(u64, Vec<u8>)],
    ) -> Option<(TlsClientHelloInfo, bool)> {
        if chunks.is_empty() {
            return None;
        }
        let now = Instant::now();
        self.prune_expired(now);

        if !self.streams.contains_key(&key) && self.streams.len() >= REASSEMBLY_MAX_STREAMS {
            if let Some(oldest_key) = self
                .streams
                .iter()
                .min_by_key(|(_, v)| v.last_updated)
                .map(|(k, _)| k.clone())
            {
                self.streams.remove(&oldest_key);
            }
        }

        let stream = self
            .streams
            .entry(key.clone())
            .or_insert_with(|| QuicCryptoStream::new(now));
        stream.last_updated = now;
        if stream.emitted {
            return None;
        }

        for (offset, data) in chunks {
            if data.is_empty() {
                continue;
            }
            let Ok(start) = usize::try_from(*offset) else {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                self.streams.remove(&key);
                return None;
            };
            let Some(end) = start.checked_add(data.len()) else {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                self.streams.remove(&key);
                return None;
            };
            if end > REASSEMBLY_MAX_BYTES {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                self.streams.remove(&key);
                return None;
            }
            stream.merge_chunk(start, data);
            if stream.total_stored > REASSEMBLY_MAX_BYTES {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                self.streams.remove(&key);
                return None;
            }
        }

        let contig_len = stream.contiguous_prefix_len();
        if contig_len < 4 || stream.buf[0] != 0x01 {
            return None;
        }
        let expected_hs_len = ((stream.buf[1] as usize) << 16)
            | ((stream.buf[2] as usize) << 8)
            | (stream.buf[3] as usize);
        let needed = 4usize.saturating_add(expected_hs_len);
        if needed > REASSEMBLY_MAX_BYTES {
            self.overflow_drops = self.overflow_drops.saturating_add(1);
            self.streams.remove(&key);
            return None;
        }
        if contig_len < needed {
            return None;
        }

        let was_multi = stream.contributing_chunks > 1;
        let info = parse_tls_client_hello_handshake(&stream.buf[..needed], 'q')?;
        stream.emitted = true;
        self.streams.remove(&key);
        Some((info, was_multi))
    }
}

/// Test/synthetic helper to build a valid encrypted QUIC v1 or v2 Initial packet.
pub fn build_encrypted_quic_initial_packet(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    packet_number: u32,
    crypto_frames: &[(u64, &[u8])],
    min_datagram_len: usize,
) -> Option<Vec<u8>> {
    let keys = derive_client_initial_keys(version, dcid)?;
    let first_byte_base: u8 = match version {
        QUIC_VERSION_V1 => 0xC0 | 0x01, // Long header, Fixed=1, Type=0 (Initial), PNLen=2 bytes
        QUIC_VERSION_V2 => 0xD0 | 0x01, // Long header, Fixed=1, Type=1 (Initial), PNLen=2 bytes
        _ => return None,
    };
    let pn_len = 2usize;
    let pn_bytes = [((packet_number >> 8) & 0xff) as u8, (packet_number & 0xff) as u8];

    // Encode CRYPTO frames
    let mut plain = Vec::new();
    for (offset, data) in crypto_frames {
        plain.push(0x06);
        encode_quic_varint(*offset, &mut plain);
        encode_quic_varint(data.len() as u64, &mut plain);
        plain.extend_from_slice(data);
    }
    // Ensure at least 4 bytes before sample + AEAD tag
    while plain.len() < 4 {
        plain.push(0x00);
    }

    // Pad to min_datagram_len if requested (standard QUIC Initial is >= 1200 bytes)
    let header_prefix_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2; // 2-byte length varint
    let target_plain = min_datagram_len.saturating_sub(header_prefix_len + pn_len + 16);
    if plain.len() < target_plain {
        plain.resize(target_plain, 0x00);
    }

    let payload_len = pn_len + plain.len() + 16;
    let mut aad = Vec::new();
    aad.push(first_byte_base);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.push(dcid.len() as u8);
    aad.extend_from_slice(dcid);
    aad.push(scid.len() as u8);
    aad.extend_from_slice(scid);
    aad.push(0x00); // token length = 0
    // 2-byte QUIC varint for payload_len
    let len_encoded = (0x4000u16 | (payload_len as u16)).to_be_bytes();
    aad.extend_from_slice(&len_encoded);
    let pn_offset = aad.len();
    aad.extend_from_slice(&pn_bytes);

    let mut nonce = keys.iv;
    nonce[10] ^= pn_bytes[0];
    nonce[11] ^= pn_bytes[1];

    let aead = Aes128Gcm::new(&AeadArray::from(keys.key));
    let ct = aead
        .encrypt(
            &AeadArray::from(nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .ok()?;

    let mut pkt = aad;
    pkt.extend_from_slice(&ct);

    // Apply header protection
    let sample_start = pn_offset + 4;
    let hp_cipher = Aes128::new(&CipherArray::from(keys.hp));
    let mut mask = CipherArray::from({
        let mut s = [0u8; 16];
        s.copy_from_slice(&pkt[sample_start..sample_start + 16]);
        s
    });
    hp_cipher.encrypt_block(&mut mask);

    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];

    Some(pkt)
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16384 {
        let v = 0x4000u16 | (val as u16);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = 0x8000_0000u32 | (val as u32);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

#[cfg(test)]
pub(crate) fn build_synthetic_tls_client_hello_handshake(
    sni: &str,
    alpn: &str,
    pqc_key_share_len: Option<usize>,
) -> Vec<u8> {
    let mut exts = Vec::new();
    // 1. SNI (0x0000)
    if !sni.is_empty() {
        let sni_b = sni.as_bytes();
        let entry_len = 3 + sni_b.len();
        let mut body = Vec::new();
        body.extend_from_slice(&(entry_len as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_b);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&body);
    }
    // 2. Supported Versions (0x002b -> TLS 1.3 0x0304)
    {
        let body = [0x02u8, 0x03, 0x04];
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&body);
    }
    // 3. ALPN (0x0010)
    if !alpn.is_empty() {
        let ab = alpn.as_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(&((1 + ab.len()) as u16).to_be_bytes());
        body.push(ab.len() as u8);
        body.extend_from_slice(ab);
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&body);
    }
    // 4. Signature Algorithms (0x000d)
    {
        let body = [0x00u8, 0x04, 0x04, 0x03, 0x08, 0x04];
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&body);
    }
    // 5. Supported Groups + Key Share (with optional PQC X25519MLKEM768)
    if let Some(ke_len) = pqc_key_share_len {
        let sg_body = [0x00u8, 0x04, 0x11, 0xec, 0x00, 0x1d];
        exts.extend_from_slice(&0x000au16.to_be_bytes());
        exts.extend_from_slice(&(sg_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sg_body);

        let mut ks_body = Vec::with_capacity(2 + 4 + ke_len);
        ks_body.extend_from_slice(&((4 + ke_len) as u16).to_be_bytes());
        ks_body.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        ks_body.extend_from_slice(&(ke_len as u16).to_be_bytes());
        ks_body.resize(2 + 4 + ke_len, 0x42);
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(ks_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks_body);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&0x0006u16.to_be_bytes()); // cipher suites len
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let l = body.len() as u32;
    hs.push(((l >> 16) & 0xff) as u8);
    hs.push(((l >> 8) & 0xff) as u8);
    hs.push((l & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn quic_v1_initial_decrypts_and_extracts_ja4_q13d() {
        let hs = build_synthetic_tls_client_hello_handshake("quic.example.org", "h3", None);
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let scid = [0x11, 0x22, 0x33, 0x44];
        let pkt = build_encrypted_quic_initial_packet(
            QUIC_VERSION_V1,
            &dcid,
            &scid,
            1,
            &[(0, &hs)],
            1200,
        )
        .expect("encrypt v1 initial");

        assert!(is_quic_initial_candidate(&pkt));
        let dec = decrypt_quic_initial_packet(&pkt).expect("decrypt v1 initial");
        assert_eq!(dec.version, QUIC_VERSION_V1);
        assert_eq!(dec.packet_number, 1);

        let mut reasm = QuicCryptoReassembler::new();
        let key = QuicStreamKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 51000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
            dcid: dec.dcid.clone(),
        };
        let (info, multi) = reasm
            .insert_chunks(key, &dec.crypto_chunks)
            .expect("client hello parsed");
        assert!(!multi);
        assert_eq!(info.sni.as_deref(), Some("quic.example.org"));
        assert!(info.ja4.starts_with("q13d"));
        assert!(info.ja4.contains("h3_"));
    }

    #[test]
    fn quic_v2_initial_decrypts_rfc9369_and_reassembles_out_of_order_pqc_mlkem768() {
        let hs = build_synthetic_tls_client_hello_handshake(
            "pqc-v2.example.net",
            "h3",
            Some(X25519_MLKEM768_SHARE_BYTES),
        );
        assert!(hs.len() > 1250, "PQC ClientHello must exceed single MTU payload");
        let mid = hs.len() / 2;
        let part1 = &hs[..mid];
        let part2 = &hs[mid..];

        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let scid = [0x55, 0x66];

        let pkt1 = build_encrypted_quic_initial_packet(
            QUIC_VERSION_V2,
            &dcid,
            &scid,
            0,
            &[(0, part1)],
            1200,
        )
        .expect("encrypt v2 chunk 1");
        let pkt2 = build_encrypted_quic_initial_packet(
            QUIC_VERSION_V2,
            &dcid,
            &scid,
            1,
            &[(mid as u64, part2)],
            1200,
        )
        .expect("encrypt v2 chunk 2");

        // Deliver out-of-order (chunk 2 before chunk 1)
        let d2 = decrypt_quic_initial_packet(&pkt2).expect("decrypt v2 #2");
        let d1 = decrypt_quic_initial_packet(&pkt1).expect("decrypt v2 #1");
        assert_eq!(d1.version, QUIC_VERSION_V2);
        assert_eq!(d2.version, QUIC_VERSION_V2);

        let mut reasm = QuicCryptoReassembler::new();
        let key = QuicStreamKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            src_port: 54321,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
            dcid: dcid.to_vec(),
        };
        assert!(reasm.insert_chunks(key.clone(), &d2.crypto_chunks).is_none());
        let (info, multi) = reasm
            .insert_chunks(key, &d1.crypto_chunks)
            .expect("reassembled PQC ClientHello");
        assert!(multi);
        assert_eq!(info.sni.as_deref(), Some("pqc-v2.example.net"));
        assert!(info.pqc_x25519mlkem768);
        assert_eq!(info.pqc_key_share_bytes, Some(X25519_MLKEM768_SHARE_BYTES));
        assert!(info.supported_groups.contains(&GROUP_X25519_MLKEM768));
        assert!(info.ja4.starts_with("q13d"));
    }

    #[test]
    fn quic_crypto_reassembler_rejects_oversized_payload_beyond_8kb_cap() {
        let mut reasm = QuicCryptoReassembler::new();
        let key = QuicStreamKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            src_port: 40000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            dst_port: 443,
            dcid: vec![1, 2, 3, 4],
        };
        let oversized = vec![0xAAu8; REASSEMBLY_MAX_BYTES + 128];
        assert!(reasm.insert_chunks(key, &[(0, oversized)]).is_none());
        assert_eq!(reasm.overflow_drops, 1);
        assert_eq!(reasm.active_stream_count(), 0);
    }

    #[test]
    fn quic_crypto_reassembler_handles_smaller_overlapping_retransmit_and_duplicate_flood() {
        let hs = build_synthetic_tls_client_hello_handshake(
            "overlap-quic.example.org",
            "h3",
            Some(X25519_MLKEM768_SHARE_BYTES),
        );
        assert!(hs.len() > 1200);

        // (a) Smaller overlapping retransmit at offset 0 must NOT clobber [100..600]
        let mut reasm = QuicCryptoReassembler::new();
        let key_a = QuicStreamKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            src_port: 49001,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
            dcid: vec![1, 2, 3, 4],
        };
        assert!(reasm
            .insert_chunks(key_a.clone(), &[(0, hs[..600].to_vec())])
            .is_none());
        assert!(reasm
            .insert_chunks(key_a.clone(), &[(0, hs[..100].to_vec())])
            .is_none());
        let (info_a, multi_a) = reasm
            .insert_chunks(key_a, &[(600, hs[600..].to_vec())])
            .expect("overlapping smaller retransmit must not corrupt stream");
        assert!(multi_a);
        assert_eq!(info_a.sni.as_deref(), Some("overlap-quic.example.org"));
        assert!(info_a.pqc_x25519mlkem768);
        assert_eq!(reasm.overflow_drops, 0);

        // (b) 7 identical retransmissions of (0, &hs[..1200]) must NOT trip overflow_drops
        let key_b = QuicStreamKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
            src_port: 49002,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
            dcid: vec![5, 6, 7, 8],
        };
        for _ in 0..7 {
            assert!(reasm
                .insert_chunks(key_b.clone(), &[(0, hs[..1200].to_vec())])
                .is_none());
        }
        assert_eq!(reasm.overflow_drops, 0);
        let (info_b, multi_b) = reasm
            .insert_chunks(key_b, &[(1200, hs[1200..].to_vec())])
            .expect("tail arrival after 7 retransmits must reassemble cleanly");
        assert!(multi_b);
        assert_eq!(info_b.sni.as_deref(), Some("overlap-quic.example.org"));
        assert_eq!(reasm.overflow_drops, 0);
    }
}
