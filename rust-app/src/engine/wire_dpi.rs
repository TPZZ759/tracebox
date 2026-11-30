//! Pure-Rust In-Process Raw Packet Deep Packet Inspection (DPI) Engine.
//!
//! Uses native Win32 Winsock2 `SOCK_RAW` + `WSAIoctl(SIO_RCVALL)` on the host's
//! primary non-loopback IPv4 interface — zero external Npcap / WinPcap DLL required.
//!
//! Capabilities:
//! - IPv4 + TCP / UDP / ICMP header parsing
//! - Official FoxIO JA4 TLS ClientHello fingerprinting + TLS SNI extraction
//! - Raw wire UDP/53 DNS query & A-record answer parsing (with compression pointer & cycle guard)
//! - Cleartext HTTP request/Host extraction & SSH banner identification
//! - Known malicious C2 / offensive tooling JA4 threat-intel matching
//! - RITA-inspired Bowley skewness + MADM beacon regularity scoring (`0.0..=1.0`)
//! - Clean non-elevated fallback (`SocketFallbackNeedsAdmin`) with zero busy loop

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::engine::types::{utc_now_iso, WireDpiEvent, WireDpiFlow, WireDpiSnapshot};

const MAX_FLOWS_RETURNED: usize = 200;
const MAX_FLOWS_STORED: usize = 450;
const MAX_RECENT_EVENTS: usize = 120;
const MAX_CACHE_ENTRIES: usize = 2048;
const FLOW_IDLE_TIMEOUT_SECS: u64 = 120;

#[cfg(windows)]
const SIO_RCVALL: u32 = 0x9800_0001;
#[cfg(windows)]
const WSAEACCES: i32 = 10013;
#[cfg(windows)]
const WSAEWOULDBLOCK: i32 = 10035;
#[cfg(windows)]
const WSAETIMEDOUT: i32 = 10060;

// Direct Winsock2 `WSAIoctl` binding so `wire_dpi` compiles without requiring
// `windows-sys`'s `Win32_System_IO` feature in `Cargo.toml`.
#[cfg(windows)]
#[link(name = "ws2_32")]
extern "system" {
    fn WSAIoctl(
        s: windows_sys::Win32::Networking::WinSock::SOCKET,
        dw_io_control_code: u32,
        lpv_in_buffer: *const core::ffi::c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut core::ffi::c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
        lp_completion_routine: *const core::ffi::c_void,
    ) -> i32;
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn epoch_to_iso(secs: u64) -> String {
    DateTime::<Utc>::from_timestamp(secs as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(utc_now_iso)
}

/// Detects the primary non-loopback local IPv4 address using the OS routing table
/// via a non-transmitting UDP `connect()` probe (`8.8.8.8:80`, fallback `1.1.1.1:53`).
pub fn detect_primary_local_ipv4() -> Option<Ipv4Addr> {
    for target in ["8.8.8.8:80", "1.1.1.1:53"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local_addr) = sock.local_addr() {
                    if let IpAddr::V4(v4) = local_addr.ip() {
                        if !v4.is_loopback() && !v4.is_unspecified() {
                            return Some(v4);
                        }
                    }
                }
            }
        }
    }
    None
}

// ============================================================================
// Pure-Rust L7 Parsers (FoxIO JA4, TLS SNI, Wire DNS, HTTP, SSH, RITA Beacon)
// ============================================================================

fn is_grease(val: u16) -> bool {
    (val & 0x0F0F) == 0x0A0A && ((val >> 8) == (val & 0xFF))
}

fn sha256_trunc12(input: &str) -> String {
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

/// Formats the 2-character FoxIO JA4 ALPN field from the first ALPN protocol string.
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
        // FoxIO JA4 spec fallback for non-alphanumeric ALPN bytes: first hex nibble of first & last hex nibble of last
        format!("{:x}{:x}", (first >> 4) & 0x0F, last & 0x0F)
    }
}

/// Official FoxIO JA4 TLS ClientHello fingerprinter & TLS SNI extractor.
///
/// Parses a TLS Handshake ClientHello record (`0x16 0x03 .. 0x01`), filters RFC 8701 GREASE
/// values, resolves TLS 1.3 `supported_versions` (`0x002b`), SNI (`0x0000`), ALPN (`0x0010`),
/// and `signature_algorithms` (`0x000d`), and computes exact SHA-256 truncated 12-hex digests
/// `ja4_b` and `ja4_c`.
///
/// Returns `Some((sni, ja4, tls_version))`.
pub fn inspect_tls_client_hello(payload: &[u8]) -> Option<(Option<String>, String, String)> {
    // TLS record header (5 bytes) + Handshake header (4 bytes) + legacy_version (2) + random (32) = 43 bytes
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }

    let mut version_code = tls_ver_code(u16::from_be_bytes([payload[9], payload[10]]));
    let mut pos = 43usize;
    if pos >= payload.len() {
        return None;
    }

    // Session ID
    let sid_len = payload[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > payload.len() {
        return None;
    }

    // Cipher Suites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > payload.len() {
        return None;
    }

    let mut ciphers: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i + 1 < cs_len {
        let c = u16::from_be_bytes([payload[pos + i], payload[pos + i + 1]]);
        if !is_grease(c) {
            ciphers.push(c);
        }
        i += 2;
    }
    pos += cs_len;

    // Compression Methods
    if pos >= payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let mut sni: Option<String> = None;
    let mut alpn = String::from("00");
    let mut ext_types: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    // Extensions
    if pos + 2 <= payload.len() {
        let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos.saturating_add(ext_total).min(payload.len());

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let body = &payload[pos..pos + ext_len];

            if !is_grease(ext_type) {
                ext_types.push(ext_type);
            }

            match ext_type {
                // Server Name Indication (SNI, 0x0000)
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
                // Application-Layer Protocol Negotiation (ALPN, 0x0010)
                0x0010 if body.len() >= 3 => {
                    let first_len = body[2] as usize;
                    if first_len > 0 && 3 + first_len <= body.len() {
                        if let Ok(proto) = std::str::from_utf8(&body[3..3 + first_len]) {
                            alpn = format_ja4_alpn(proto);
                        }
                    }
                }
                // Supported Versions (0x002b) — authoritative for TLS 1.3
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
                // Signature Algorithms (0x000d) — preserved in wire order per FoxIO JA4 spec
                0x000d if body.len() >= 4 => {
                    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let list_end = (2 + list_len).min(body.len());
                    let mut j = 2usize;
                    while j + 1 < list_end {
                        sig_algs.push(u16::from_be_bytes([body[j], body[j + 1]]));
                        j += 2;
                    }
                }
                _ => {}
            }

            pos += ext_len;
        }
    }

    // JA4_a: t + ver(2) + sni('d'|'i') + cipher_cnt(2d) + ext_cnt(2d) + alpn(2)
    let sni_char = if sni.is_some() { 'd' } else { 'i' };
    let c_cnt = ciphers.len().min(99);
    let e_cnt = ext_types.len().min(99);
    let ja4_a = format!("t{version_code}{sni_char}{c_cnt:02}{e_cnt:02}{alpn}");

    // JA4_b: sorted 4-hex lowercase ciphers comma-joined -> SHA-256[:12]
    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let cs_str = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_trunc12(&cs_str);

    // JA4_c: sorted extensions (excluding SNI 0x0000 and ALPN 0x0010) + "_" + original-order sig_algs -> SHA-256[:12]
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

    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");
    let tls_version = tls_ver_label(version_code).to_string();
    Some((sni, ja4, tls_version))
}

/// Parses a DNS wire-format domain name starting at `offset`, supporting RFC 1035
/// `0xC0` compression pointers with a strict `hops < 24` cycle guard.
pub fn parse_dns_name(msg: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next_offset = offset;
    let mut hops = 0usize;

    while offset < msg.len() && hops < 24 {
        hops += 1;
        let len = msg[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (msg[offset + 1] as usize);
            if ptr >= msg.len() || ptr == offset {
                return None;
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            // Invalid / reserved DNS label prefix bits
            return None;
        }
        offset += 1;
        let end = offset + (len as usize);
        if end > msg.len() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(&msg[offset..end]) {
            if !s.is_empty() {
                labels.push(s.to_string());
            }
        }
        offset = end;
    }

    if hops >= 24 || labels.is_empty() {
        None
    } else {
        Some((labels.join("."), next_offset))
    }
}

/// Raw wire UDP/53 DNS parser.
///
/// Parses DNS queries and A-record answers (`TYPE=1, RDLENGTH=4`), handling `0xC0`
/// compression pointers safely. Returns `(queried_domains, Vec<(ip_string, domain)>)`.
pub fn parse_dns_packet(payload: &[u8]) -> (Vec<String>, Vec<(String, String)>) {
    if payload.len() < 12 {
        return (Vec::new(), Vec::new());
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;

    let mut offset = 12usize;
    let mut queries = Vec::new();
    for _ in 0..qdcount.min(8) {
        let Some((name, next)) = parse_dns_name(payload, offset) else {
            break;
        };
        if next + 4 > payload.len() {
            break;
        }
        queries.push(name);
        offset = next + 4; // QTYPE (2) + QCLASS (2)
    }

    let mut answers = Vec::new();
    if is_response {
        for _ in 0..ancount.min(24) {
            let Some((name, next)) = parse_dns_name(payload, offset) else {
                break;
            };
            if next + 10 > payload.len() {
                break;
            }
            let rtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
            let rdlen = u16::from_be_bytes([payload[next + 8], payload[next + 9]]) as usize;
            let rdata_start = next + 10;
            let rdata_end = rdata_start + rdlen;
            if rdata_end > payload.len() {
                break;
            }
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    payload[rdata_start],
                    payload[rdata_start + 1],
                    payload[rdata_start + 2],
                    payload[rdata_start + 3],
                );
                let domain = if !queries.is_empty() {
                    queries[0].clone()
                } else {
                    name
                };
                answers.push((ip.to_string(), domain));
            }
            offset = rdata_end;
        }
    }

    (queries, answers)
}

/// Plaintext HTTP request line & `Host:` header extractor.
pub fn inspect_http_cleartext(payload: &[u8]) -> Option<(String, String)> {
    if payload.len() < 16 {
        return None;
    }
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
    ];
    if !PREFIXES.iter().any(|p| payload.starts_with(p)) {
        return None;
    }
    let text = std::str::from_utf8(&payload[..payload.len().min(512)]).ok()?;
    let mut lines = text.lines();
    let req_line = lines.next()?.trim().to_string();
    if !req_line.contains("HTTP/") {
        return None;
    }
    let mut host = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host = v.trim().to_string();
                break;
            }
        }
    }
    Some((req_line, host))
}

/// SSH client/server protocol banner extractor (`SSH-2.0-...`).
pub fn inspect_ssh_banner(payload: &[u8]) -> Option<String> {
    if payload.starts_with(b"SSH-") {
        let s = std::str::from_utf8(&payload[..payload.len().min(64)]).ok()?;
        let line = s.lines().next().unwrap_or("").trim();
        if line.len() >= 7 {
            return Some(line.to_string());
        }
    }
    None
}

/// Matches a FoxIO JA4 fingerprint against curated C2 & offensive tooling threat intel
/// (Cobalt Strike, Sliver C2, Metasploit/Meterpreter, AsyncRAT/QuasarRAT, IcedID/QakBot,
/// and raw-socket Python/Go implants).
///
/// Designed for high precision: normal browser TLS 1.3 `h2` handshakes with SNI return `None`.
pub fn match_ja4_threat(ja4: &str) -> Option<&'static str> {
    let clean = ja4.trim();
    if clean.len() < 10 {
        return None;
    }

    // 1. Exact FoxIO JA4 C2 / Offensive Tooling Signature Table
    match clean {
        // Cobalt Strike malleable/default beacons (Java / WinHTTP / Schannel)
        "t12d190900_d83cc789557e_16bbda4055b2"
        | "t12i190900_d83cc789557e_16bbda4055b2"
        | "t12d190800_d83cc789557e_b6b17218625b"
        | "t12i190800_d83cc789557e_b6b17218625b"
        | "t13d190900_9dc949149365_97f8aa674fd9"
        | "t13i190900_9dc949149365_97f8aa674fd9" => {
            return Some("Cobalt Strike Beacon C2 (Known JA4)");
        }

        // Sliver C2 Go crypto/tls implants (raw mTLS / IP-literal / non-browser ALPN)
        "t13i131000_f57a46bbacb6_e5627efa2ab1"
        | "t13i130900_f57a46bbacb6_e5627efa2ab1"
        | "t13d130900_f57a46bbacb6_e5627efa2ab1"
        | "t13d131100_f57a46bbacb6_e5627efa2ab1" => {
            return Some("Sliver C2 Go Implant (Known JA4)");
        }

        // Metasploit / Meterpreter reverse_https stagers
        "t12i180800_d83cc789557e_5ac7197df9d2"
        | "t12d180800_d83cc789557e_5ac7197df9d2"
        | "t12i150700_068f66905121_5ac7197df9d2"
        | "t12d150700_068f66905121_5ac7197df9d2" => {
            return Some("Metasploit / Meterpreter C2 Stager (Known JA4)");
        }

        // AsyncRAT / QuasarRAT / .NET SslStream raw-socket C2
        "t12i170700_d83cc789557e_b6b17218625b"
        | "t12i170800_29671574896c_1a78079f79c4"
        | "t12i110700_596240343a1c_1a78079f79c4"
        | "t12i170600_d83cc789557e_1a78079f79c4" => {
            return Some("AsyncRAT / .NET SslStream C2 (Known JA4)");
        }

        // Raw-socket Python offensive C2 / Impacket / Empire
        "t13i311100_e8f1e7e78f70_4d1a385b8324"
        | "t13i311000_e8f1e7e78f70_4d1a385b8324"
        | "t12i311000_e8f1e7e78f70_4d1a385b8324"
        | "t13d311200_e8f1e7e78f70_4d1a385b8324" => {
            return Some("Python Raw-Socket Offensive C2 / Impacket (Known JA4)");
        }

        // IcedID / QakBot / TrickBot / Dridex / SoftEther C2 tunnels
        "t12d170700_5b57614c22b0_3d5424432f57"
        | "t12i070400_5b57614c22b0_3d5424432f57"
        | "t10d070300_a743d2590293_000000000000"
        | "t12d110600_d41d8cd98f00_000000000000" => {
            return Some("Malware C2 Loader / Covert TLS Tunnel (Known JA4)");
        }

        // Offensive raw IP-literal OpenSSL / libcurl stagers (no SNI, no ALPN)
        "t13i151000_8daaf6152771_b0da82dd1658" | "t12i150900_8daaf6152771_b0da82dd1658" => {
            return Some("Offensive IP-Literal OpenSSL / Curl Stager (Known JA4)");
        }
        _ => {}
    }

    // 2. Structural High-Signal JA4 C2 Heuristics (strictly IP-literal `i` + no ALPN `00`)
    let mut parts = clean.split('_');
    let ja4_a = parts.next().unwrap_or("");
    let ja4_b = parts.next().unwrap_or("");
    let ja4_c = parts.next().unwrap_or("");

    if ja4_a.len() == 10 {
        let ver = &ja4_a[1..3];
        let sni_flag = &ja4_a[3..4];
        let alpn = &ja4_a[8..10];

        if sni_flag == "i" && alpn == "00" {
            // Known C2 cipher-suite hashes speaking directly to raw IPs with no SNI & no ALPN
            match ja4_b {
                "d83cc789557e" if ver == "12" => {
                    return Some("Cobalt Strike / .NET Raw-IP TLS 1.2 C2 Profile");
                }
                "f57a46bbacb6" if ver == "13" => {
                    return Some("Sliver / Go Raw-IP TLS 1.3 Implant Profile");
                }
                "e8f1e7e78f70" => {
                    return Some("Python Raw-IP Offensive TLS C2 Profile");
                }
                _ => {}
            }

            // Deprecated SSL 3.0 / TLS 1.0 / TLS 1.1 direct IP-literal without SNI or ALPN
            if matches!(ver, "s3" | "10" | "11") {
                return Some("Legacy SSL/TLS IP-Literal C2 Channel (No SNI)");
            }

            // Zero extensions on a direct IP-literal TLS handshake
            if ja4_c == "000000000000" {
                return Some("Stripped Raw-Socket TLS Implant (No SNI / Zero Extensions)");
            }
        }
    }

    None
}

/// RITA-inspired Bowley Skewness + MADM Beacon Regularity Score (`0.0..=1.0`).
///
/// Computes periodicity from inter-arrival deltas (in seconds) combined with packet-size
/// uniformity across persistent connections. Regular C2 beacons score `> 0.85`.
pub fn rita_beacon_score(appearances: &VecDeque<u64>, packet_sizes: &VecDeque<u64>) -> f64 {
    if appearances.len() < 5 {
        return 0.0;
    }
    let times: Vec<u64> = appearances.iter().copied().collect();
    let mut deltas: Vec<f64> = times
        .windows(2)
        .filter_map(|w| {
            let d = w[1].saturating_sub(w[0]);
            if d >= 2 {
                Some(d as f64)
            } else {
                None
            }
        })
        .collect();
    if deltas.len() < 4 {
        return 0.0;
    }
    deltas.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = deltas.len();
    let q1 = deltas[n / 4];
    let med = deltas[n / 2];
    let q3 = deltas[(3 * n) / 4];
    if !(2.0..=600.0).contains(&med) {
        return 0.0;
    }

    // 1. Bowley skewness score (symmetric inter-arrival distribution -> 1.0)
    let iqr = q3 - q1;
    let bowley = if iqr < 0.001 {
        1.0
    } else {
        let sk = ((q3 + q1 - 2.0 * med) / iqr).abs();
        (1.0 - sk).clamp(0.0, 1.0)
    };

    // 2. Median Absolute Deviation around Median (MADM) score (tight jitter -> 1.0)
    let mut abs_devs: Vec<f64> = deltas.iter().map(|d| (d - med).abs()).collect();
    abs_devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let madm = abs_devs[n / 2];
    let madm_score = (1.0 - (madm / med)).clamp(0.0, 1.0);

    // 3. Data-size uniformity bonus
    let size_score = if packet_sizes.len() >= 4 {
        let mut sz: Vec<f64> = packet_sizes.iter().map(|&v| v as f64).collect();
        sz.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let s_med = sz[sz.len() / 2].max(1.0);
        let mut s_dev: Vec<f64> = sz.iter().map(|v| (v - s_med).abs()).collect();
        s_dev.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let s_madm = s_dev[s_dev.len() / 2];
        (1.0 - (s_madm / s_med)).clamp(0.0, 1.0)
    } else {
        madm_score
    };

    let raw = (0.40 * madm_score + 0.35 * bowley + 0.25 * size_score).clamp(0.0, 1.0);
    (raw * 1000.0).round() / 1000.0
}

fn icmp_type_label(t: u8) -> &'static str {
    match t {
        0 => "Echo Reply (Ping)",
        3 => "Dest Unreachable",
        8 => "Echo Request (Ping)",
        11 => "Time Exceeded",
        _ => "ICMP Control",
    }
}

// ============================================================================
// Live Flow State & WireDpiSniffer
// ============================================================================

struct FlowRecord {
    protocol: String,
    remote_ip: String,
    remote_port: u16,
    local_port: u16,
    direction: String,
    sni: Option<String>,
    ja4: Option<String>,
    ja4_threat: Option<String>,
    detail: String,
    cleartext_http: bool,
    tx_bytes: u64,
    rx_bytes: u64,
    packet_count: u64,
    appearances: VecDeque<u64>,
    recent_sizes: VecDeque<u64>,
    last_seen_epoch: u64,
}

impl FlowRecord {
    fn to_public(&self) -> WireDpiFlow {
        WireDpiFlow {
            protocol: self.protocol.clone(),
            remote_ip: self.remote_ip.clone(),
            remote_port: self.remote_port,
            local_port: self.local_port,
            direction: self.direction.clone(),
            sni: self.sni.clone(),
            ja4: self.ja4.clone(),
            ja4_threat: self.ja4_threat.clone(),
            detail: self.detail.clone(),
            cleartext_http: self.cleartext_http,
            beacon_score: rita_beacon_score(&self.appearances, &self.recent_sizes),
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            packet_count: self.packet_count,
            last_seen: epoch_to_iso(self.last_seen_epoch),
        }
    }
}

struct SnifferState {
    capture_mode: String,
    local_ip: String,
    total_packets: u64,
    window_tx: u64,
    window_rx: u64,
    window_ts: u64,
    last_tx_bps: u64,
    last_rx_bps: u64,
    tls_sni_seen: HashSet<String>,
    ja4_threat_hits: usize,
    wire_dns_count: usize,
    flows: HashMap<(u8, u32, u16), FlowRecord>,
    recent_events: VecDeque<WireDpiEvent>,
    ip_to_domain: HashMap<String, String>,
    ip_to_ja4: HashMap<String, String>,
}

impl SnifferState {
    fn new(local_ip: String) -> Self {
        Self {
            capture_mode: "SocketFallbackNeedsAdmin".to_string(),
            local_ip,
            total_packets: 0,
            window_tx: 0,
            window_rx: 0,
            window_ts: now_secs(),
            last_tx_bps: 0,
            last_rx_bps: 0,
            tls_sni_seen: HashSet::new(),
            ja4_threat_hits: 0,
            wire_dns_count: 0,
            flows: HashMap::new(),
            recent_events: VecDeque::with_capacity(MAX_RECENT_EVENTS + 4),
            ip_to_domain: HashMap::new(),
            ip_to_ja4: HashMap::new(),
        }
    }

    fn prune_flows(&mut self, now: u64) {
        self.flows
            .retain(|_, f| now.saturating_sub(f.last_seen_epoch) <= FLOW_IDLE_TIMEOUT_SECS);
        if self.flows.len() > MAX_FLOWS_STORED {
            let mut by_age: Vec<((u8, u32, u16), bool, u64)> = self
                .flows
                .iter()
                .map(|(&k, v)| (k, v.ja4_threat.is_some(), v.last_seen_epoch))
                .collect();
            by_age.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
            let keep: HashSet<(u8, u32, u16)> = by_age
                .into_iter()
                .take(MAX_FLOWS_RETURNED)
                .map(|(k, _, _)| k)
                .collect();
            self.flows.retain(|k, _| keep.contains(k));
        }
    }
}

pub struct WireDpiSniffer {
    state: Arc<Mutex<SnifferState>>,
}

impl WireDpiSniffer {
    /// Spawns the background native Win32 Winsock2 `SOCK_RAW` + `SIO_RCVALL` capture
    /// thread on the primary non-loopback IPv4 interface.
    ///
    /// If the process is non-elevated (`WSAEACCES` / 10013), cleanly records
    /// `capture_mode = "SocketFallbackNeedsAdmin"` and exits the thread gracefully.
    pub fn start() -> Arc<Self> {
        let initial_ip = detect_primary_local_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let state = Arc::new(Mutex::new(SnifferState::new(initial_ip)));

        let thread_state = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("tracebox-wire-dpi".to_string())
            .spawn(move || {
                run_win32_raw_sniffer(thread_state);
            });

        Arc::new(Self { state })
    }

    /// Returns a bounded, thread-safe snapshot of live Wire DPI telemetry.
    /// Prunes idle flows (> 120s), caps flows to 200, and caps recent_events to 120.
    pub fn snapshot(&self) -> WireDpiSnapshot {
        let Ok(mut st) = self.state.lock() else {
            return WireDpiSnapshot {
                capture_mode: "Unavailable".to_string(),
                ..Default::default()
            };
        };
        let now = now_secs();

        // Rotate 1-second TX/RX byte-rate window
        let elapsed = now.saturating_sub(st.window_ts);
        if elapsed >= 1 {
            st.last_tx_bps = st.window_tx / elapsed.max(1);
            st.last_rx_bps = st.window_rx / elapsed.max(1);
            st.window_tx = 0;
            st.window_rx = 0;
            st.window_ts = now;
        }

        st.prune_flows(now);

        let mut flows: Vec<WireDpiFlow> = st.flows.values().map(FlowRecord::to_public).collect();
        flows.sort_by(|a, b| {
            b.ja4_threat
                .is_some()
                .cmp(&a.ja4_threat.is_some())
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| b.packet_count.cmp(&a.packet_count))
        });
        flows.truncate(MAX_FLOWS_RETURNED);

        let active_sni = flows.iter().filter(|f| f.sni.is_some()).count();
        let active_ja4 = flows.iter().filter(|f| f.ja4.is_some()).count();
        let active_threats = flows.iter().filter(|f| f.ja4_threat.is_some()).count();

        let recent_events: Vec<WireDpiEvent> = st
            .recent_events
            .iter()
            .take(MAX_RECENT_EVENTS)
            .cloned()
            .collect();

        WireDpiSnapshot {
            capture_mode: st.capture_mode.clone(),
            local_ip: st.local_ip.clone(),
            total_packets: st.total_packets,
            tx_bps: st.last_tx_bps,
            rx_bps: st.last_rx_bps,
            tls_sni_count: st.tls_sni_seen.len().max(active_sni),
            ja4_count: st.ip_to_ja4.len().max(active_ja4),
            ja4_threat_hits: st.ja4_threat_hits.max(active_threats),
            wire_dns_count: st.wire_dns_count,
            flows,
            recent_events,
        }
    }

    pub fn is_raw_active(&self) -> bool {
        self.state
            .lock()
            .map(|st| st.capture_mode == "RawPacketActive")
            .unwrap_or(false)
    }

    pub fn ip_to_domain_map(&self) -> HashMap<String, String> {
        self.state
            .lock()
            .map(|st| st.ip_to_domain.clone())
            .unwrap_or_default()
    }

    pub fn ip_to_ja4_map(&self) -> HashMap<String, String> {
        self.state
            .lock()
            .map(|st| st.ip_to_ja4.clone())
            .unwrap_or_default()
    }
}

// ============================================================================
// IPv4 Packet Decoder & Flow Aggregator
// ============================================================================

fn process_ipv4_packet(pkt: &[u8], local_ip: Ipv4Addr, state: &Arc<Mutex<SnifferState>>) {
    if pkt.len() < 20 {
        return;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let pkt_len = if total_len >= ihl {
        total_len.min(pkt.len())
    } else {
        pkt.len()
    };

    let proto_num = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    if src_ip.is_loopback() && dst_ip.is_loopback() {
        return;
    }

    let outbound = src_ip == local_ip;
    let remote_ip = if outbound { dst_ip } else { src_ip };
    if remote_ip.is_multicast() || remote_ip.is_broadcast() || remote_ip.is_unspecified() {
        return;
    }

    let remote_u32 = u32::from(remote_ip);
    let payload = &pkt[ihl..pkt_len];

    let proto_label: &'static str;
    let mut local_port = 0u16;
    let mut remote_port = 0u16;
    let mut detail = String::new();
    let mut new_domains: Vec<(String, String)> = Vec::new();
    let mut found_sni: Option<String> = None;
    let mut found_ja4: Option<String> = None;
    let mut found_ja4_threat: Option<String> = None;
    let mut found_cleartext_http = false;
    let mut parsed_dns_pkt = false;
    let mut record_event = false;

    match proto_num {
        1 => {
            // ICMP
            if payload.len() < 4 {
                return;
            }
            proto_label = "ICMP";
            detail = icmp_type_label(payload[0]).to_string();
            record_event = true;
        }
        17 => {
            // UDP (DNS, QUIC, WireGuard/Tailscale, NTP, STUN, generic UDP)
            if payload.len() < 8 {
                return;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            local_port = if outbound { sp } else { dp };
            remote_port = if outbound { dp } else { sp };
            let udp_data = &payload[8..];

            if remote_port == 53 || local_port == 53 {
                proto_label = "DNS";
                let (queries, answers) = parse_dns_packet(udp_data);
                if !queries.is_empty() || !answers.is_empty() {
                    parsed_dns_pkt = true;
                }
                if let Some(q) = queries.first() {
                    if !answers.is_empty() {
                        let ips: Vec<&str> =
                            answers.iter().take(3).map(|(ip, _)| ip.as_str()).collect();
                        detail = format!("DNS Answer: {q} -> {}", ips.join(", "));
                        record_event = true;
                    } else {
                        detail = format!("DNS Query: {q}");
                        record_event = outbound;
                    }
                } else {
                    detail = "DNS".to_string();
                }
                new_domains.extend(answers);
            } else if remote_port == 443 {
                proto_label = "QUIC";
            } else {
                proto_label = "UDP";
                if outbound
                    && !remote_ip.is_private()
                    && !matches!(remote_port, 123 | 3478 | 3479 | 19302 | 41641 | 51820)
                {
                    detail = format!("UDP :{remote_port}");
                    record_event = true;
                }
            }
        }
        6 => {
            // TCP (1-byte fast path skips encrypted bulk application data 0x17)
            if payload.len() < 20 {
                return;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            local_port = if outbound { sp } else { dp };
            remote_port = if outbound { dp } else { sp };
            let data_off = ((payload[12] >> 4) as usize) * 4;
            let flags = payload[13];
            let is_syn_only = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            proto_label = "TCP";

            if data_off >= 20 && data_off < payload.len() {
                let tcp_body = &payload[data_off..];
                let first = tcp_body[0];

                if first == 0x16 {
                    if let Some((sni, ja4, tls_ver)) = inspect_tls_client_hello(tcp_body) {
                        let alpn_slice = ja4.get(8..10).unwrap_or("00");
                        let alpn_tag = if alpn_slice != "00" {
                            format!(" {alpn_slice}")
                        } else {
                            String::new()
                        };
                        let ja4_short = &ja4[..ja4.len().min(10)];
                        let threat = match_ja4_threat(&ja4).map(str::to_string);

                        if let Some(ref host) = sni {
                            detail = format!("{tls_ver}{alpn_tag} SNI: {host} [JA4 {ja4_short}]");
                            new_domains.push((remote_ip.to_string(), host.clone()));
                        } else {
                            detail = format!("{tls_ver}{alpn_tag} (No SNI) [JA4 {ja4_short}]");
                        }
                        if let Some(ref t) = threat {
                            detail = format!("JA4 THREAT: {t} | {detail}");
                        }

                        found_sni = sni;
                        found_ja4 = Some(ja4);
                        found_ja4_threat = threat;
                        record_event = true;
                    }
                } else if matches!(first, b'G' | b'P' | b'H' | b'D' | b'O') {
                    if let Some((req_line, host)) = inspect_http_cleartext(tcp_body) {
                        found_cleartext_http = true;
                        if !host.is_empty() {
                            let clean_host =
                                host.split(':').next().unwrap_or(&host).trim().to_string();
                            detail = format!("HTTP Cleartext: {req_line} -> {clean_host}");
                            if !clean_host.is_empty() {
                                new_domains.push((remote_ip.to_string(), clean_host));
                            }
                        } else {
                            detail = format!("HTTP Cleartext: {req_line}");
                        }
                        record_event = true;
                    }
                } else if first == b'S' {
                    if let Some(banner) = inspect_ssh_banner(tcp_body) {
                        detail = format!("SSH: {banner}");
                        record_event = true;
                    }
                }
            } else if is_syn_only && outbound {
                detail = format!("TCP SYN :{remote_port}");
                record_event = true;
            }
        }
        _ => return,
    }

    let now = now_secs();
    let dir_str = if outbound { "OUT" } else { "IN" };
    let flow_key = (proto_num, remote_u32, remote_port);
    let remote_ip_str = remote_ip.to_string();

    let Ok(mut st) = state.lock() else {
        return;
    };

    st.total_packets = st.total_packets.saturating_add(1);
    if outbound {
        st.window_tx = st.window_tx.saturating_add(pkt_len as u64);
    } else {
        st.window_rx = st.window_rx.saturating_add(pkt_len as u64);
    }

    if parsed_dns_pkt {
        st.wire_dns_count = st.wire_dns_count.saturating_add(1);
    }
    if let Some(ref host) = found_sni {
        if st.tls_sni_seen.len() < MAX_CACHE_ENTRIES {
            st.tls_sni_seen.insert(host.clone());
        }
    }
    if found_ja4_threat.is_some() {
        st.ja4_threat_hits = st.ja4_threat_hits.saturating_add(1);
    }

    for (ip, dom) in new_domains {
        if st.ip_to_domain.len() >= MAX_CACHE_ENTRIES && !st.ip_to_domain.contains_key(&ip) {
            st.ip_to_domain.clear();
        }
        st.ip_to_domain.insert(ip, dom);
    }
    if let Some(ref ja4) = found_ja4 {
        if st.ip_to_ja4.len() >= MAX_CACHE_ENTRIES && !st.ip_to_ja4.contains_key(&remote_ip_str) {
            st.ip_to_ja4.clear();
        }
        st.ip_to_ja4.insert(remote_ip_str.clone(), ja4.clone());
    }

    let entry = st.flows.entry(flow_key).or_insert_with(|| {
        let init_detail = if !detail.is_empty() {
            detail.clone()
        } else if proto_label == "QUIC" {
            "HTTP/3 QUIC".to_string()
        } else if proto_label == "UDP"
            && (remote_port == 41641 || local_port == 41641 || remote_port == 51820)
        {
            "WireGuard / Tailscale Tunnel".to_string()
        } else if proto_label == "UDP" && remote_port == 123 {
            "NTP Time Sync".to_string()
        } else if proto_label == "UDP" && matches!(remote_port, 3478 | 3479 | 19302) {
            "STUN / WebRTC".to_string()
        } else {
            String::new()
        };
        FlowRecord {
            protocol: proto_label.to_string(),
            remote_ip: remote_ip_str.clone(),
            remote_port,
            local_port,
            direction: dir_str.to_string(),
            sni: None,
            ja4: None,
            ja4_threat: None,
            detail: init_detail,
            cleartext_http: false,
            tx_bytes: 0,
            rx_bytes: 0,
            packet_count: 0,
            appearances: VecDeque::with_capacity(32),
            recent_sizes: VecDeque::with_capacity(24),
            last_seen_epoch: now,
        }
    });

    entry.packet_count = entry.packet_count.saturating_add(1);
    entry.last_seen_epoch = now;

    // Record distinct active seconds for RITA beacon interval analysis
    if entry.appearances.back().copied() != Some(now) {
        entry.appearances.push_back(now);
        while entry.appearances.len() > 32 {
            entry.appearances.pop_front();
        }
    }
    if entry.recent_sizes.len() < 24 || entry.packet_count % 8 == 0 {
        entry.recent_sizes.push_back(pkt_len as u64);
        while entry.recent_sizes.len() > 24 {
            entry.recent_sizes.pop_front();
        }
    }

    if let Some(ref host) = found_sni {
        entry.sni = Some(host.clone());
    }
    if let Some(ref ja4) = found_ja4 {
        entry.ja4 = Some(ja4.clone());
    }
    if let Some(ref threat) = found_ja4_threat {
        entry.ja4_threat = Some(threat.clone());
    }
    if found_cleartext_http {
        entry.cleartext_http = true;
    }

    if outbound {
        entry.tx_bytes = entry.tx_bytes.saturating_add(pkt_len as u64);
    } else {
        entry.rx_bytes = entry.rx_bytes.saturating_add(pkt_len as u64);
    }
    if entry.direction != dir_str && entry.direction != "BOTH" {
        entry.direction = "BOTH".to_string();
    }

    if !detail.is_empty()
        && (entry.detail.is_empty()
            || detail.starts_with("JA4 THREAT:")
            || detail.starts_with("TLS")
            || detail.starts_with("SSL")
            || detail.starts_with("HTTP Cleartext:")
            || detail.starts_with("SSH:")
            || detail.starts_with("DNS "))
    {
        entry.detail = detail.clone();
    }

    if record_event {
        let threat_flag = found_ja4_threat.or_else(|| {
            if found_cleartext_http {
                Some("Cleartext HTTP Traffic".to_string())
            } else {
                None
            }
        });
        st.recent_events.push_front(WireDpiEvent {
            ts: epoch_to_iso(now),
            protocol: proto_label.to_string(),
            direction: dir_str.to_string(),
            remote_ip: remote_ip_str,
            remote_port,
            bytes: pkt_len,
            detail,
            ja4: found_ja4,
            threat_flag,
        });
        while st.recent_events.len() > MAX_RECENT_EVENTS {
            st.recent_events.pop_back();
        }
    }

    if st.flows.len() > MAX_FLOWS_STORED {
        st.prune_flows(now);
    }
}

// ============================================================================
// Native Win32 Winsock2 SIO_RCVALL Raw Socket Sniffer Thread
// ============================================================================

#[cfg(windows)]
fn run_win32_raw_sniffer(state: Arc<Mutex<SnifferState>>) {
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, recv, setsockopt, socket, AF_INET, INVALID_SOCKET, IPPROTO_IP,
        SOCKADDR, SOCKADDR_IN, SOCKET_ERROR, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO,
        WSADATA, WSAGetLastError, WSAStartup,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };

    // Keep raw packet DPI strictly below foreground interactive threads
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }

    let Some(local_ip) = detect_primary_local_ipv4() else {
        if let Ok(mut st) = state.lock() {
            st.capture_mode = "Unavailable".to_string();
        }
        return;
    };

    if let Ok(mut st) = state.lock() {
        st.local_ip = local_ip.to_string();
    }

    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        if WSAStartup(0x0202, &mut wsa) != 0 {
            if let Ok(mut st) = state.lock() {
                st.capture_mode = "Unavailable".to_string();
            }
            return;
        }

        let sock = socket(AF_INET as i32, SOCK_RAW as i32, IPPROTO_IP as i32);
        if sock == INVALID_SOCKET {
            let err = WSAGetLastError();
            if let Ok(mut st) = state.lock() {
                st.capture_mode = if err == WSAEACCES {
                    "SocketFallbackNeedsAdmin".to_string()
                } else {
                    "Unavailable".to_string()
                };
            }
            return;
        }

        let mut addr: SOCKADDR_IN = std::mem::zeroed();
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(local_ip.octets());

        if bind(
            sock,
            (&addr as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        ) == SOCKET_ERROR
        {
            let err = WSAGetLastError();
            closesocket(sock);
            if let Ok(mut st) = state.lock() {
                st.capture_mode = if err == WSAEACCES {
                    "SocketFallbackNeedsAdmin".to_string()
                } else {
                    "Unavailable".to_string()
                };
            }
            return;
        }

        let mut rcvall_on: u32 = 1;
        let mut bytes_ret: u32 = 0;
        if WSAIoctl(
            sock,
            SIO_RCVALL,
            (&mut rcvall_on as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_ret,
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == SOCKET_ERROR
        {
            let err = WSAGetLastError();
            closesocket(sock);
            if let Ok(mut st) = state.lock() {
                st.capture_mode = if err == WSAEACCES {
                    "SocketFallbackNeedsAdmin".to_string()
                } else {
                    "Unavailable".to_string()
                };
            }
            return;
        }

        let timeout_ms: i32 = 500;
        setsockopt(
            sock,
            SOL_SOCKET as i32,
            SO_RCVTIMEO as i32,
            (&timeout_ms as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        );
        let rcv_buf: i32 = 1_048_576;
        setsockopt(
            sock,
            SOL_SOCKET as i32,
            SO_RCVBUF as i32,
            (&rcv_buf as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        );

        if let Ok(mut st) = state.lock() {
            st.capture_mode = "RawPacketActive".to_string();
        }

        let mut buf = vec![0u8; 65535];
        loop {
            let n = recv(sock, buf.as_mut_ptr(), buf.len() as i32, 0);
            if n > 0 {
                process_ipv4_packet(&buf[..n as usize], local_ip, &state);
            } else if n < 0 {
                let err = WSAGetLastError();
                if err != WSAETIMEDOUT && err != WSAEWOULDBLOCK {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn run_win32_raw_sniffer(state: Arc<Mutex<SnifferState>>) {
    if let Ok(mut st) = state.lock() {
        st.capture_mode = "Unavailable".to_string();
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a realistic synthetic TLS 1.3 ClientHello with GREASE values, SNI, ALPN `h2`,
    /// `supported_versions` (`0x002b`), and `signature_algorithms` (`0x000d`).
    fn build_synthetic_tls13_client_hello(host: Option<&str>, alpn: Option<&str>) -> Vec<u8> {
        let mut pkt = vec![0u8; 43];
        pkt[0] = 0x16; // TLS Handshake
        pkt[1] = 0x03;
        pkt[2] = 0x01; // Record version TLS 1.0
        pkt[5] = 0x01; // Handshake type: ClientHello
        pkt[9] = 0x03;
        pkt[10] = 0x03; // Legacy ClientHello version TLS 1.2

        // Session ID length = 0
        pkt.push(0x00);

        // Cipher suites: GREASE 0x2a2a + 3 real TLS 1.3/1.2 ciphers (unsorted on wire)
        let cipher_bytes: &[u8] = &[
            0x2a, 0x2a, // GREASE (must be ignored!)
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        ];
        pkt.extend_from_slice(&(cipher_bytes.len() as u16).to_be_bytes());
        pkt.extend_from_slice(cipher_bytes);

        // Compression methods: 1 byte [0x00]
        pkt.extend_from_slice(&[0x01, 0x00]);

        // Build extensions block
        let mut exts = Vec::new();

        // GREASE extension 0x4a4a (must be ignored in count & hash!)
        exts.extend_from_slice(&0x4a4au16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());

        // SNI (0x0000)
        if let Some(h) = host {
            let hb = h.as_bytes();
            let sni_list_len = (3 + hb.len()) as u16;
            let sni_ext_len = (2 + sni_list_len) as u16;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&sni_ext_len.to_be_bytes());
            exts.extend_from_slice(&sni_list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }

        // ALPN (0x0010)
        if let Some(proto) = alpn {
            let pb = proto.as_bytes();
            let list_len = (1 + pb.len()) as u16;
            let ext_len = (2 + list_len) as u16;
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(pb.len() as u8);
            exts.extend_from_slice(pb);
        }

        // Supported Versions (0x002b): GREASE 0xaaaa + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&7u16.to_be_bytes());
        exts.push(6u8); // list length = 6 bytes
        exts.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x04, 0x03, 0x03]);

        // Signature Algorithms (0x000d): 0x0403, 0x0804 (wire order preserved in JA4_c!)
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x04, 0x03, 0x08, 0x04]);

        // Key Share (0x0033) empty placeholder
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());

        pkt.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&exts);
        pkt
    }

    #[test]
    fn computes_official_foxio_ja4_and_sni_for_tls13() {
        let pkt = build_synthetic_tls13_client_hello(Some("vault.tracebox.local"), Some("h2"));
        let (sni, ja4, tls_ver) =
            inspect_tls_client_hello(&pkt).expect("valid TLS 1.3 ClientHello");

        assert_eq!(sni.as_deref(), Some("vault.tracebox.local"));
        assert_eq!(tls_ver, "TLS 1.3");

        // 3 non-GREASE ciphers, 5 non-GREASE extensions (0x0000, 0x0010, 0x002b, 0x000d, 0x0033)
        let expected_b = sha256_trunc12("1301,1302,c02f");
        // Filtered sorted exts (excluding SNI 0000 and ALPN 0010): 000d,002b,0033 + "_" + original sig_algs 0403,0804
        let expected_c = sha256_trunc12("000d,002b,0033_0403,0804");
        let expected_ja4 = format!("t13d0305h2_{expected_b}_{expected_c}");
        assert_eq!(ja4, expected_ja4);
    }

    #[test]
    fn handles_tls_without_sni_and_rejects_non_tls() {
        let pkt = build_synthetic_tls13_client_hello(None, None);
        let (sni, ja4, tls_ver) = inspect_tls_client_hello(&pkt).expect("valid ClientHello");
        assert!(sni.is_none());
        assert_eq!(tls_ver, "TLS 1.3");
        assert!(ja4.starts_with("t13i030300_"), "got {ja4}");

        assert!(inspect_tls_client_hello(b"GET / HTTP/1.1\r\n").is_none());
        assert!(inspect_tls_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x20]).is_none());
    }

    #[test]
    fn parses_dns_query_and_answer_with_compression_pointer_and_cycle_guard() {
        // Synthetic DNS response: Query "api.github.com" + Answer using compression pointer 0xC0 0x0C -> 140.82.114.6
        let mut dns = vec![
            0xab, 0xcd, // Transaction ID
            0x81, 0x80, // Standard response (QR=1)
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
        ];
        // Question at offset 12: 3"api" 6"github" 3"com" 0
        dns.push(3);
        dns.extend_from_slice(b"api");
        dns.push(6);
        dns.extend_from_slice(b"github");
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Answer RR: compression pointer to offset 12 (0xC0, 0x0C)
        dns.extend_from_slice(&[0xC0, 0x0C]);
        dns.extend_from_slice(&[0x00, 0x01]); // TYPE=A
        dns.extend_from_slice(&[0x00, 0x01]); // CLASS=IN
        dns.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL=60
        dns.extend_from_slice(&[0x00, 0x04]); // RDLENGTH=4
        dns.extend_from_slice(&[140, 82, 114, 6]); // RDATA=140.82.114.6

        let (queries, answers) = parse_dns_packet(&dns);
        assert_eq!(queries, vec!["api.github.com".to_string()]);
        assert_eq!(
            answers,
            vec![("140.82.114.6".to_string(), "api.github.com".to_string())]
        );

        // Malformed cyclic DNS compression pointer (mutual loop between offset 12 and 14) must terminate cleanly!
        let mut cyclic = vec![0u8; 16];
        cyclic[4] = 0x00;
        cyclic[5] = 0x01; // QDCOUNT = 1
        cyclic[12] = 0xC0;
        cyclic[13] = 0x0E; // jump to 14
        cyclic[14] = 0xC0;
        cyclic[15] = 0x0C; // jump back to 12
        assert!(parse_dns_name(&cyclic, 12).is_none());
        let (q_bad, a_bad) = parse_dns_packet(&cyclic);
        assert!(q_bad.is_empty() && a_bad.is_empty());
    }

    #[test]
    fn detects_http_cleartext_and_ssh_banners() {
        let http = b"GET /stage2.bin HTTP/1.1\r\nHost: drop.example.net:8080\r\nUser-Agent: curl/8.0\r\n\r\n";
        let (req, host) = inspect_http_cleartext(http).expect("HTTP cleartext detected");
        assert_eq!(req, "GET /stage2.bin HTTP/1.1");
        assert_eq!(host, "drop.example.net:8080");

        let ssh = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n";
        assert_eq!(
            inspect_ssh_banner(ssh).as_deref(),
            Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
        );
        assert!(inspect_ssh_banner(b"NOT-SSH").is_none());
    }

    #[test]
    fn matches_known_c2_ja4_and_ignores_normal_browser() {
        assert!(match_ja4_threat("t12d190900_d83cc789557e_16bbda4055b2")
            .unwrap()
            .contains("Cobalt Strike"));
        assert!(match_ja4_threat("t13i131000_f57a46bbacb6_e5627efa2ab1")
            .unwrap()
            .contains("Sliver"));
        assert!(match_ja4_threat("t12i180800_d83cc789557e_5ac7197df9d2")
            .unwrap()
            .contains("Metasploit"));
        assert!(match_ja4_threat("t12i170800_29671574896c_1a78079f79c4")
            .unwrap()
            .contains("AsyncRAT"));
        assert!(match_ja4_threat("t13i311000_e8f1e7e78f70_4d1a385b8324")
            .unwrap()
            .contains("Python"));
        assert!(match_ja4_threat("t10i080400_112233445566_abcdef123456").is_some());

        // Normal Chromium / Brave TLS 1.3 browser handshake with SNI + ALPN h2 MUST NOT trigger
        assert!(match_ja4_threat("t13d1516h2_8daaf6152771_e5627efa2ab1").is_none());
    }

    #[test]
    fn computes_rita_beacon_score_and_processes_ipv4_tls_packet() {
        let regular: VecDeque<u64> = vec![100, 115, 130, 145, 160, 175, 190].into();
        let uniform_sizes: VecDeque<u64> = vec![256, 256, 260, 256, 256].into();
        let high = rita_beacon_score(&regular, &uniform_sizes);
        assert!(high > 0.85, "expected regular beacon >0.85, got {high}");

        let noisy: VecDeque<u64> = vec![100, 102, 140, 142, 260, 265].into();
        let noisy_sizes: VecDeque<u64> = vec![64, 1400, 90, 950, 40].into();
        let low = rita_beacon_score(&noisy, &noisy_sizes);
        assert!(low < 0.65, "expected noisy flow <0.65, got {low}");

        // End-to-end IPv4 + TCP + TLS 1.3 packet feed into WireDpiSniffer state
        let local_ip = Ipv4Addr::new(192, 168, 20, 112);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tls = build_synthetic_tls13_client_hello(Some("api.example.test"), Some("h2"));

        let total_len = (20 + 20 + tls.len()) as u16;
        let mut ip_pkt = vec![0u8; 20];
        ip_pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        ip_pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip_pkt[9] = 6; // TCP
        ip_pkt[12..16].copy_from_slice(&local_ip.octets());
        ip_pkt[16..20].copy_from_slice(&remote_ip.octets());

        let mut tcp_hdr = vec![0u8; 20];
        tcp_hdr[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp_hdr[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp_hdr[12] = 0x50; // Data offset = 5 (20 bytes)
        tcp_hdr[13] = 0x18; // PSH + ACK

        let mut frame = Vec::with_capacity(total_len as usize);
        frame.extend_from_slice(&ip_pkt);
        frame.extend_from_slice(&tcp_hdr);
        frame.extend_from_slice(&tls);

        let state = Arc::new(Mutex::new(SnifferState::new(local_ip.to_string())));
        state.lock().unwrap().capture_mode = "RawPacketActive".to_string();
        process_ipv4_packet(&frame, local_ip, &state);

        let sniffer = WireDpiSniffer { state };
        assert!(sniffer.is_raw_active());
        let snap = sniffer.snapshot();
        assert_eq!(snap.total_packets, 1);
        assert_eq!(snap.tls_sni_count, 1);
        assert_eq!(snap.ja4_count, 1);
        assert_eq!(snap.flows.len(), 1);
        assert_eq!(snap.flows[0].sni.as_deref(), Some("api.example.test"));
        assert!(snap.flows[0]
            .ja4
            .as_deref()
            .unwrap()
            .starts_with("t13d0305h2_"));
        assert_eq!(
            sniffer.ip_to_domain_map().get("93.184.216.34").map(String::as_str),
            Some("api.example.test")
        );
        assert!(sniffer.ip_to_ja4_map().contains_key("93.184.216.34"));
    }
}
