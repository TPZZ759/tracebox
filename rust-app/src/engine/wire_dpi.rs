//! Pure-Rust In-Process Wire Deep Packet Inspection (DPI) Engine (Wave 2).
//!
//! Capture tiers:
//! 1. In-box `Microsoft-Windows-PktMon` ETW / `PktMonApi.dll` (Ethernet, Wi-Fi, IPv4/IPv6, loopback, Wintun)
//! 2. Native Win32 Winsock2 dual-stack `SOCK_RAW` + `WSAIoctl(SIO_RCVALL)` (IPv4 + IPv6)
//! 3. Clean non-elevated `SocketFallbackNeedsAdmin` degradation (zero error/panic strings)
//!
//! Capabilities:
//! - IPv4 + IPv6 (with bounded extension-header traversal) + TCP / UDP / ICMP / ICMPv6
//! - Pure-Rust RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) Initial decryption + `CRYPTO` reassembly
//! - Bounded 8 KB TCP & QUIC ClientHello reassembly for PQC `X25519MLKEM768` (`0x11EC`, 1,216 B)
//! - BSD-3 core `JA4` (`t`/`q`) — FoxIO 1.1 extended specs omitted in default builds (`foxio-extended` opt-in only)
//! - Offline `ja4db_index.json` + `ProcessIntegrityGate` mismatch detection (`ja4_mismatch`)
//! - LOTS C2 exfiltration radar, ETW-gated Shadow-DoH detection, and clean-room RTT Proxy Physics

use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::engine::pktmon::{try_start_pktmon_session, PktMonSessionGuard};
use crate::engine::process_integrity::ProcessIntegrityGate;
use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::quic_dpi::{
    decrypt_quic_initial_packet, is_quic_initial_candidate, parse_tls_client_hello_handshake,
    QuicCryptoReassembler, QuicStreamKey, TlsClientHelloInfo, QUIC_VERSION_V1, QUIC_VERSION_V2,
    REASSEMBLY_IDLE_TTL, REASSEMBLY_MAX_BYTES, REASSEMBLY_MAX_STREAMS,
};
use crate::engine::types::{
    utc_now_iso, WireAnomalyAlert, WireDpiEvent, WireDpiFlow, WireDpiSnapshot, WireRttSample,
    WireStatusV2,
};

const MAX_FLOWS_RETURNED: usize = 200;
const MAX_FLOWS_STORED: usize = 450;
const MAX_RECENT_EVENTS: usize = 120;
const MAX_ALERTS_STORED: usize = 120;
const MAX_RTT_SAMPLES: usize = 64;
const MAX_CACHE_ENTRIES: usize = 2048;
const FLOW_IDLE_TIMEOUT_SECS: u64 = 120;

const LOTS_EXFIL_MIN_BYTES: u64 = 524_288; // 512 KB
const LOTS_OUT_IN_RATIO: f64 = 3.0;
const RTT_PROXY_MIN_TCP_MS: f64 = 0.2;
const RTT_PROXY_MIN_DELTA_MS: f64 = 5.0;
const RTT_PROXY_RATIO_THRESHOLD: f64 = 2.5;

const LOTS_DOMAINS: &[&str] = &[
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "api.github.com",
    "mega.nz",
    "transfer.sh",
    "dropboxapi.com",
    "wetransfer.com",
    "pastebin.com",
    "discord.com",
    "discordapp.com",
    "api.telegram.org",
    "onedrive.live.com",
    "graph.microsoft.com",
    "drive.google.com",
    "s3.amazonaws.com",
    "ngrok.io",
    "trycloudflare.com",
    "file.io",
    "gofile.io",
    "pixeldrain.com",
];

const KNOWN_DOH_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "208.67.222.222",
    "208.67.220.220",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
];

const KNOWN_DOH_SNIS: &[&str] = &[
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
];

const BROWSER_NAMES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "waterfox.exe",
];

#[cfg(windows)]
const SIO_RCVALL: u32 = 0x9800_0001;
#[cfg(windows)]
const WSAEACCES: i32 = 10013;
#[cfg(windows)]
const WSAEWOULDBLOCK: i32 = 10035;
#[cfg(windows)]
const WSAETIMEDOUT: i32 = 10060;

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

// ============================================================================
// Embedded Offline `ja4db_index.json` Dataset
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct Ja4DbEntry {
    pub ja4_prefix: String,
    pub ja4: String,
    pub family: String,
    #[serde(default)]
    pub expected_signers: Vec<String>,
    #[serde(default)]
    pub expected_procs: Vec<String>,
    #[serde(default)]
    pub suspicious_for_system: bool,
    pub description: String,
}

static JA4DB_INDEX: OnceLock<Vec<Ja4DbEntry>> = OnceLock::new();

pub fn ja4db_entries() -> &'static [Ja4DbEntry] {
    JA4DB_INDEX.get_or_init(|| {
        let raw = include_str!("../../data/ja4db_index.json");
        serde_json::from_str::<Vec<Ja4DbEntry>>(raw).unwrap_or_default()
    })
}

pub fn lookup_ja4db(ja4: &str) -> Option<&'static Ja4DbEntry> {
    let entries = ja4db_entries();
    if let Some(exact) = entries.iter().find(|e| e.ja4.eq_ignore_ascii_case(ja4)) {
        return Some(exact);
    }
    let prefix = ja4.split('_').next().unwrap_or("");
    let ja4_b = ja4.split('_').nth(1).unwrap_or("");
    entries.iter().find(|e| {
        let eb = e.ja4.split('_').nth(1).unwrap_or("");
        e.ja4_prefix.eq_ignore_ascii_case(prefix) && (!ja4_b.is_empty() && eb == ja4_b)
    })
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

/// Detects the primary non-loopback local IPv6 address if available.
pub fn detect_primary_local_ipv6() -> Option<Ipv6Addr> {
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        if sock.connect("[2001:4860:4860::8888]:80").is_ok() {
            if let Ok(local_addr) = sock.local_addr() {
                if let IpAddr::V6(v6) = local_addr.ip() {
                    if !v6.is_loopback() && !v6.is_unspecified() {
                        return Some(v6);
                    }
                }
            }
        }
    }
    None
}

// ============================================================================
// Pure-Rust L7 Parsers (BSD-3 Core JA4, TLS SNI/PQC, Wire DNS, HTTP, SSH, RITA)
// ============================================================================

/// Parses a TLS Handshake ClientHello record (`0x16 0x03 .. <u16 len> 0x01 ...`)
/// via the shared `parse_tls_client_hello_handshake` parser.
///
/// Returns `Some((sni, ja4, tls_version))` for full backwards compatibility.
pub fn inspect_tls_client_hello(payload: &[u8]) -> Option<(Option<String>, String, String)> {
    let info = inspect_tls_client_hello_detailed(payload)?;
    Some((info.sni, info.ja4, info.tls_version))
}

/// Detailed TLS ClientHello parser over a TLS record (`0x16 0x03 ..`).
pub fn inspect_tls_client_hello_detailed(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let available = payload.len().saturating_sub(5);
    if available < rec_len.min(38) {
        return None;
    }
    let slice_end = if rec_len >= 38 && 5 + rec_len <= payload.len() {
        5 + rec_len
    } else {
        payload.len()
    };
    parse_tls_client_hello_handshake(&payload[5..slice_end], 't')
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

/// Raw wire UDP/53 DNS parser (A & AAAA records).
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
        offset = next + 4;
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
            let domain = if !queries.is_empty() {
                queries[0].clone()
            } else {
                name
            };
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(
                    payload[rdata_start],
                    payload[rdata_start + 1],
                    payload[rdata_start + 2],
                    payload[rdata_start + 3],
                );
                answers.push((ip.to_string(), domain));
            } else if rtype == 28 && rdlen == 16 {
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&payload[rdata_start..rdata_end]);
                let ip = Ipv6Addr::from(octs);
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

/// Matches a FoxIO JA4 fingerprint against curated C2 & offensive tooling threat intel.
pub fn match_ja4_threat(ja4: &str) -> Option<&'static str> {
    let clean = ja4.trim();
    if clean.len() < 10 {
        return None;
    }

    match clean {
        "t12d190900_d83cc789557e_16bbda4055b2"
        | "t12i190900_d83cc789557e_16bbda4055b2"
        | "t12d190800_d83cc789557e_b6b17218625b"
        | "t12i190800_d83cc789557e_b6b17218625b"
        | "t13d190900_9dc949149365_97f8aa674fd9"
        | "t13i190900_9dc949149365_97f8aa674fd9" => {
            return Some("Cobalt Strike Beacon C2 (Known JA4)");
        }
        "t13i131000_f57a46bbacb6_e5627efa2ab1"
        | "t13i130900_f57a46bbacb6_e5627efa2ab1"
        | "t13d130900_f57a46bbacb6_e5627efa2ab1"
        | "t13d131100_f57a46bbacb6_e5627efa2ab1" => {
            return Some("Sliver C2 Go Implant (Known JA4)");
        }
        "t12i180800_d83cc789557e_5ac7197df9d2"
        | "t12d180800_d83cc789557e_5ac7197df9d2"
        | "t12i150700_068f66905121_5ac7197df9d2"
        | "t12d150700_068f66905121_5ac7197df9d2" => {
            return Some("Metasploit / Meterpreter C2 Stager (Known JA4)");
        }
        "t12i170700_d83cc789557e_b6b17218625b"
        | "t12i170800_29671574896c_1a78079f79c4"
        | "t12i110700_596240343a1c_1a78079f79c4"
        | "t12i170600_d83cc789557e_1a78079f79c4" => {
            return Some("AsyncRAT / .NET SslStream C2 (Known JA4)");
        }
        "t13i311100_e8f1e7e78f70_4d1a385b8324"
        | "t13i311000_e8f1e7e78f70_4d1a385b8324"
        | "t12i311000_e8f1e7e78f70_4d1a385b8324"
        | "t13d311200_e8f1e7e78f70_4d1a385b8324" => {
            return Some("Python Raw-Socket Offensive C2 / Impacket (Known JA4)");
        }
        "t12d170700_5b57614c22b0_3d5424432f57"
        | "t12i070400_5b57614c22b0_3d5424432f57"
        | "t10d070300_a743d2590293_000000000000"
        | "t12d110600_d41d8cd98f00_000000000000" => {
            return Some("Malware C2 Loader / Covert TLS Tunnel (Known JA4)");
        }
        "t13i151000_8daaf6152771_b0da82dd1658" | "t12i150900_8daaf6152771_b0da82dd1658" => {
            return Some("Offensive IP-Literal OpenSSL / Curl Stager (Known JA4)");
        }
        _ => {}
    }

    let mut parts = clean.split('_');
    let ja4_a = parts.next().unwrap_or("");
    let ja4_b = parts.next().unwrap_or("");
    let ja4_c = parts.next().unwrap_or("");

    if ja4_a.len() == 10 {
        let ver = &ja4_a[1..3];
        let sni_flag = &ja4_a[3..4];
        let alpn = &ja4_a[8..10];

        if sni_flag == "i" && alpn == "00" {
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
            if matches!(ver, "s3" | "10" | "11") {
                return Some("Legacy SSL/TLS IP-Literal C2 Channel (No SNI)");
            }
            if ja4_c == "000000000000" {
                return Some("Stripped Raw-Socket TLS Implant (No SNI / Zero Extensions)");
            }
        }
    }

    None
}

/// RITA-inspired Bowley Skewness + MADM Beacon Regularity Score (`0.0..=1.0`).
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

    let iqr = q3 - q1;
    let bowley = if iqr < 0.001 {
        1.0
    } else {
        let sk = ((q3 + q1 - 2.0 * med) / iqr).abs();
        (1.0 - sk).clamp(0.0, 1.0)
    };

    let mut abs_devs: Vec<f64> = deltas.iter().map(|d| (d - med).abs()).collect();
    abs_devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let madm = abs_devs[n / 2];
    let madm_score = (1.0 - (madm / med)).clamp(0.0, 1.0);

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
// Bounded TCP Stream Reassembler for Multi-Packet PQC ClientHellos (8 KB Cap)
// ============================================================================

const TCP_REASM_MAX_CHUNKS: usize = 32;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct TcpTupleKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

struct TcpClientHelloStream {
    chunks: Vec<(u32, Vec<u8>)>,
    last_updated: Instant,
}

impl TcpClientHelloStream {
    fn has_tls_header(&self) -> bool {
        self.chunks
            .iter()
            .any(|(_, d)| d.len() >= 2 && d[0] == 0x16 && d[1] == 0x03)
    }

    fn insert_chunk(&mut self, seq: u32, data: &[u8]) -> bool {
        if let Some((_, existing)) = self.chunks.iter_mut().find(|(s, _)| *s == seq) {
            if data.len() > existing.len() {
                *existing = data.to_vec();
            }
            return true;
        }
        if self.chunks.len() >= TCP_REASM_MAX_CHUNKS {
            return false;
        }
        self.chunks.push((seq, data.to_vec()));
        true
    }
}

enum TcpAssembleResult {
    Ready(Vec<u8>),
    Incomplete,
    Overflow,
}

pub struct TcpClientHelloReassembler {
    streams: HashMap<TcpTupleKey, TcpClientHelloStream>,
    pub overflow_drops: u64,
}

impl Default for TcpClientHelloReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpClientHelloReassembler {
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

    /// Processes a TCP segment body. Returns `Some((TlsClientHelloInfo, was_reassembled))`
    /// if a complete single-packet OR multi-packet reassembled ClientHello was extracted.
    pub fn feed_segment(
        &mut self,
        key: TcpTupleKey,
        seq: u32,
        tcp_body: &[u8],
    ) -> Option<(TlsClientHelloInfo, bool)> {
        if tcp_body.is_empty() {
            return None;
        }
        let now = Instant::now();
        self.prune_expired(now);

        let is_tls_start = tcp_body.len() >= 2 && tcp_body[0] == 0x16 && tcp_body[1] == 0x03;

        // Fast-path: complete single-segment TLS Handshake ClientHello (when no partial stream exists)
        if !self.streams.contains_key(&key)
            && tcp_body.len() >= 6
            && is_tls_start
            && tcp_body[5] == 0x01
        {
            let rec_len = u16::from_be_bytes([tcp_body[3], tcp_body[4]]) as usize;
            let total_needed = 5usize.saturating_add(rec_len);
            if total_needed > REASSEMBLY_MAX_BYTES {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
                return None;
            }
            if tcp_body.len() >= total_needed {
                if let Some(info) = inspect_tls_client_hello_detailed(&tcp_body[..total_needed]) {
                    return Some((info, false));
                }
                return None;
            }
        }

        // Ignore obvious non-TLS plaintext beginnings or oversized single non-TLS bulk segments
        if !self.streams.contains_key(&key) {
            if tcp_body.starts_with(b"GET ")
                || tcp_body.starts_with(b"POST ")
                || tcp_body.starts_with(b"HEAD ")
                || tcp_body.starts_with(b"PUT ")
                || tcp_body.starts_with(b"DELETE ")
                || tcp_body.starts_with(b"OPTIONS ")
                || tcp_body.starts_with(b"HTTP/")
                || tcp_body.starts_with(b"SSH-")
            {
                return None;
            }
            if tcp_body.len() > REASSEMBLY_MAX_BYTES {
                if is_tls_start {
                    self.overflow_drops = self.overflow_drops.saturating_add(1);
                }
                return None;
            }
            if self.streams.len() >= REASSEMBLY_MAX_STREAMS {
                if let Some(oldest) = self
                    .streams
                    .iter()
                    .min_by_key(|(_, v)| v.last_updated)
                    .map(|(k, _)| k.clone())
                {
                    self.streams.remove(&oldest);
                }
            }
        }

        let stream = self.streams.entry(key.clone()).or_insert_with(|| TcpClientHelloStream {
            chunks: Vec::with_capacity(4),
            last_updated: now,
        });
        stream.last_updated = now;

        if !stream.insert_chunk(seq, tcp_body) {
            let had_tls = stream.has_tls_header();
            self.streams.remove(&key);
            if had_tls {
                self.overflow_drops = self.overflow_drops.saturating_add(1);
            }
            return None;
        }

        match try_assemble_tcp_chunks(&stream.chunks) {
            TcpAssembleResult::Ready(buf) => {
                self.streams.remove(&key);
                inspect_tls_client_hello_detailed(&buf).map(|info| (info, true))
            }
            TcpAssembleResult::Overflow => {
                let had_tls = stream.has_tls_header();
                self.streams.remove(&key);
                if had_tls {
                    self.overflow_drops = self.overflow_drops.saturating_add(1);
                }
                None
            }
            TcpAssembleResult::Incomplete => None,
        }
    }
}

fn try_assemble_from_base(chunks: &[(u32, Vec<u8>)], base_seq: u32) -> TcpAssembleResult {
    let mut buf: Vec<u8> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut total_unique = 0usize;

    for (c_seq, data) in chunks {
        if data.is_empty() {
            continue;
        }
        let rel = c_seq.wrapping_sub(base_seq) as i32;
        let (start, slice): (usize, &[u8]) = if rel < 0 {
            let neg = rel.unsigned_abs() as usize;
            if neg >= data.len() {
                // Pre-base_seq retransmit: ignore cleanly without false overflow_drops
                continue;
            }
            (0usize, &data[neg..])
        } else {
            (rel as usize, data.as_slice())
        };

        let Some(end) = start.checked_add(slice.len()) else {
            return TcpAssembleResult::Overflow;
        };
        if end > REASSEMBLY_MAX_BYTES {
            return TcpAssembleResult::Overflow;
        }
        if buf.len() < end {
            buf.resize(end, 0);
        }

        // Write only into uncovered intervals so smaller retransmits never overwrite longer data
        let mut pos = start;
        for &(r_start, r_end) in &ranges {
            if r_end <= pos {
                continue;
            }
            if r_start >= end {
                break;
            }
            if pos < r_start {
                let write_end = r_start.min(end);
                buf[pos..write_end].copy_from_slice(&slice[(pos - start)..(write_end - start)]);
            }
            pos = pos.max(r_end).min(end);
            if pos >= end {
                break;
            }
        }
        if pos < end {
            buf[pos..end].copy_from_slice(&slice[(pos - start)..(end - start)]);
        }

        ranges.push((start, end));
        ranges.sort_unstable_by_key(|r| (r.0, r.1));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        ranges = merged;
        total_unique = ranges.iter().map(|(s, e)| e - s).sum();
        if total_unique > REASSEMBLY_MAX_BYTES {
            return TcpAssembleResult::Overflow;
        }
    }

    let contig_len = match ranges.first() {
        Some(&(0, end)) => end,
        _ => return TcpAssembleResult::Incomplete,
    };
    if contig_len < 5 {
        return TcpAssembleResult::Incomplete;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        // Might be an out-of-order continuation segment waiting for segment 1 (0x16 0x03 ...).
        // If total unique bytes already hit cap, drop; otherwise keep waiting.
        if total_unique >= REASSEMBLY_MAX_BYTES {
            return TcpAssembleResult::Overflow;
        }
        return TcpAssembleResult::Incomplete;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total_needed = 5usize.saturating_add(rec_len);
    if total_needed > REASSEMBLY_MAX_BYTES {
        return TcpAssembleResult::Overflow;
    }
    if contig_len < total_needed {
        return TcpAssembleResult::Incomplete;
    }
    TcpAssembleResult::Ready(buf[..total_needed].to_vec())
}

fn try_assemble_tcp_chunks(chunks: &[(u32, Vec<u8>)]) -> TcpAssembleResult {
    if chunks.is_empty() {
        return TcpAssembleResult::Incomplete;
    }
    let ref_seq = chunks[0].0;
    // Collect candidate TLS ClientHello anchor sequence numbers:
    // Priority 0: chunks starting with TLS Handshake record header (0x16 0x03).
    // Priority 1: 1-byte split TLS record start [0x16].
    // Trying each candidate prevents stale pre-handshake segments (e.g. seq=900 [0x16,0x03,0x01])
    // from trapping base_seq and blocking reassembly of a valid subsequent handshake.
    let mut candidates: Vec<(u8, i32, u32)> = Vec::new();
    for (s, d) in chunks {
        if d.len() >= 2 && d[0] == 0x16 && d[1] == 0x03 {
            candidates.push((0, s.wrapping_sub(ref_seq) as i32, *s));
        } else if d.len() == 1 && d[0] == 0x16 {
            candidates.push((1, s.wrapping_sub(ref_seq) as i32, *s));
        }
    }
    candidates.sort_unstable_by_key(|&(prio, rel, _)| (prio, rel));
    let mut seen_seq = HashSet::new();
    let mut ordered_anchors: Vec<u32> = Vec::with_capacity(candidates.len().max(1));
    for (_, _, s) in candidates {
        if seen_seq.insert(s) {
            ordered_anchors.push(s);
        }
    }
    if ordered_anchors.is_empty() {
        let earliest = chunks
            .iter()
            .min_by_key(|(s, _)| s.wrapping_sub(ref_seq) as i32)
            .map(|(s, _)| *s)
            .unwrap_or(ref_seq);
        ordered_anchors.push(earliest);
    }

    let mut any_incomplete = false;
    for anchor in ordered_anchors {
        match try_assemble_from_base(chunks, anchor) {
            TcpAssembleResult::Ready(buf) => return TcpAssembleResult::Ready(buf),
            TcpAssembleResult::Incomplete => any_incomplete = true,
            TcpAssembleResult::Overflow => {}
        }
    }
    if any_incomplete {
        TcpAssembleResult::Incomplete
    } else {
        TcpAssembleResult::Overflow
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
    pqc_x25519mlkem768: bool,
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
    backend: String,
    capture_mode: String,
    elevation_required: bool,
    fallback_reason: Option<String>,
    pktmon_active: bool,
    sio_rcvall_active: bool,
    local_ip: String,
    local_ips: Vec<IpAddr>,
    total_packets: u64,
    ipv4_packets: u64,
    ipv6_packets: u64,
    dropped_packets: u64,
    window_tx: u64,
    window_rx: u64,
    window_ts: u64,
    last_tx_bps: u64,
    last_rx_bps: u64,
    tls_sni_seen: HashSet<String>,
    ja4_threat_hits: usize,
    wire_dns_count: usize,
    quic_v1_count: u64,
    quic_v2_count: u64,
    quic_initial_decrypted: u64,
    quic_decrypt_errors: u64,
    pqc_x25519mlkem768_count: u64,
    pqc_client_hellos: u64,
    tcp_reassembled_client_hellos: u64,
    quic_reassembled_client_hellos: u64,
    dns_client_etw_active: bool,
    etw_dns_domains: HashMap<String, u64>,
    etw_dns_ips: HashMap<String, u64>,
    wire_dns_ips: HashMap<String, u64>,
    syn_timestamps: HashMap<(IpAddr, u16, IpAddr, u16), Instant>,
    ch_timestamps: HashMap<(IpAddr, u16, IpAddr, u16), (Instant, f64)>,
    rtt_samples: VecDeque<WireRttSample>,
    ja4_mismatch_alerts: u64,
    lots_exfiltration_alerts: u64,
    shadow_doh_alerts: u64,
    rtt_proxy_anomalies: u64,
    alerts: VecDeque<WireAnomalyAlert>,
    pending_alerts: VecDeque<WireAnomalyAlert>,
    alert_dedupe: HashSet<String>,
    tcp_reasm: TcpClientHelloReassembler,
    quic_reasm: QuicCryptoReassembler,
    flows: HashMap<(u8, IpAddr, u16), FlowRecord>,
    recent_events: VecDeque<WireDpiEvent>,
    ip_to_domain: HashMap<String, String>,
    ip_to_ja4: HashMap<String, String>,
    socket_pid_cache: (Instant, HashMap<(u8, IpAddr, u16), u32>),
    etw_flow_pids: HashMap<(u8, IpAddr, u16), u32>,
}

impl SnifferState {
    fn new(local_ip: String, local_ips: Vec<IpAddr>) -> Self {
        Self {
            backend: "socket_fallback_needs_admin".to_string(),
            capture_mode: "SocketFallbackNeedsAdmin".to_string(),
            elevation_required: !crate::engine::blocker::is_windows_admin(),
            fallback_reason: if crate::engine::blocker::is_windows_admin() {
                None
            } else {
                Some("Administrator privileges required for PktMon ETW or raw socket capture".to_string())
            },
            pktmon_active: false,
            sio_rcvall_active: false,
            local_ip,
            local_ips,
            total_packets: 0,
            ipv4_packets: 0,
            ipv6_packets: 0,
            dropped_packets: 0,
            window_tx: 0,
            window_rx: 0,
            window_ts: now_secs(),
            last_tx_bps: 0,
            last_rx_bps: 0,
            tls_sni_seen: HashSet::new(),
            ja4_threat_hits: 0,
            wire_dns_count: 0,
            quic_v1_count: 0,
            quic_v2_count: 0,
            quic_initial_decrypted: 0,
            quic_decrypt_errors: 0,
            pqc_x25519mlkem768_count: 0,
            pqc_client_hellos: 0,
            tcp_reassembled_client_hellos: 0,
            quic_reassembled_client_hellos: 0,
            dns_client_etw_active: false,
            etw_dns_domains: HashMap::new(),
            etw_dns_ips: HashMap::new(),
            wire_dns_ips: HashMap::new(),
            syn_timestamps: HashMap::new(),
            ch_timestamps: HashMap::new(),
            rtt_samples: VecDeque::with_capacity(MAX_RTT_SAMPLES),
            ja4_mismatch_alerts: 0,
            lots_exfiltration_alerts: 0,
            shadow_doh_alerts: 0,
            rtt_proxy_anomalies: 0,
            alerts: VecDeque::with_capacity(MAX_ALERTS_STORED),
            pending_alerts: VecDeque::with_capacity(64),
            alert_dedupe: HashSet::new(),
            tcp_reasm: TcpClientHelloReassembler::new(),
            quic_reasm: QuicCryptoReassembler::new(),
            flows: HashMap::new(),
            recent_events: VecDeque::with_capacity(MAX_RECENT_EVENTS + 4),
            ip_to_domain: HashMap::new(),
            ip_to_ja4: HashMap::new(),
            socket_pid_cache: (
                Instant::now() - Duration::from_secs(10),
                HashMap::new(),
            ),
            etw_flow_pids: HashMap::new(),
        }
    }

    fn push_alert(&mut self, alert: WireAnomalyAlert, dedupe_key: &str) {
        if self.alert_dedupe.len() > 1024 {
            self.alert_dedupe.clear();
        }
        if !self.alert_dedupe.insert(dedupe_key.to_string()) {
            return;
        }
        match alert.category.as_str() {
            "ja4_mismatch" => {
                self.ja4_mismatch_alerts = self.ja4_mismatch_alerts.saturating_add(1);
            }
            "lots_exfiltration" => {
                self.lots_exfiltration_alerts = self.lots_exfiltration_alerts.saturating_add(1);
            }
            "shadow_doh" => {
                self.shadow_doh_alerts = self.shadow_doh_alerts.saturating_add(1);
            }
            "rtt_proxy_anomaly" => {
                self.rtt_proxy_anomalies = self.rtt_proxy_anomalies.saturating_add(1);
            }
            _ => {}
        }
        self.pending_alerts.push_back(alert.clone());
        while self.pending_alerts.len() > MAX_ALERTS_STORED {
            self.pending_alerts.pop_front();
        }
        self.alerts.push_front(alert);
        while self.alerts.len() > MAX_ALERTS_STORED {
            self.alerts.pop_back();
        }
    }

    fn record_rtt_sample(
        &mut self,
        remote_ip: IpAddr,
        remote_port: u16,
        rtt_tcp_ms: f64,
        rtt_tls_ms: f64,
    ) {
        if !rtt_tcp_ms.is_finite()
            || !rtt_tls_ms.is_finite()
            || rtt_tcp_ms < 0.0
            || rtt_tls_ms < 0.0
        {
            return;
        }
        let ratio = if rtt_tcp_ms >= RTT_PROXY_MIN_TCP_MS {
            (rtt_tls_ms / rtt_tcp_ms).max(0.0)
        } else {
            0.0
        };
        let anomalous = rtt_tcp_ms >= RTT_PROXY_MIN_TCP_MS
            && (rtt_tls_ms - rtt_tcp_ms) >= RTT_PROXY_MIN_DELTA_MS
            && ratio > RTT_PROXY_RATIO_THRESHOLD;
        let sample = WireRttSample {
            ts: utc_now_iso(),
            remote_ip: remote_ip.to_string(),
            remote_port,
            rtt_tcp_ms: (rtt_tcp_ms * 100.0).round() / 100.0,
            rtt_tls_ms: (rtt_tls_ms * 100.0).round() / 100.0,
            rtt_ratio: (ratio * 100.0).round() / 100.0,
            anomalous,
        };
        self.rtt_samples.push_front(sample);
        while self.rtt_samples.len() > MAX_RTT_SAMPLES {
            self.rtt_samples.pop_back();
        }
        if anomalous {
            let alert = WireAnomalyAlert {
                id: format!("wire_rtt_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                category: "rtt_proxy_anomaly".to_string(),
                severity: "HIGH".to_string(),
                title: format!("TLS Proxy Physics Anomaly -> {}:{}", remote_ip, remote_port),
                summary: format!(
                    "RTT_TLS ({:.1} ms) vs RTT_TCP ({:.1} ms) ratio {:.2}x exceeds 2.5x threshold, indicating downstream SOCKS/TLS proxy relay.",
                    rtt_tls_ms, rtt_tcp_ms, ratio
                ),
                pid: None,
                process_name: None,
                signer_cn: None,
                remote_ip: remote_ip.to_string(),
                remote_port,
                domain_or_sni: self.ip_to_domain.get(&remote_ip.to_string()).cloned(),
                ja4: self.ip_to_ja4.get(&remote_ip.to_string()).cloned(),
                rtt_tcp_ms: Some((rtt_tcp_ms * 100.0).round() / 100.0),
                rtt_tls_ms: Some((rtt_tls_ms * 100.0).round() / 100.0),
                rtt_ratio: Some((ratio * 100.0).round() / 100.0),
                out_in_ratio: None,
                pqc: false,
                mitre: "T1090".to_string(),
            };
            self.push_alert(alert, &format!("rtt:{remote_ip}:{remote_port}"));
        }
    }

    fn prune_flows(&mut self, now: u64) {
        self.flows
            .retain(|_, f| now.saturating_sub(f.last_seen_epoch) <= FLOW_IDLE_TIMEOUT_SECS);
        if self.flows.len() > MAX_FLOWS_STORED {
            let mut by_age: Vec<((u8, IpAddr, u16), bool, u64)> = self
                .flows
                .iter()
                .map(|(k, v)| (*k, v.ja4_threat.is_some(), v.last_seen_epoch))
                .collect();
            by_age.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
            let keep: HashSet<(u8, IpAddr, u16)> = by_age
                .into_iter()
                .take(MAX_FLOWS_RETURNED)
                .map(|(k, _, _)| k)
                .collect();
            self.flows.retain(|k, _| keep.contains(k));
        }
        let instant_now = Instant::now();
        self.syn_timestamps
            .retain(|_, t| instant_now.saturating_duration_since(*t) <= Duration::from_secs(30));
        self.ch_timestamps
            .retain(|_, (t, _)| instant_now.saturating_duration_since(*t) <= Duration::from_secs(30));
    }
}

pub struct WireDpiSniffer {
    state: Arc<Mutex<SnifferState>>,
    integrity_gate: Arc<Mutex<Option<Arc<ProcessIntegrityGate>>>>,
    #[allow(dead_code)]
    pktmon_guard: Arc<Mutex<Option<PktMonSessionGuard>>>,
}

impl WireDpiSniffer {
    /// Spawns the Wave 2 packet capture backend (`PktMon` ETW when elevated -> dual-stack `SIO_RCVALL`
    /// fallback -> clean `SocketFallbackNeedsAdmin` when non-elevated).
    pub fn start() -> Arc<Self> {
        let mut local_ips = Vec::new();
        let v4_opt = detect_primary_local_ipv4();
        let v6_opt = detect_primary_local_ipv6();
        if let Some(v4) = v4_opt {
            local_ips.push(IpAddr::V4(v4));
        }
        if let Some(v6) = v6_opt {
            local_ips.push(IpAddr::V6(v6));
        }
        let initial_ip = v4_opt
            .map(|ip| ip.to_string())
            .or_else(|| v6_opt.map(|ip| ip.to_string()))
            .unwrap_or_default();

        let state = Arc::new(Mutex::new(SnifferState::new(initial_ip, local_ips.clone())));
        let pktmon_guard: Arc<Mutex<Option<PktMonSessionGuard>>> = Arc::new(Mutex::new(None));

        let sniffer = Arc::new(Self {
            state: Arc::clone(&state),
            integrity_gate: Arc::new(Mutex::new(None)),
            pktmon_guard: Arc::clone(&pktmon_guard),
        });

        let thread_state = Arc::clone(&state);
        let guard_slot = Arc::clone(&pktmon_guard);
        let _ = std::thread::Builder::new()
            .name("tracebox-wire-dpi".to_string())
            .spawn(move || {
                run_capture_backend(thread_state, guard_slot, v4_opt, v6_opt);
            });

        sniffer
    }

    /// Isolated constructor for unit tests (spawns no live OS capture threads).
    #[cfg(test)]
    pub(crate) fn new_for_test(local_ip: IpAddr) -> Arc<Self> {
        let state = Arc::new(Mutex::new(SnifferState::new(
            local_ip.to_string(),
            vec![local_ip],
        )));
        Arc::new(Self {
            state,
            integrity_gate: Arc::new(Mutex::new(None)),
            pktmon_guard: Arc::new(Mutex::new(None)),
        })
    }

    pub fn attach_process_integrity(&self, gate: Arc<ProcessIntegrityGate>) {
        if let Ok(mut g) = self.integrity_gate.lock() {
            *g = Some(gate);
        }
    }

    pub fn set_dns_client_etw_active(&self, active: bool) {
        if let Ok(mut st) = self.state.lock() {
            st.dns_client_etw_active = active;
        }
    }

    pub fn ingest_etw_dns(&self, query_name: &str, query_results: &str) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        st.dns_client_etw_active = true;
        let now = now_secs();
        let dom = query_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if !dom.is_empty() {
            if st.etw_dns_domains.len() >= MAX_CACHE_ENTRIES && !st.etw_dns_domains.contains_key(&dom)
            {
                st.etw_dns_domains.clear();
            }
            st.etw_dns_domains.insert(dom.clone(), now);
        }
        for tok in query_results.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
            let clean = tok.trim();
            if let Ok(ip) = clean.parse::<IpAddr>() {
                let ip_s = ip.to_string();
                if st.etw_dns_ips.len() >= MAX_CACHE_ENTRIES && !st.etw_dns_ips.contains_key(&ip_s) {
                    st.etw_dns_ips.clear();
                }
                st.etw_dns_ips.insert(ip_s.clone(), now);
                if !dom.is_empty() {
                    st.ip_to_domain.insert(ip_s, dom.clone());
                }
            }
        }
    }

    pub fn ingest_etw_network_flow(
        &self,
        pid: u32,
        proto: &str,
        daddr: &str,
        dport: u16,
    ) {
        if pid <= 4 {
            return;
        }
        let Ok(ip) = daddr.trim().parse::<IpAddr>() else {
            return;
        };
        let proto_num = if proto.eq_ignore_ascii_case("tcp") {
            6u8
        } else if proto.eq_ignore_ascii_case("udp") {
            17u8
        } else {
            return;
        };
        if let Ok(mut st) = self.state.lock() {
            if st.etw_flow_pids.len() >= MAX_CACHE_ENTRIES {
                st.etw_flow_pids.clear();
            }
            st.etw_flow_pids.insert((proto_num, ip, dport), pid);
        }
    }

    pub fn ingest_ip_packet(&self, ip_ver: u8, pkt: &[u8]) {
        let local_ips = self
            .state
            .lock()
            .map(|st| st.local_ips.clone())
            .unwrap_or_default();
        match ip_ver {
            4 => process_ipv4_packet_multi(pkt, &local_ips, &self.state),
            6 => process_ipv6_packet(pkt, &local_ips, &self.state),
            _ => {}
        }
    }

    /// Evaluates F11 detectors (JA4 mismatch, LOTS exfiltration, ETW-gated Shadow-DoH)
    /// across active flows and drains any newly generated `WireAnomalyAlert`s for `TraceboxEngine`.
    pub fn evaluate_f11_and_drain_alerts(
        &self,
        etw_dns_active: bool,
    ) -> Vec<WireAnomalyAlert> {
        let gate_opt = self
            .integrity_gate
            .lock()
            .ok()
            .and_then(|g| g.clone());

        type CandidateFlow = (
            u8,
            IpAddr,
            u16,
            Option<String>,
            Option<String>,
            u64,
            u64,
            bool,
            bool,
        );
        let candidate_flows: Vec<CandidateFlow> = {
            let Ok(mut st) = self.state.lock() else {
                return Vec::new();
            };
            st.dns_client_etw_active = st.dns_client_etw_active || etw_dns_active;
            refresh_socket_cache_if_stale(&mut st);

            st.flows
                .iter()
                .filter(|(_, f)| f.direction == "OUT" || f.direction == "BOTH")
                .map(|(&(proto, ip, port), f)| {
                    (
                        proto,
                        ip,
                        port,
                        f.sni.clone(),
                        f.ja4.clone(),
                        f.tx_bytes,
                        f.rx_bytes,
                        is_external_ip(ip),
                        f.pqc_x25519mlkem768,
                    )
                })
                .collect()
        };

        for (proto, remote_ip, remote_port, sni_opt, ja4_opt, tx_bytes, rx_bytes, is_ext, is_pqc) in
            candidate_flows
        {
            if !is_ext {
                continue;
            }
            let pid_opt = {
                let Ok(st) = self.state.lock() else {
                    break;
                };
                st.socket_pid_cache
                    .1
                    .get(&(proto, remote_ip, remote_port))
                    .copied()
                    .or_else(|| st.etw_flow_pids.get(&(proto, remote_ip, remote_port)).copied())
            };

            let (proc_name_opt, signer_cn_opt, sig_valid) = match (pid_opt, gate_opt.as_ref()) {
                (Some(pid), Some(gate)) => {
                    let v = gate.verify_pid(pid, &[]);
                    (
                        Some(v.process_name),
                        if v.signer_cn.is_empty() {
                            None
                        } else {
                            Some(v.signer_cn)
                        },
                        v.signature_valid,
                    )
                }
                _ => (None, None, false),
            };

            let Ok(mut st) = self.state.lock() else {
                break;
            };
            evaluate_flow_f11_detectors(
                &mut st,
                remote_ip,
                remote_port,
                sni_opt.as_deref(),
                ja4_opt.as_deref(),
                tx_bytes,
                rx_bytes,
                pid_opt,
                proc_name_opt.as_deref(),
                signer_cn_opt.as_deref(),
                sig_valid,
                is_pqc,
            );
        }

        let Ok(mut st) = self.state.lock() else {
            return Vec::new();
        };
        st.pending_alerts.drain(..).collect()
    }

    pub fn snapshot(&self) -> WireDpiSnapshot {
        let Ok(mut st) = self.state.lock() else {
            return WireDpiSnapshot {
                capture_mode: "Unavailable".to_string(),
                ..Default::default()
            };
        };
        let now = now_secs();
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

    pub fn status_v2(&self, etw_dns_active: bool) -> WireStatusV2 {
        let Ok(mut st) = self.state.lock() else {
            return WireStatusV2 {
                backend: "unavailable".to_string(),
                capture_mode: "Unavailable".to_string(),
                ja4_core_spec: "BSD-3 JA4 (TLS/QUIC ClientHello)".to_string(),
                reassembly_buffer_cap_bytes: REASSEMBLY_MAX_BYTES,
                ..Default::default()
            };
        };
        let now = now_secs();
        st.prune_flows(now);
        st.dns_client_etw_active = st.dns_client_etw_active || etw_dns_active;

        let pktmon_dropped = self
            .pktmon_guard
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.stats.packets_dropped.load(Ordering::Relaxed)))
            .unwrap_or(0);

        let max_rtt_ratio = st
            .rtt_samples
            .iter()
            .map(|r| r.rtt_ratio)
            .fold(0.0f64, f64::max);
        let avg_rtt_ratio = if st.rtt_samples.is_empty() {
            0.0
        } else {
            let sum: f64 = st.rtt_samples.iter().map(|r| r.rtt_ratio).sum();
            ((sum / (st.rtt_samples.len() as f64)) * 100.0).round() / 100.0
        };

        let alerts = st
            .alerts
            .iter()
            .cloned()
            .map(|mut a| {
                a.title = sanitize_r5_text(&a.title);
                a.summary = sanitize_r5_text(&a.summary);
                a.process_name = a.process_name.map(|s| sanitize_r5_text(&s));
                a.signer_cn = a.signer_cn.map(|s| sanitize_r5_text(&s));
                a.domain_or_sni = a.domain_or_sni.map(|s| sanitize_r5_text(&s));
                a.remote_ip = sanitize_r5_text(&a.remote_ip);
                a
            })
            .collect();

        let rtt_samples = st
            .rtt_samples
            .iter()
            .cloned()
            .map(|mut r| {
                r.remote_ip = sanitize_r5_text(&r.remote_ip);
                r
            })
            .collect();

        WireStatusV2 {
            backend: st.backend.clone(),
            capture_mode: st.capture_mode.clone(),
            elevation_required: st.elevation_required,
            fallback_reason: st.fallback_reason.as_deref().map(sanitize_r5_text),
            pktmon_active: st.pktmon_active,
            sio_rcvall_active: st.sio_rcvall_active,
            ipv6_supported: true,
            wintun_supported: true,
            loopback_supported: true,
            dns_client_etw_active: st.dns_client_etw_active,
            total_packets: st.total_packets,
            ipv4_packets: st.ipv4_packets,
            ipv6_packets: st.ipv6_packets,
            dropped_packets: st.dropped_packets.max(pktmon_dropped),
            active_flows: st.flows.len(),
            quic_v1_count: st.quic_v1_count,
            quic_v2_count: st.quic_v2_count,
            quic_initial_decrypted: st.quic_initial_decrypted,
            quic_decrypt_errors: st.quic_decrypt_errors,
            pqc_x25519mlkem768_count: st.pqc_x25519mlkem768_count,
            pqc_client_hellos: st.pqc_client_hellos,
            tcp_reassembled_client_hellos: st.tcp_reassembled_client_hellos,
            quic_reassembled_client_hellos: st.quic_reassembled_client_hellos,
            reassembly_buffer_cap_bytes: REASSEMBLY_MAX_BYTES,
            reassembly_active_streams: st.tcp_reasm.active_stream_count()
                + st.quic_reasm.active_stream_count(),
            ja4_core_spec: "BSD-3 JA4 (TLS/QUIC ClientHello)".to_string(),
            ja4_count: st.ip_to_ja4.len(),
            ja4db_entries: ja4db_entries().len(),
            ja4_mismatch_alerts: st.ja4_mismatch_alerts,
            lots_exfiltration_alerts: st.lots_exfiltration_alerts,
            shadow_doh_alerts: st.shadow_doh_alerts,
            rtt_proxy_anomalies: st.rtt_proxy_anomalies,
            max_rtt_ratio,
            avg_rtt_ratio,
            alerts,
            rtt_samples,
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

use std::sync::atomic::Ordering;

fn refresh_socket_cache_if_stale(st: &mut SnifferState) {
    if st.socket_pid_cache.0.elapsed() < Duration::from_secs(2) {
        return;
    }
    let mut map = HashMap::new();
    let af = netstat2::AddressFamilyFlags::IPV4 | netstat2::AddressFamilyFlags::IPV6;
    let pf = netstat2::ProtocolFlags::TCP | netstat2::ProtocolFlags::UDP;
    if let Ok(sockets) = netstat2::get_sockets_info(af, pf) {
        for si in sockets {
            let Some(&pid) = si.associated_pids.first() else {
                continue;
            };
            match si.protocol_socket_info {
                netstat2::ProtocolSocketInfo::Tcp(t) => {
                    map.insert((6u8, t.remote_addr, t.remote_port), pid);
                }
                netstat2::ProtocolSocketInfo::Udp(u) => {
                    if let IpAddr::V4(v4) = u.local_addr {
                        if !v4.is_unspecified() {
                            map.insert((17u8, IpAddr::V4(v4), u.local_port), pid);
                        }
                    }
                }
            }
        }
    }
    st.socket_pid_cache = (Instant::now(), map);
}

#[allow(clippy::too_many_arguments)]
fn evaluate_flow_f11_detectors(
    st: &mut SnifferState,
    remote_ip: IpAddr,
    remote_port: u16,
    sni: Option<&str>,
    ja4: Option<&str>,
    tx_bytes: u64,
    rx_bytes: u64,
    pid: Option<u32>,
    proc_name: Option<&str>,
    signer_cn: Option<&str>,
    sig_valid: bool,
    is_pqc: bool,
) {
    let proc_lower = proc_name.unwrap_or("").trim().to_ascii_lowercase();
    let is_browser = BROWSER_NAMES.contains(&proc_lower.as_str());
    let remote_ip_str = remote_ip.to_string();

    // 1. JA4-vs-Process Identity Mismatch (`ja4_mismatch`)
    if let Some(j) = ja4 {
        if let Some(threat_label) = match_ja4_threat(j) {
            let alert = WireAnomalyAlert {
                id: format!("wire_ja4_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                category: "ja4_mismatch".to_string(),
                severity: "CRITICAL".to_string(),
                title: format!("JA4 Threat Profile: {threat_label}"),
                summary: format!(
                    "Process {} (PID {:?}) emitted known offensive JA4 {} to {}:{}",
                    proc_name.unwrap_or("unknown"),
                    pid,
                    j,
                    remote_ip_str,
                    remote_port
                ),
                pid,
                process_name: proc_name.map(str::to_string),
                signer_cn: signer_cn.map(str::to_string),
                remote_ip: remote_ip_str.clone(),
                remote_port,
                domain_or_sni: sni.map(str::to_string),
                ja4: Some(j.to_string()),
                rtt_tcp_ms: None,
                rtt_tls_ms: None,
                rtt_ratio: None,
                out_in_ratio: None,
                pqc: is_pqc,
                mitre: "T1071.001".to_string(),
            };
            st.push_alert(alert, &format!("ja4_threat:{remote_ip_str}:{j}"));
        } else if let Some(entry) = lookup_ja4db(j) {
            if !proc_lower.is_empty() {
                let proc_matches = entry.expected_procs.is_empty()
                    || entry
                        .expected_procs
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&proc_lower));
                let signer_matches = entry.expected_signers.is_empty()
                    || signer_cn.is_some_and(|cn| {
                        entry
                            .expected_signers
                            .iter()
                            .any(|s| cn.to_ascii_lowercase().contains(&s.to_ascii_lowercase()))
                    });
                let is_microsoft_sys = signer_cn
                    .is_some_and(|cn| cn.to_ascii_lowercase().contains("microsoft"))
                    && sig_valid;

                let mismatch = (entry.suspicious_for_system && is_microsoft_sys)
                    || (!entry.expected_signers.is_empty()
                        && !proc_matches
                        && !signer_matches
                        && !is_browser);

                if mismatch {
                    let alert = WireAnomalyAlert {
                        id: format!("wire_ja4m_{}", uuid::Uuid::new_v4().simple()),
                        ts: utc_now_iso(),
                        category: "ja4_mismatch".to_string(),
                        severity: "HIGH".to_string(),
                        title: format!(
                            "JA4-vs-Process Identity Mismatch ({} -> {})",
                            proc_name.unwrap_or("unknown"),
                            entry.family
                        ),
                        summary: format!(
                            "Process '{}' (signer '{}') produced {} TLS stack JA4 '{}' ({}).",
                            proc_name.unwrap_or("unknown"),
                            signer_cn.unwrap_or("Unsigned"),
                            entry.family,
                            j,
                            entry.description
                        ),
                        pid,
                        process_name: proc_name.map(str::to_string),
                        signer_cn: signer_cn.map(str::to_string),
                        remote_ip: remote_ip_str.clone(),
                        remote_port,
                        domain_or_sni: sni.map(str::to_string),
                        ja4: Some(j.to_string()),
                        rtt_tcp_ms: None,
                        rtt_tls_ms: None,
                        rtt_ratio: None,
                        out_in_ratio: None,
                        pqc: is_pqc,
                        mitre: "T1036".to_string(),
                    };
                    st.push_alert(alert, &format!("ja4_mismatch:{proc_lower}:{j}"));
                }
            }
        }
    }

    // 2. LOTS (Living Off Trusted Sites) Exfiltration Radar (`lots_exfiltration`)
    if let Some(host) = sni.or_else(|| st.ip_to_domain.get(&remote_ip_str).map(String::as_str)) {
        let host_l = host.to_ascii_lowercase();
        let is_lots = LOTS_DOMAINS
            .iter()
            .any(|d| host_l == *d || host_l.ends_with(&format!(".{d}")));
        let out_in_ratio = (tx_bytes as f64) / (rx_bytes.max(1) as f64);
        if is_lots
            && tx_bytes > LOTS_EXFIL_MIN_BYTES
            && out_in_ratio > LOTS_OUT_IN_RATIO
            && !is_browser
        {
            let alert = WireAnomalyAlert {
                id: format!("wire_lots_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                category: "lots_exfiltration".to_string(),
                severity: "HIGH".to_string(),
                title: format!("LOTS C2/Exfiltration Radar: {host_l}"),
                summary: format!(
                    "Non-browser process {} uploaded {} KB to trusted LOTS domain {} (out/in ratio {:.1}x).",
                    proc_name.unwrap_or("unknown"),
                    tx_bytes / 1024,
                    host_l,
                    out_in_ratio
                ),
                pid,
                process_name: proc_name.map(str::to_string),
                signer_cn: signer_cn.map(str::to_string),
                remote_ip: remote_ip_str.clone(),
                remote_port,
                domain_or_sni: Some(host_l.clone()),
                ja4: ja4.map(str::to_string),
                rtt_tcp_ms: None,
                rtt_tls_ms: None,
                rtt_ratio: None,
                out_in_ratio: Some((out_in_ratio * 100.0).round() / 100.0),
                pqc: is_pqc,
                mitre: "T1567.002".to_string(),
            };
            st.push_alert(alert, &format!("lots:{host_l}:{}", proc_lower));
        }
    }

    // 3. Shadow-DoH & Hardcoded-IP C2 — STRICTLY gated on active `DNS-Client` ETW!
    if st.dns_client_etw_active && !is_browser {
        let sni_l = sni.map(|s| s.to_ascii_lowercase());
        let is_doh_ip = KNOWN_DOH_IPS.contains(&remote_ip_str.as_str()) && remote_port == 443;
        let is_doh_sni = sni_l
            .as_deref()
            .is_some_and(|h| KNOWN_DOH_SNIS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}"))));
        let no_etw_dns_for_ip = !st.etw_dns_ips.contains_key(&remote_ip_str)
            && !st.wire_dns_ips.contains_key(&remote_ip_str);
        let no_etw_dns_for_sni = sni_l
            .as_deref()
            .is_some_and(|h| !st.etw_dns_domains.contains_key(h));
        let is_raw_ip_tls = ja4.is_some_and(|j| j.get(3..4) == Some("i"));

        if is_doh_ip || is_doh_sni || (is_raw_ip_tls && no_etw_dns_for_ip) {
            let reason = if is_doh_ip || is_doh_sni {
                "Direct encrypted DNS-over-HTTPS (Shadow-DoH) bypassing OS DNS-Client"
            } else if no_etw_dns_for_sni {
                "TLS connection lacking corresponding Windows DNS-Client ETW 3008 lookup"
            } else {
                "Hardcoded external IP TLS connection with zero DNS-Client ETW resolution"
            };
            let alert = WireAnomalyAlert {
                id: format!("wire_doh_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                category: "shadow_doh".to_string(),
                severity: "HIGH".to_string(),
                title: format!("Shadow-DoH / Unresolved C2: {}:{}", remote_ip_str, remote_port),
                summary: format!(
                    "{reason} (process={}, SNI={}).",
                    proc_name.unwrap_or("unknown"),
                    sni.unwrap_or("none")
                ),
                pid,
                process_name: proc_name.map(str::to_string),
                signer_cn: signer_cn.map(str::to_string),
                remote_ip: remote_ip_str.clone(),
                remote_port,
                domain_or_sni: sni.map(str::to_string),
                ja4: ja4.map(str::to_string),
                rtt_tcp_ms: None,
                rtt_tls_ms: None,
                rtt_ratio: None,
                out_in_ratio: None,
                pqc: is_pqc,
                mitre: "T1071.004".to_string(),
            };
            st.push_alert(alert, &format!("shadow_doh:{remote_ip_str}:{remote_port}"));
        }
    }
}

fn is_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !(oct[0] == 100 && (64..=127).contains(&oct[1]))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) != 0xfc00 && (seg0 & 0xffc0) != 0xfe80
        }
    }
}

// ============================================================================
// IPv4 + IPv6 Packet Decoders & Flow Aggregator
// ============================================================================

#[cfg(test)]
fn process_ipv4_packet(pkt: &[u8], local_ip: Ipv4Addr, state: &Arc<Mutex<SnifferState>>) {
    process_ipv4_packet_multi(pkt, &[IpAddr::V4(local_ip)], state);
}

fn process_ipv4_packet_multi(
    pkt: &[u8],
    local_ips: &[IpAddr],
    state: &Arc<Mutex<SnifferState>>,
) {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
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
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));

    let outbound = local_ips.contains(&src_ip)
        || (!local_ips.contains(&dst_ip)
            && matches!(src_ip, IpAddr::V4(v) if v.is_private() || v.is_loopback()));

    let remote_ip = if outbound { dst_ip } else { src_ip };
    if let IpAddr::V4(rv4) = remote_ip {
        if rv4.is_multicast() || rv4.is_broadcast() || rv4.is_unspecified() {
            return;
        }
    }

    process_transport_payload(
        4,
        proto_num,
        src_ip,
        dst_ip,
        outbound,
        pkt_len,
        &pkt[ihl..pkt_len],
        state,
    );
}

/// Processes an IPv6 packet, traversing up to 8 IPv6 extension headers down to TCP/UDP/ICMPv6.
fn process_ipv6_packet(
    pkt: &[u8],
    local_ips: &[IpAddr],
    state: &Arc<Mutex<SnifferState>>,
) {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let pkt_len = (40 + payload_len).min(pkt.len());
    let mut next_hdr = pkt[6];
    let mut src_octs = [0u8; 16];
    let mut dst_octs = [0u8; 16];
    src_octs.copy_from_slice(&pkt[8..24]);
    dst_octs.copy_from_slice(&pkt[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octs));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octs));

    let mut offset = 40usize;
    for _ in 0..8 {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 2 > pkt_len {
                    return;
                }
                let hdr_ext_len = (pkt[offset + 1] as usize + 1) * 8;
                next_hdr = pkt[offset];
                offset += hdr_ext_len;
            }
            // Fragment (44)
            44 => {
                if offset + 8 > pkt_len {
                    return;
                }
                next_hdr = pkt[offset];
                offset += 8;
            }
            _ => break,
        }
    }
    if offset >= pkt_len {
        return;
    }

    let outbound = local_ips.contains(&src_ip)
        || (!local_ips.contains(&dst_ip)
            && matches!(src_ip, IpAddr::V6(v) if v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80));
    let remote_ip = if outbound { dst_ip } else { src_ip };
    if let IpAddr::V6(rv6) = remote_ip {
        if rv6.is_multicast() || rv6.is_unspecified() {
            return;
        }
    }

    process_transport_payload(
        6,
        next_hdr,
        src_ip,
        dst_ip,
        outbound,
        pkt_len,
        &pkt[offset..pkt_len],
        state,
    );
}

#[allow(clippy::too_many_arguments)]
fn process_transport_payload(
    ip_ver: u8,
    proto_num: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    outbound: bool,
    pkt_len: usize,
    payload: &[u8],
    state: &Arc<Mutex<SnifferState>>,
) {
    let remote_ip = if outbound { dst_ip } else { src_ip };
    let remote_ip_str = remote_ip.to_string();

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

    let mut quic_v1_inc = 0u64;
    let mut quic_v2_inc = 0u64;
    let mut quic_dec_inc = 0u64;
    let mut quic_err_inc = 0u64;
    let mut quic_reasm_inc = 0u64;
    let mut tcp_reasm_inc = 0u64;
    let mut pqc_inc = 0u64;

    let mut syn_event: Option<(IpAddr, u16, IpAddr, u16)> = None;
    let mut syn_ack_event: Option<(IpAddr, u16, IpAddr, u16)> = None;
    let mut ch_sent_event: Option<(IpAddr, u16, IpAddr, u16)> = None;
    let mut sh_recv_event: Option<(IpAddr, u16, IpAddr, u16)> = None;

    match proto_num {
        1 | 58 => {
            if payload.len() < 4 {
                return;
            }
            proto_label = if proto_num == 58 { "ICMPv6" } else { "ICMP" };
            detail = if proto_num == 58 {
                format!("ICMPv6 Type {}", payload[0])
            } else {
                icmp_type_label(payload[0]).to_string()
            };
            record_event = true;
        }
        17 => {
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
            } else if is_quic_initial_candidate(udp_data) || remote_port == 443 {
                proto_label = "QUIC";
                if is_quic_initial_candidate(udp_data) {
                    match decrypt_quic_initial_packet(udp_data) {
                        Ok(dec) => {
                            quic_dec_inc = 1;
                            if dec.version == QUIC_VERSION_V1 {
                                quic_v1_inc = 1;
                            } else if dec.version == QUIC_VERSION_V2 {
                                quic_v2_inc = 1;
                            }
                            let stream_key = QuicStreamKey {
                                src_ip,
                                src_port: sp,
                                dst_ip,
                                dst_port: dp,
                                dcid: dec.dcid.clone(),
                            };
                            if let Ok(mut st) = state.lock() {
                                if let Some((info, multi)) =
                                    st.quic_reasm.insert_chunks(stream_key, &dec.crypto_chunks)
                                {
                                    if multi {
                                        quic_reasm_inc = 1;
                                    }
                                    if info.pqc_x25519mlkem768 {
                                        pqc_inc = 1;
                                    }
                                    let threat = match_ja4_threat(&info.ja4).map(str::to_string);
                                    let v_tag = if dec.version == QUIC_VERSION_V2 {
                                        "QUICv2"
                                    } else {
                                        "QUICv1"
                                    };
                                    let pqc_tag = if info.pqc_x25519mlkem768 {
                                        " [PQC X25519MLKEM768]"
                                    } else {
                                        ""
                                    };
                                    if let Some(ref host) = info.sni {
                                        detail = format!(
                                            "{v_tag}{pqc_tag} SNI: {host} [JA4 {}]",
                                            &info.ja4[..info.ja4.len().min(10)]
                                        );
                                        new_domains.push((remote_ip_str.clone(), host.clone()));
                                    } else {
                                        detail = format!(
                                            "{v_tag}{pqc_tag} (No SNI) [JA4 {}]",
                                            &info.ja4[..info.ja4.len().min(10)]
                                        );
                                    }
                                    found_sni = info.sni;
                                    found_ja4 = Some(info.ja4);
                                    found_ja4_threat = threat;
                                    record_event = true;
                                }
                            }
                        }
                        Err(_) => {
                            quic_err_inc = 1;
                        }
                    }
                }
            } else {
                proto_label = "UDP";
                if outbound
                    && !is_external_ip(remote_ip)
                    && !matches!(remote_port, 123 | 3478 | 3479 | 19302 | 41641 | 51820)
                {
                    detail = format!("UDP :{remote_port}");
                    record_event = true;
                }
            }
        }
        6 => {
            if payload.len() < 20 {
                return;
            }
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            local_port = if outbound { sp } else { dp };
            remote_port = if outbound { dp } else { sp };
            let data_off = ((payload[12] >> 4) as usize) * 4;
            let flags = payload[13];
            let is_syn_only = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            let is_syn_ack = (flags & 0x12) == 0x12;
            proto_label = "TCP";

            if is_syn_only && outbound {
                syn_event = Some((src_ip, sp, dst_ip, dp));
            } else if is_syn_ack && !outbound {
                syn_ack_event = Some((dst_ip, dp, src_ip, sp));
            }

            if data_off >= 20 && data_off < payload.len() {
                let tcp_body = &payload[data_off..];
                let first = tcp_body[0];

                // Check for TLS ServerHello (`0x16 0x03 .. .. 0x02`) for RTT Proxy Physics
                if !outbound && tcp_body.len() >= 6 && first == 0x16 && tcp_body[1] == 0x03 && tcp_body[5] == 0x02 {
                    sh_recv_event = Some((dst_ip, dp, src_ip, sp));
                }

                // Feed TCP ClientHello reassembler (supports both 1-packet and fragmented PQC ClientHellos!)
                let tcp_key = TcpTupleKey {
                    src_ip,
                    src_port: sp,
                    dst_ip,
                    dst_port: dp,
                };
                let ch_res = if let Ok(mut st) = state.lock() {
                    st.tcp_reasm.feed_segment(tcp_key, seq, tcp_body)
                } else {
                    None
                };

                if let Some((info, was_reasm)) = ch_res {
                    if outbound {
                        ch_sent_event = Some((src_ip, sp, dst_ip, dp));
                    }
                    if was_reasm {
                        tcp_reasm_inc = 1;
                    }
                    if info.pqc_x25519mlkem768 {
                        pqc_inc = 1;
                    }
                    let alpn_slice = info.ja4.get(8..10).unwrap_or("00");
                    let alpn_tag = if alpn_slice != "00" {
                        format!(" {alpn_slice}")
                    } else {
                        String::new()
                    };
                    let pqc_tag = if info.pqc_x25519mlkem768 {
                        " [PQC X25519MLKEM768]"
                    } else {
                        ""
                    };
                    let ja4_short = &info.ja4[..info.ja4.len().min(10)];
                    let threat = match_ja4_threat(&info.ja4).map(str::to_string);

                    if let Some(ref host) = info.sni {
                        detail = format!(
                            "{}{alpn_tag}{pqc_tag} SNI: {host} [JA4 {ja4_short}]",
                            info.tls_version
                        );
                        new_domains.push((remote_ip_str.clone(), host.clone()));
                    } else {
                        detail = format!(
                            "{}{alpn_tag}{pqc_tag} (No SNI) [JA4 {ja4_short}]",
                            info.tls_version
                        );
                    }
                    if let Some(ref t) = threat {
                        detail = format!("JA4 THREAT: {t} | {detail}");
                    }

                    found_sni = info.sni;
                    found_ja4 = Some(info.ja4);
                    found_ja4_threat = threat;
                    record_event = true;
                } else if matches!(first, b'G' | b'P' | b'H' | b'D' | b'O') {
                    if let Some((req_line, host)) = inspect_http_cleartext(tcp_body) {
                        found_cleartext_http = true;
                        if !host.is_empty() {
                            let clean_host =
                                host.split(':').next().unwrap_or(&host).trim().to_string();
                            detail = format!("HTTP Cleartext: {req_line} -> {clean_host}");
                            if !clean_host.is_empty() {
                                new_domains.push((remote_ip_str.clone(), clean_host));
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
    let flow_key = (proto_num, remote_ip, remote_port);

    let Ok(mut st) = state.lock() else {
        return;
    };

    st.total_packets = st.total_packets.saturating_add(1);
    if ip_ver == 4 {
        st.ipv4_packets = st.ipv4_packets.saturating_add(1);
    } else if ip_ver == 6 {
        st.ipv6_packets = st.ipv6_packets.saturating_add(1);
    }
    st.quic_v1_count = st.quic_v1_count.saturating_add(quic_v1_inc);
    st.quic_v2_count = st.quic_v2_count.saturating_add(quic_v2_inc);
    st.quic_initial_decrypted = st.quic_initial_decrypted.saturating_add(quic_dec_inc);
    st.quic_decrypt_errors = st.quic_decrypt_errors.saturating_add(quic_err_inc);
    st.quic_reassembled_client_hellos = st.quic_reassembled_client_hellos.saturating_add(quic_reasm_inc);
    st.tcp_reassembled_client_hellos = st.tcp_reassembled_client_hellos.saturating_add(tcp_reasm_inc);
    if pqc_inc > 0 {
        st.pqc_x25519mlkem768_count = st.pqc_x25519mlkem768_count.saturating_add(pqc_inc);
        st.pqc_client_hellos = st.pqc_client_hellos.saturating_add(pqc_inc);
    }

    // RTT Proxy Physics state transitions
    let inst_now = Instant::now();
    if let Some(k) = syn_event {
        if st.syn_timestamps.len() < 1024 {
            st.syn_timestamps.insert(k, inst_now);
        }
    }
    if let Some(k) = syn_ack_event {
        if let Some(syn_t) = st.syn_timestamps.remove(&k) {
            let tcp_ms = inst_now.saturating_duration_since(syn_t).as_secs_f64() * 1000.0;
            st.ch_timestamps.insert(k, (inst_now, tcp_ms));
        }
    }
    if let Some(k) = ch_sent_event {
        if let Some((_, tcp_ms)) = st.ch_timestamps.get(&k).copied() {
            st.ch_timestamps.insert(k, (inst_now, tcp_ms));
        }
    }
    if let Some(k) = sh_recv_event {
        if let Some((ch_t, tcp_ms)) = st.ch_timestamps.remove(&k) {
            let tls_ms = inst_now.saturating_duration_since(ch_t).as_secs_f64() * 1000.0;
            st.record_rtt_sample(k.2, k.3, tcp_ms, tls_ms);
        }
    }

    if outbound {
        st.window_tx = st.window_tx.saturating_add(pkt_len as u64);
    } else {
        st.window_rx = st.window_rx.saturating_add(pkt_len as u64);
    }

    if parsed_dns_pkt {
        st.wire_dns_count = st.wire_dns_count.saturating_add(1);
        for (ip, _) in &new_domains {
            if st.wire_dns_ips.len() >= MAX_CACHE_ENTRIES {
                st.wire_dns_ips.clear();
            }
            st.wire_dns_ips.insert(ip.clone(), now);
        }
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
            pqc_x25519mlkem768: false,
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
    if pqc_inc > 0 {
        entry.pqc_x25519mlkem768 = true;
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
            || detail.starts_with("QUIC")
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
// Capture Backend Orchestrator (`PktMon` ETW -> Dual-Stack `SIO_RCVALL` -> Fallback)
// ============================================================================

#[cfg(windows)]
fn run_capture_backend(
    state: Arc<Mutex<SnifferState>>,
    guard_slot: Arc<Mutex<Option<PktMonSessionGuard>>>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
) {
    if !crate::engine::blocker::is_windows_admin() {
        if let Ok(mut st) = state.lock() {
            st.backend = "socket_fallback_needs_admin".to_string();
            st.capture_mode = "SocketFallbackNeedsAdmin".to_string();
            st.elevation_required = true;
            st.fallback_reason = Some(
                "Administrator privileges required for PktMon ETW or raw socket capture"
                    .to_string(),
            );
        }
        return;
    }

    // Tier 1: Try in-box Microsoft-Windows-PktMon live stream (captures IPv4, IPv6, Wintun, loopback)
    let st_pkt = Arc::clone(&state);
    let local_ips = state
        .lock()
        .map(|s| s.local_ips.clone())
        .unwrap_or_default();
    match try_start_pktmon_session(move |ip_ver, pkt| {
        if ip_ver == 4 {
            process_ipv4_packet_multi(pkt, &local_ips, &st_pkt);
        } else if ip_ver == 6 {
            process_ipv6_packet(pkt, &local_ips, &st_pkt);
        }
    }) {
        Ok(guard) => {
            if let Ok(mut st) = state.lock() {
                st.backend = "pktmon_etw".to_string();
                st.capture_mode = "RawPacketActive".to_string();
                st.pktmon_active = true;
                st.elevation_required = false;
                st.fallback_reason = None;
            }
            if let Ok(mut slot) = guard_slot.lock() {
                *slot = Some(guard);
            }
            return;
        }
        Err(_) => {
            // Tier 2: Fall back to dual-stack SIO_RCVALL (IPv4 + optional IPv6)
        }
    }

    if let Some(v6) = local_v6 {
        let st6 = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("tracebox-wire-dpi-v6".to_string())
            .spawn(move || {
                run_win32_raw_v6_sniffer(st6, v6);
            });
    }
    run_win32_raw_sniffer(state, local_v4);
}

#[cfg(not(windows))]
fn run_capture_backend(
    state: Arc<Mutex<SnifferState>>,
    _guard_slot: Arc<Mutex<Option<PktMonSessionGuard>>>,
    _local_v4: Option<Ipv4Addr>,
    _local_v6: Option<Ipv6Addr>,
) {
    if let Ok(mut st) = state.lock() {
        st.backend = "unavailable".to_string();
        st.capture_mode = "Unavailable".to_string();
    }
}

#[cfg(windows)]
fn run_win32_raw_sniffer(state: Arc<Mutex<SnifferState>>, local_ip_opt: Option<Ipv4Addr>) {
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, recv, setsockopt, socket, AF_INET, INVALID_SOCKET, IPPROTO_IP,
        SOCKADDR, SOCKADDR_IN, SOCKET_ERROR, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO,
        WSADATA, WSAGetLastError, WSAStartup,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };

    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }

    let Some(local_ip) = local_ip_opt.or_else(detect_primary_local_ipv4) else {
        if let Ok(mut st) = state.lock() {
            st.backend = "unavailable".to_string();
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

        let sock = socket(AF_INET as i32, SOCK_RAW, IPPROTO_IP);
        if sock == INVALID_SOCKET {
            let err = WSAGetLastError();
            if let Ok(mut st) = state.lock() {
                if err == WSAEACCES {
                    st.backend = "socket_fallback_needs_admin".to_string();
                    st.capture_mode = "SocketFallbackNeedsAdmin".to_string();
                    st.elevation_required = true;
                } else {
                    st.backend = "unavailable".to_string();
                    st.capture_mode = "Unavailable".to_string();
                }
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
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&timeout_ms as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        );
        let rcv_buf: i32 = 1_048_576;
        setsockopt(
            sock,
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcv_buf as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        );

        let local_ips = if let Ok(mut st) = state.lock() {
            st.backend = "sio_rcvall".to_string();
            st.capture_mode = "RawPacketActive".to_string();
            st.sio_rcvall_active = true;
            st.elevation_required = false;
            st.fallback_reason = None;
            st.local_ips.clone()
        } else {
            vec![IpAddr::V4(local_ip)]
        };

        let mut buf = vec![0u8; 65535];
        loop {
            let n = recv(sock, buf.as_mut_ptr(), buf.len() as i32, 0);
            if n > 0 {
                process_ipv4_packet_multi(&buf[..n as usize], &local_ips, &state);
            } else if n < 0 {
                let err = WSAGetLastError();
                if err != WSAETIMEDOUT && err != WSAEWOULDBLOCK {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
}

#[cfg(windows)]
fn run_win32_raw_v6_sniffer(state: Arc<Mutex<SnifferState>>, local_v6: Ipv6Addr) {
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, recv, setsockopt, socket, AF_INET6, INVALID_SOCKET, IPPROTO_IPV6,
        SOCKADDR, SOCKADDR_IN6, SOCKET_ERROR, SOCK_RAW, SOL_SOCKET, SO_RCVTIMEO, WSAGetLastError,
    };
    unsafe {
        let sock = socket(AF_INET6 as i32, SOCK_RAW, IPPROTO_IPV6);
        if sock == INVALID_SOCKET {
            return;
        }
        let mut addr: SOCKADDR_IN6 = std::mem::zeroed();
        addr.sin6_family = AF_INET6;
        addr.sin6_addr.u.Byte = local_v6.octets();
        if bind(
            sock,
            (&addr as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN6>() as i32,
        ) == SOCKET_ERROR
        {
            closesocket(sock);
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
            closesocket(sock);
            return;
        }
        let timeout_ms: i32 = 500;
        setsockopt(
            sock,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&timeout_ms as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        );
        let local_ips = state
            .lock()
            .map(|s| s.local_ips.clone())
            .unwrap_or_else(|_| vec![IpAddr::V6(local_v6)]);
        let mut buf = vec![0u8; 65535];
        loop {
            let n = recv(sock, buf.as_mut_ptr(), buf.len() as i32, 0);
            if n > 0 {
                process_ipv6_packet(&buf[..n as usize], &local_ips, &state);
            } else if n < 0 {
                let err = WSAGetLastError();
                if err != WSAETIMEDOUT && err != WSAEWOULDBLOCK {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::quic_dpi::{
        build_synthetic_tls_client_hello_handshake, sha256_trunc12, X25519_MLKEM768_SHARE_BYTES,
    };

    fn build_synthetic_tls13_client_hello(host: Option<&str>, alpn: Option<&str>) -> Vec<u8> {
        let mut pkt = vec![0u8; 43];
        pkt[0] = 0x16;
        pkt[1] = 0x03;
        pkt[2] = 0x01;
        pkt[5] = 0x01;
        pkt[9] = 0x03;
        pkt[10] = 0x03;
        pkt.push(0x00);

        let cipher_bytes: &[u8] = &[0x2a, 0x2a, 0x13, 0x02, 0x13, 0x01, 0xc0, 0x2f];
        pkt.extend_from_slice(&(cipher_bytes.len() as u16).to_be_bytes());
        pkt.extend_from_slice(cipher_bytes);
        pkt.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x4a4au16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());

        if let Some(h) = host {
            let hb = h.as_bytes();
            let sni_list_len = (3 + hb.len()) as u16;
            let sni_ext_len = 2 + sni_list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&sni_ext_len.to_be_bytes());
            exts.extend_from_slice(&sni_list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }

        if let Some(proto) = alpn {
            let pb = proto.as_bytes();
            let list_len = (1 + pb.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(pb.len() as u8);
            exts.extend_from_slice(pb);
        }

        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&7u16.to_be_bytes());
        exts.push(6u8);
        exts.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x04, 0x03, 0x03]);

        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&[0x04, 0x03, 0x08, 0x04]);

        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());

        pkt.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&exts);
        let rec_len = (pkt.len() - 5) as u16;
        pkt[3..5].copy_from_slice(&rec_len.to_be_bytes());
        pkt
    }

    #[test]
    fn computes_official_foxio_ja4_and_sni_for_tls13() {
        let pkt = build_synthetic_tls13_client_hello(Some("vault.tracebox.local"), Some("h2"));
        let (sni, ja4, tls_ver) =
            inspect_tls_client_hello(&pkt).expect("valid TLS 1.3 ClientHello");

        assert_eq!(sni.as_deref(), Some("vault.tracebox.local"));
        assert_eq!(tls_ver, "TLS 1.3");

        let expected_b = sha256_trunc12("1301,1302,c02f");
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
        let mut dns = vec![
            0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        dns.push(3);
        dns.extend_from_slice(b"api");
        dns.push(6);
        dns.extend_from_slice(b"github");
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        dns.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 140, 82, 114, 6]);

        let (queries, answers) = parse_dns_packet(&dns);
        assert_eq!(queries, vec!["api.github.com".to_string()]);
        assert_eq!(
            answers,
            vec![("140.82.114.6".to_string(), "api.github.com".to_string())]
        );

        let mut cyclic = vec![0u8; 16];
        cyclic[4] = 0x00;
        cyclic[5] = 0x01;
        cyclic[12] = 0xC0;
        cyclic[13] = 0x0E;
        cyclic[14] = 0xC0;
        cyclic[15] = 0x0C;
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
        assert!(match_ja4_threat("t13d1516h2_8daaf6152771_e5627efa2ab1").is_none());
    }

    #[test]
    fn computes_rita_beacon_score_and_processes_ipv4_tls_packet() {
        let regular: VecDeque<u64> = vec![100, 115, 130, 145, 160, 175, 190].into();
        let uniform_sizes: VecDeque<u64> = vec![256, 256, 260, 256, 256].into();
        let high = rita_beacon_score(&regular, &uniform_sizes);
        assert!(high > 0.85, "expected regular beacon >0.85, got {high}");

        let local_ip = Ipv4Addr::new(192, 0, 2, 112);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tls = build_synthetic_tls13_client_hello(Some("api.example.test"), Some("h2"));

        let total_len = (20 + 20 + tls.len()) as u16;
        let mut ip_pkt = vec![0u8; 20];
        ip_pkt[0] = 0x45;
        ip_pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip_pkt[9] = 6;
        ip_pkt[12..16].copy_from_slice(&local_ip.octets());
        ip_pkt[16..20].copy_from_slice(&remote_ip.octets());

        let mut tcp_hdr = vec![0u8; 20];
        tcp_hdr[0..2].copy_from_slice(&54321u16.to_be_bytes());
        tcp_hdr[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp_hdr[12] = 0x50;
        tcp_hdr[13] = 0x18;

        let mut frame = Vec::with_capacity(total_len as usize);
        frame.extend_from_slice(&ip_pkt);
        frame.extend_from_slice(&tcp_hdr);
        frame.extend_from_slice(&tls);

        let sniffer = WireDpiSniffer::new_for_test(IpAddr::V4(local_ip));
        sniffer.state.lock().unwrap().capture_mode = "RawPacketActive".to_string();
        process_ipv4_packet(&frame, local_ip, &sniffer.state);

        assert!(sniffer.is_raw_active());
        let snap = sniffer.snapshot();
        assert_eq!(snap.total_packets, 1);
        assert_eq!(snap.tls_sni_count, 1);
        assert_eq!(snap.ja4_count, 1);
        assert_eq!(snap.flows[0].sni.as_deref(), Some("api.example.test"));
    }

    #[test]
    fn tcp_reassembles_fragmented_pqc_x25519mlkem768_client_hello_over_ipv6() {
        let local_v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let remote_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let sniffer = WireDpiSniffer::new_for_test(IpAddr::V6(local_v6));

        let hs = build_synthetic_tls_client_hello_handshake(
            "pqc-tcp.example.org",
            "h2",
            Some(X25519_MLKEM768_SHARE_BYTES),
        );
        let mut tls_record = Vec::with_capacity(5 + hs.len());
        tls_record.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_record.extend_from_slice(&hs);
        assert!(tls_record.len() > 1250);

        let split = 900usize;
        for (idx, chunk) in [(0u32, &tls_record[..split]), (split as u32, &tls_record[split..])] {
            let mut tcp = vec![0u8; 20];
            tcp[0..2].copy_from_slice(&51111u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
            tcp[4..8].copy_from_slice(&(1000u32 + idx).to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = 0x18;
            tcp.extend_from_slice(chunk);

            // IPv6 header + Hop-by-Hop ext header (8 bytes) -> TCP (6)
            let mut v6 = vec![0u8; 40 + 8];
            v6[0] = 0x60;
            let plen = (8 + tcp.len()) as u16;
            v6[4..6].copy_from_slice(&plen.to_be_bytes());
            v6[6] = 0; // Hop-by-Hop
            v6[8..24].copy_from_slice(&local_v6.octets());
            v6[24..40].copy_from_slice(&remote_v6.octets());
            v6[40] = 6; // Next Header = TCP
            v6[41] = 0; // ExtLen = 8 bytes
            v6.extend_from_slice(&tcp);

            sniffer.ingest_ip_packet(6, &v6);
        }

        let st = sniffer.status_v2(false);
        assert_eq!(st.ipv6_packets, 2);
        assert_eq!(st.tcp_reassembled_client_hellos, 1);
        assert_eq!(st.pqc_x25519mlkem768_count, 1);
        assert_eq!(st.pqc_client_hellos, 1);
        assert!(st.reassembly_buffer_cap_bytes <= 16_384);
    }

    #[test]
    fn f11_detectors_enforce_ja4_mismatch_lots_etw_gated_shadow_doh_and_rtt_physics() {
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let sniffer = WireDpiSniffer::new_for_test(local_ip);
        let mut st = sniffer.state.lock().unwrap();

        // 1. JA4 mismatch: Microsoft-signed svchost.exe emitting Python TLS JA4 -> alert
        evaluate_flow_f11_detectors(
            &mut st,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            443,
            Some("api.example.com"),
            Some("t13d3112h2_e8f1e7e78f70_641b027b1a4f"),
            1024,
            2048,
            Some(9999),
            Some("svchost.exe"),
            Some("Microsoft Windows"),
            true,
            true,
        );
        assert_eq!(st.ja4_mismatch_alerts, 1);
        assert!(st.alerts.front().is_some_and(|a| a.pqc));

        // 2. Shadow-DoH MUST NOT fire when dns_client_etw_active == false!
        st.dns_client_etw_active = false;
        evaluate_flow_f11_detectors(
            &mut st,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
            Some("cloudflare-dns.com"),
            Some("t13d1312h2_f57a46bbacb6_e7c285222651"),
            512,
            512,
            Some(8888),
            Some("implant.exe"),
            None,
            false,
            false,
        );
        assert_eq!(st.shadow_doh_alerts, 0, "Shadow-DoH must stay gated when DNS ETW is inactive");

        // Enable DNS-Client ETW -> Shadow-DoH MUST fire
        st.dns_client_etw_active = true;
        evaluate_flow_f11_detectors(
            &mut st,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
            Some("cloudflare-dns.com"),
            Some("t13d1312h2_f57a46bbacb6_e7c285222651"),
            512,
            512,
            Some(8888),
            Some("implant.exe"),
            None,
            false,
            false,
        );
        assert_eq!(st.shadow_doh_alerts, 1);

        // 3. LOTS Exfiltration: non-browser >512 KB & out/in > 3.0 -> alert; browser -> ignored
        evaluate_flow_f11_detectors(
            &mut st,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
            443,
            Some("api.telegram.org"),
            Some("t13d1312h2_f57a46bbacb6_e7c285222651"),
            1_200_000,
            20_000,
            Some(7777),
            Some("powershell.exe"),
            Some("Microsoft Corporation"),
            true,
            false,
        );
        assert_eq!(st.lots_exfiltration_alerts, 1);

        evaluate_flow_f11_detectors(
            &mut st,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 51)),
            443,
            Some("drive.google.com"),
            Some("t13d1516h2_8daaf6152771_e5627efa2ab1"),
            2_000_000,
            20_000,
            Some(7778),
            Some("chrome.exe"),
            Some("Google LLC"),
            true,
            false,
        );
        assert_eq!(st.lots_exfiltration_alerts, 1);

        // 4. Clean-room RTT Proxy Physics
        st.record_rtt_sample(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 443, 1.0, 45.0);
        st.record_rtt_sample(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78)), 443, 20.0, 22.0);
        assert_eq!(st.rtt_proxy_anomalies, 1);
    }

    #[test]
    fn tcp_reassembler_handles_ooo_5byte_header_split_and_pre_base_retransmit() {
        let hs = build_synthetic_tls_client_hello_handshake(
            "pqc-ooo.example.org",
            "h2",
            Some(X25519_MLKEM768_SHARE_BYTES),
        );
        let mut tls_rec = Vec::with_capacity(5 + hs.len());
        tls_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);
        assert!(tls_rec.len() > 1250);

        let mut reasm = TcpClientHelloReassembler::new();

        // (a) Out-of-order: segment 2 (seq=1900) arrives BEFORE segment 1 (seq=1000)
        let key_ooo = TcpTupleKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
            src_port: 50001,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        assert!(reasm
            .feed_segment(key_ooo.clone(), 1900, &tls_rec[900..])
            .is_none());
        let (info_ooo, was_reasm_ooo) = reasm
            .feed_segment(key_ooo, 1000, &tls_rec[..900])
            .expect("out-of-order seg2 then seg1 must reassemble");
        assert!(was_reasm_ooo);
        assert_eq!(info_ooo.sni.as_deref(), Some("pqc-ooo.example.org"));
        assert!(info_ooo.pqc_x25519mlkem768);
        assert_eq!(reasm.overflow_drops, 0);

        // (b) 5-byte TLS record header split ([..5] then [5..])
        let key_5b = TcpTupleKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
            src_port: 50002,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        assert!(reasm
            .feed_segment(key_5b.clone(), 2000, &tls_rec[..5])
            .is_none());
        let (info_5b, was_reasm_5b) = reasm
            .feed_segment(key_5b, 2005, &tls_rec[5..])
            .expect("5-byte TLS record header split must reassemble");
        assert!(was_reasm_5b);
        assert_eq!(info_5b.sni.as_deref(), Some("pqc-ooo.example.org"));
        assert!(info_5b.pqc_x25519mlkem768);
        assert_eq!(reasm.overflow_drops, 0);

        // (c) Pre-base_seq retransmit ignored cleanly without false overflow_drops
        let key_pre = TcpTupleKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 3)),
            src_port: 50003,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        assert!(reasm
            .feed_segment(key_pre.clone(), 1000, &tls_rec[..900])
            .is_none());
        assert!(reasm
            .feed_segment(key_pre.clone(), 900, &[0x41u8; 50])
            .is_none());
        assert_eq!(reasm.overflow_drops, 0);
        let (info_pre, was_reasm_pre) = reasm
            .feed_segment(key_pre, 1900, &tls_rec[900..])
            .expect("stream with pre-base retransmit must still reassemble");
        assert!(was_reasm_pre);
        assert_eq!(info_pre.sni.as_deref(), Some("pqc-ooo.example.org"));
        assert_eq!(reasm.overflow_drops, 0);
    }

    #[test]
    fn status_v2_sanitizes_alert_and_rtt_remote_ips_and_text_without_mutating_raw_state() {
        let local_ip = crate::engine::process::detect_primary_local_ipv4()
            .or_else(detect_primary_local_ipv4)
            .unwrap_or(Ipv4Addr::new(10, 0, 0, 10));
        let local_ip_str = local_ip.to_string();
        let test_sid = "S-1-5-21-100001-200002-300003-1001";
        let sniffer = WireDpiSniffer::new_for_test(IpAddr::V4(local_ip));

        {
            let mut st = sniffer.state.lock().expect("lock sniffer state");
            st.alerts.push_front(WireAnomalyAlert {
                id: "alert-r5-test".to_string(),
                ts: utc_now_iso(),
                category: "ja4_mismatch".to_string(),
                severity: "HIGH".to_string(),
                title: format!(r"Alert from C:\Users\Alice\sample_tool.exe ({test_sid}) to {local_ip_str}"),
                summary: format!("Peer {local_ip_str} accessed via {test_sid}"),
                pid: Some(4242),
                process_name: Some(format!("sample_tool.exe ({test_sid})")),
                signer_cn: Some(r"CN=C:\Users\Alice\Signer".to_string()),
                remote_ip: local_ip_str.clone(),
                remote_port: 443,
                domain_or_sni: Some(format!("{local_ip_str}.internal")),
                ja4: None,
                rtt_tcp_ms: None,
                rtt_tls_ms: None,
                rtt_ratio: None,
                out_in_ratio: None,
                pqc: false,
                mitre: "T1071.001".to_string(),
            });
            st.rtt_samples.push_front(WireRttSample {
                ts: utc_now_iso(),
                remote_ip: local_ip_str.clone(),
                remote_port: 443,
                rtt_tcp_ms: 1.0,
                rtt_tls_ms: 25.0,
                rtt_ratio: 25.0,
                anomalous: true,
            });
        }

        let v2 = sniffer.status_v2(false);
        assert_eq!(v2.alerts.len(), 1);
        assert_eq!(v2.rtt_samples.len(), 1);

        let a = &v2.alerts[0];
        assert!(!a.title.contains("Alice"));
        assert!(!a.title.contains(test_sid));
        assert!(!a.summary.contains(test_sid));
        assert!(!a
            .process_name
            .as_deref()
            .unwrap_or("")
            .contains(test_sid));
        assert!(!a.signer_cn.as_deref().unwrap_or("").contains("Alice"));
        if !local_ip.is_loopback() && !local_ip.is_unspecified() && local_ip_str != "10.0.0.10" {
            assert_eq!(a.remote_ip, "10.0.0.10");
            assert_eq!(v2.rtt_samples[0].remote_ip, "10.0.0.10");
            assert!(!a.title.contains(&local_ip_str));
            assert!(!a.summary.contains(&local_ip_str));
            assert!(!a.domain_or_sni.as_deref().unwrap_or("").contains(&local_ip_str));
        }

        // Raw state / snapshot must remain untouched
        let snap = sniffer.snapshot();
        assert_eq!(snap.local_ip, local_ip_str);
        let st = sniffer.state.lock().expect("lock sniffer state");
        assert_eq!(st.alerts[0].remote_ip, local_ip_str);
        assert_eq!(st.rtt_samples[0].remote_ip, local_ip_str);
    }

    #[test]
    fn t5_reasm_stale_pre_base_seq_and_i32_min_no_panic() {
        let hs = build_synthetic_tls_client_hello_handshake(
            "pqc-stale-pre.example.org",
            "h2",
            Some(X25519_MLKEM768_SHARE_BYTES),
        );
        let mut tls_rec = Vec::with_capacity(5 + hs.len());
        tls_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);

        let mut reasm = TcpClientHelloReassembler::new();
        let key_stale = TcpTupleKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 9, 1)),
            src_port: 55001,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        // Stale pre-handshake segment with 0x16 0x03 0x01 at seq=900, followed by 1-byte split at seq=1000
        assert!(reasm
            .feed_segment(key_stale.clone(), 900, &[0x16, 0x03, 0x01])
            .is_none());
        assert!(reasm
            .feed_segment(key_stale.clone(), 1000, &tls_rec[..1])
            .is_none());
        let (info, was_reasm) = reasm
            .feed_segment(key_stale, 1001, &tls_rec[1..])
            .expect("stale pre-base segment must not block 1-byte split ClientHello reassembly");
        assert!(was_reasm);
        assert_eq!(info.sni.as_deref(), Some("pqc-stale-pre.example.org"));
        assert!(info.pqc_x25519mlkem768);

        // Adversarial c_seq = base_seq ^ 0x8000_0000 (rel == i32::MIN) must never panic on negation
        let key_min = TcpTupleKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2)),
            src_port: 55002,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        let base_seq: u32 = 1000;
        let i32_min_seq = base_seq ^ 0x8000_0000;
        assert!(reasm
            .feed_segment(key_min.clone(), base_seq, &tls_rec[..10])
            .is_none());
        assert!(reasm
            .feed_segment(key_min.clone(), i32_min_seq, &[0x41u8; 8])
            .is_none());
        let (info2, was_reasm2) = reasm
            .feed_segment(key_min, base_seq + 10, &tls_rec[10..])
            .expect("stream with i32::MIN relative seq chunk must reassemble without panic");
        assert!(was_reasm2);
        assert_eq!(info2.sni.as_deref(), Some("pqc-stale-pre.example.org"));
    }
}
