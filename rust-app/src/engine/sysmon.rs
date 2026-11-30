//! Native Win32 Windows Event Log (`wevtapi.dll`), real-time Sysmon `EvtSubscribe` push
//! streaming, Security SACL (4663/4625/4698/4720/4732) tail reader, and Win32 SCM / Registry
//! Kernel Posture collector.
//!
//! Zero PowerShell subprocess spawns. All Win32 APIs execute natively in <5 ms.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::{json, Value};

use crate::engine::types::{
    utc_now_iso, KernelPosture, SecuritySaclEvent, SysmonEvent, WindowsEventLog,
};

pub const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
pub const RDP_FIREWALL_RULE_NAME: &str = "Tracebox-Allow-RDP-Trusted";
const SEC_TAIL_FRESHNESS_SECS: f64 = 60.0;

static LAST_SYSMON_RECORD_COUNT: AtomicUsize = AtomicUsize::new(0);

#[cfg(windows)]
static SYSMON_SUBSCRIPTIONS: OnceLock<Mutex<Vec<(isize, usize)>>> = OnceLock::new();

const OFFICE_AND_BROWSER_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "outlook.exe",
    "powerpnt.exe",
    "acrobat.exe",
    "acrord32.exe",
    "chrome.exe",
    "brave.exe",
    "msedge.exe",
];

const SCRIPT_AND_LOLBIN_CHILDREN: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rclone.exe",
];

const NETWORK_EXTRA_LOLBINS: &[&str] = &["curl.exe", "python.exe", "pythonw.exe"];

const STAGING_PATH_MARKERS: &[&str] = &["\\temp\\", "\\downloads\\", "\\users\\public\\"];

const STAGING_ARCHIVE_EXTS: &[&str] = &[".7z", ".zip", ".csv"];

const CLOUD_TRANSFER_DOMAINS: &[&str] = &[
    "mega.nz",
    "transfer.sh",
    "dropboxapi.com",
    "wetransfer.com",
    "pastebin.com",
    "ngrok.io",
    "trycloudflare.com",
    "anonfiles.com",
    "file.io",
    "gofile.io",
    "pixeldrain.com",
];

const PS_HIGH_RISK_PATTERNS: &[&str] = &[
    " -enc ",
    " -encodedcommand",
    "invoke-expression",
    "iex(",
    "iex ",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "frombase64string",
    "amsiutils",
    "reflection.assembly",
    "start-bitstransfer",
    "invoke-mimikatz",
];

fn encoded_ps_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[\s\x22'(/;])(?:-enc\b|-encodedcommand\b|frombase64string\b|downloadstring\b|iex\b|invoke-expression\b)",
        )
        .expect("valid encoded_ps regex")
    })
}

fn sha256_hash_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|,)\s*SHA256=([0-9a-fA-F]{64})").expect("valid sha256 regex")
    })
}

fn access_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"%%\d+").expect("valid access token regex"))
}

fn bracketed_access_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[(?:\s*%%\d+[\s,;]*)+]").expect("valid bracketed access regex"))
}

fn whitespace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\s+").expect("valid whitespace regex"))
}

fn sysmon_event_name(event_id: u32) -> String {
    match event_id {
        1 => "ProcessCreate".to_string(),
        2 => "FileCreateTime".to_string(),
        3 => "NetworkConnect".to_string(),
        5 => "ProcessTerminate".to_string(),
        7 => "ImageLoad".to_string(),
        8 => "CreateRemoteThread".to_string(),
        10 => "ProcessAccess".to_string(),
        11 => "FileCreate".to_string(),
        12 => "RegistryObject".to_string(),
        13 => "RegistryValueSet".to_string(),
        15 => "FileCreateStreamHash".to_string(),
        22 => "DnsQuery".to_string(),
        23 => "FileDelete".to_string(),
        other => format!("SysmonEvent{other}"),
    }
}

fn security_event_name(event_id: u32) -> String {
    match event_id {
        4663 => "ObjectAccess".to_string(),
        4625 => "FailedLogon".to_string(),
        4698 => "ScheduledTaskCreated".to_string(),
        4720 => "UserAccountCreated".to_string(),
        4732 => "GroupMemberAdded".to_string(),
        1102 => "AuditLogCleared".to_string(),
        other => format!("SecurityEvent{other}"),
    }
}

fn access_mask_label(token: &str) -> Option<&'static str> {
    match token {
        "%%1537" => Some("DELETE"),
        "%%1538" => Some("READ_CONTROL"),
        "%%1539" => Some("WRITE_DAC"),
        "%%1540" => Some("WRITE_OWNER"),
        "%%1541" => Some("SYNCHRONIZE"),
        "%%1542" => Some("ACCESS_SYS_SEC"),
        "%%4416" => Some("ReadData"),
        "%%4417" => Some("WriteData"),
        "%%4418" => Some("AppendData"),
        "%%4419" => Some("ReadEA"),
        "%%4420" => Some("WriteEA"),
        "%%4421" => Some("Execute/Traverse"),
        "%%4422" => Some("DeleteChild"),
        "%%4423" => Some("ReadAttributes"),
        "%%4424" => Some("WriteAttributes"),
        "%%4432" => Some("QueryKeyValue"),
        "%%4433" => Some("SetKeyValue"),
        "%%4434" => Some("CreateSubKey"),
        "%%4435" => Some("EnumerateSubKeys"),
        "%%4436" => Some("NotifyAboutChanges"),
        "%%4437" => Some("CreateLink"),
        _ => None,
    }
}

/// Translate Windows Security 4663 `%%NNNN` access tokens into readable labels.
pub fn translate_access_list(raw_access: &str) -> String {
    let trimmed = raw_access.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut translated: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for tok in trimmed.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let label = access_mask_label(t).unwrap_or(t).to_string();
        if seen.insert(label.clone()) {
            translated.push(label);
        }
    }
    translated.join(", ")
}

fn clean_security_message(raw_msg: &str, access_readable: &str) -> String {
    if raw_msg.is_empty() {
        return String::new();
    }
    let stage1 = if !access_readable.is_empty() {
        let replacement = format!("[{access_readable}]");
        bracketed_access_regex()
            .replace_all(raw_msg, replacement.as_str())
            .into_owned()
    } else {
        raw_msg.to_string()
    };
    let stage2 = access_token_regex()
        .replace_all(&stage1, |caps: &regex::Captures<'_>| {
            let tok = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            access_mask_label(tok).unwrap_or(tok).to_string()
        })
        .into_owned();
    whitespace_regex()
        .replace_all(&stage2, " ")
        .trim()
        .to_string()
}

fn basename(path: &str) -> String {
    let clean = path.trim();
    if clean.is_empty() {
        return String::new();
    }
    clean
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_string()
}

fn parse_u32_flexible(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex_str, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_u64_flexible(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_str, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn extract_sha256(hashes: &str) -> String {
    if hashes.is_empty() {
        return String::new();
    }
    if let Some(caps) = sha256_hash_regex().captures(hashes) {
        if let Some(m) = caps.get(1) {
            return m.as_str().to_ascii_lowercase();
        }
    }
    let stripped = hashes.trim();
    if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return stripped.to_ascii_lowercase();
    }
    String::new()
}

fn normalize_iso_ts(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return utc_now_iso();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    // Handle Sysmon UtcTime like "2026-11-22 00:15:10.123" or "2026-11-22 00:15:10"
    let replaced = s.replace(' ', "T");
    if let Ok(dt) = DateTime::parse_from_rfc3339(&replaced) {
        return dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&format!("{replaced}Z")) {
        return dt.with_timezone(&Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
        return naive.and_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return naive.and_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    }
    s.to_string()
}

fn is_external_ip(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty()
        || matches!(trimmed, "0.0.0.0" | "::" | "127.0.0.1" | "::1")
    {
        return false;
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
            {
                return false;
            }
            // Tailscale / CGNAT 100.64.0.0/10
            if oct[0] == 100 && (64..=127).contains(&oct[1]) {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // fc00::/7 (ULA) and fe80::/10 (link-local)
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            true
        }
    }
}

fn local_shannon_entropy(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total: usize = 0;
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let len_f = total as f64;
    let mut ent = 0.0;
    for &c in counts.values() {
        let p = (c as f64) / len_f;
        ent -= p * p.log2();
    }
    (ent * 10_000.0).round() / 10_000.0
}

fn select_dns_label_for_entropy(query_name: &str) -> (String, f64) {
    let clean = query_name.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.is_empty() {
        return (String::new(), 0.0);
    }
    let candidates: &[&str] = if labels.len() >= 3 {
        &labels[..labels.len() - 2]
    } else {
        &labels[..1]
    };
    let mut best_label = candidates[0];
    let mut best_ent = local_shannon_entropy(best_label);
    for &lbl in candidates.iter().skip(1) {
        let ent = local_shannon_entropy(lbl);
        if ent > best_ent || ((ent - best_ent).abs() < f64::EPSILON && lbl.len() > best_label.len())
        {
            best_label = lbl;
            best_ent = ent;
        }
    }
    (best_label.to_string(), best_ent)
}

// ============================================================================
// Panic-Free XML Parsing Helpers (handles namespaces, attributes, entities)
// ============================================================================

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') && !s.contains("<![CDATA[") {
        return s.to_string();
    }
    let stripped = if let Some(inner) = s
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|rest| rest.strip_suffix("]]>"))
    {
        return inner.to_string();
    } else {
        s
    };

    let mut out = String::with_capacity(stripped.len());
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi_rel) = stripped[i..].find(';') {
                let entity = &stripped[i + 1..i + semi_rel];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    num if num.starts_with("#x") || num.starts_with("#X") => {
                        u32::from_str_radix(&num[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    num if num.starts_with('#') => {
                        num[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += semi_rel + 1;
                    continue;
                }
            }
        }
        // Safe UTF-8 char step
        let ch = stripped[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Find the end index (position of `>`) of an opening XML tag starting at `start`,
/// skipping `>` inside single- or double-quoted attribute values.
fn find_tag_close(xml: &str, start: usize) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

/// Extract the inner text of the first `<tag_name ...>...</tag_name>` block in `xml`.
fn extract_tag_inner<'a>(xml: &'a str, tag_name: &str) -> Option<&'a str> {
    let open_needle = format!("<{tag_name}");
    let close_needle = format!("</{tag_name}>");
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&open_needle) {
        let start = search_from + rel;
        let after_name = start + open_needle.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        if !matches!(
            next_byte,
            Some(b'>') | Some(b'/') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')
        ) {
            search_from = after_name;
            continue;
        }
        let close_gt = find_tag_close(xml, after_name)?;
        if close_gt > start && xml.as_bytes()[close_gt - 1] == b'/' {
            return Some("");
        }
        let content_start = close_gt + 1;
        let end_rel = xml[content_start..].find(&close_needle)?;
        return Some(&xml[content_start..content_start + end_rel]);
    }
    None
}

/// Extract the value of attribute `attr_name` inside a tag slice (e.g. `<TimeCreated SystemTime="..."/>`).
fn extract_attr(tag_slice: &str, attr_name: &str) -> Option<String> {
    let bytes = tag_slice.as_bytes();
    let name_bytes = attr_name.as_bytes();
    let mut i = 0;
    while i + name_bytes.len() < bytes.len() {
        // Ensure attribute boundary (preceded by whitespace)
        if i > 0
            && bytes[i - 1].is_ascii_whitespace()
            && &bytes[i..i + name_bytes.len()] == name_bytes
        {
            let mut j = i + name_bytes.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let quote = bytes[j];
                    let val_start = j + 1;
                    let mut k = val_start;
                    while k < bytes.len() && bytes[k] != quote {
                        k += 1;
                    }
                    if k < bytes.len() {
                        return Some(xml_unescape(&tag_slice[val_start..k]));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Extract an attribute from the first `<tag_name ...>` in `xml`.
fn extract_tag_attr(xml: &str, tag_name: &str, attr_name: &str) -> Option<String> {
    let open_needle = format!("<{tag_name}");
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find(&open_needle) {
        let start = search_from + rel;
        let after_name = start + open_needle.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        if !matches!(
            next_byte,
            Some(b'>') | Some(b'/') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')
        ) {
            search_from = after_name;
            continue;
        }
        let close_gt = find_tag_close(xml, after_name)?;
        return extract_attr(&xml[start..=close_gt], attr_name);
    }
    None
}

/// Parse all `<Data Name="key">value</Data>` (and unnamed `<Data>value</Data>`) pairs inside `<EventData>`.
fn parse_event_data_fields(eventdata_xml: &str) -> (HashMap<String, String>, Vec<(String, String)>) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut ordered: Vec<(String, String)> = Vec::new();
    let mut cursor = 0;
    let bytes = eventdata_xml.as_bytes();
    while let Some(rel) = eventdata_xml[cursor..].find("<Data") {
        let start = cursor + rel;
        let after_name = start + 5;
        let next_byte = bytes.get(after_name).copied();
        if !matches!(
            next_byte,
            Some(b'>') | Some(b'/') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')
        ) {
            cursor = after_name;
            continue;
        }
        let Some(close_gt) = find_tag_close(eventdata_xml, after_name) else {
            break;
        };
        let tag_header = &eventdata_xml[start..=close_gt];
        let attr_name = extract_attr(tag_header, "Name");
        let is_self_closing = close_gt > start && bytes[close_gt - 1] == b'/';
        let value = if is_self_closing {
            cursor = close_gt + 1;
            String::new()
        } else {
            let content_start = close_gt + 1;
            if let Some(end_rel) = eventdata_xml[content_start..].find("</Data>") {
                let raw_val = &eventdata_xml[content_start..content_start + end_rel];
                cursor = content_start + end_rel + 7;
                xml_unescape(raw_val).trim().to_string()
            } else {
                break;
            }
        };

        if let Some(name) = attr_name {
            if !name.is_empty() {
                ordered.push((name.clone(), value.clone()));
                map.insert(name, value);
            }
        } else if !value.is_empty() {
            ordered.push((String::new(), value));
        }
    }
    (map, ordered)
}

// ============================================================================
// Sysmon Risk Scoring & XML Parsing
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn score_sysmon_event(
    event_id: u32,
    image: &str,
    process_name: &str,
    command_line: &str,
    parent_name: &str,
    target_filename: &str,
    destination_ip: &str,
    query_name: &str,
    target_image: &str,
) -> (f64, Vec<String>, Option<String>) {
    let mut risk: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();
    let mut mitre: Option<String> = None;

    let img_l = image.to_ascii_lowercase();
    let proc_l = process_name.to_ascii_lowercase();
    let parent_l = parent_name.to_ascii_lowercase();
    let cmd_l = command_line.to_ascii_lowercase();
    let target_l = target_filename.to_ascii_lowercase();
    let query_l = query_name.trim().to_ascii_lowercase();
    let query_l = query_l.trim_end_matches('.');

    match event_id {
        1 => {
            if OFFICE_AND_BROWSER_PARENTS.contains(&parent_l.as_str())
                && SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
            {
                risk = risk.max(92.0);
                mitre = Some("T1204 / T1059".to_string());
                reasons.push(format!(
                    "Suspicious parent→child execution: {parent_name} spawned {process_name}"
                ));
            }

            if encoded_ps_regex().is_match(command_line) {
                risk = risk.max(88.0);
                if mitre.is_none() {
                    mitre = Some("T1059.001".to_string());
                }
                reasons.push(
                    "Encoded PowerShell or download-cradle flags detected in command line"
                        .to_string(),
                );
            }

            if cmd_l.contains("tracebox-canary") || cmd_l.contains("tracebox_live_exfil_probe") {
                risk = risk.max(94.0);
                if mitre.is_none() {
                    mitre = Some("T1005".to_string());
                }
                reasons.push(
                    "Command line references Tracebox-Canary or exfiltration probe".to_string(),
                );
            }

            let in_staging_img = STAGING_PATH_MARKERS.iter().any(|m| img_l.contains(m));
            let in_staging_cmd = SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
                && STAGING_PATH_MARKERS.iter().any(|m| cmd_l.contains(m));
            if in_staging_img || in_staging_cmd {
                risk = risk.max(65.0);
                if mitre.is_none() {
                    mitre = Some("T1204.002".to_string());
                }
                reasons.push(
                    "Process executed from user-writable staging path (Temp/Downloads/Public)"
                        .to_string(),
                );
            }
        }
        3 => {
            let in_staging = STAGING_PATH_MARKERS.iter().any(|m| img_l.contains(m));
            if in_staging && !matches!(destination_ip, "" | "127.0.0.1" | "::1") {
                risk = risk.max(74.0);
                mitre = Some("T1071".to_string());
                reasons.push(format!(
                    "Staging-path process {process_name} initiated outbound socket to {destination_ip}"
                ));
            } else if (SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
                || NETWORK_EXTRA_LOLBINS.contains(&proc_l.as_str()))
                && is_external_ip(destination_ip)
            {
                let base = if matches!(
                    proc_l.as_str(),
                    "rclone.exe" | "mshta.exe" | "certutil.exe" | "bitsadmin.exe"
                ) {
                    75.0
                } else {
                    58.0
                };
                risk = risk.max(base);
                mitre = Some("T1071 / T1041".to_string());
                reasons.push(format!(
                    "Script/LOLBin {process_name} connected to external IP {destination_ip}"
                ));
            }
        }
        8 => {
            risk = risk.max(86.0);
            mitre = Some("T1055".to_string());
            reasons.push(format!(
                "Sysmon CreateRemoteThread detected from {process_name}"
            ));
        }
        10 => {
            if target_image.to_ascii_lowercase().ends_with("\\lsass.exe") {
                risk = risk.max(92.0);
                mitre = Some("T1003.001".to_string());
                reasons.push(format!(
                    "Process {process_name} requested handle access to lsass.exe"
                ));
            }
        }
        11 => {
            if target_l.contains("tracebox-canary") {
                risk = risk.max(96.0);
                mitre = Some("T1005 / T1565".to_string());
                reasons.push(format!(
                    "Kernel FileCreate touched Tracebox-Canary: {target_filename}"
                ));
            } else if STAGING_PATH_MARKERS.iter().any(|m| target_l.contains(m))
                && STAGING_ARCHIVE_EXTS.iter().any(|ext| target_l.ends_with(ext))
            {
                risk = risk.max(52.0);
                mitre = Some("T1560".to_string());
                reasons.push(format!(
                    "Archive/export staged in user-writable path: {target_filename}"
                ));
            }
        }
        22 => {
            let matched_cloud = CLOUD_TRANSFER_DOMAINS
                .iter()
                .copied()
                .find(|dom| query_l == *dom || query_l.ends_with(&format!(".{dom}")));
            let (label, ent) = select_dns_label_for_entropy(query_l);
            if let Some(dom) = matched_cloud {
                risk = risk.max(78.0);
                mitre = Some("T1567".to_string());
                reasons.push(format!(
                    "DNS query to cloud transfer/exfil domain ({dom}) by {process_name}"
                ));
            }
            if ent >= 3.8 && label.len() >= 12 {
                risk = risk.max(78.0);
                if mitre.is_none() {
                    mitre = Some("T1071.004".to_string());
                }
                reasons.push(format!(
                    "High Shannon entropy DNS query ({ent:.2} bits, label len {}) — potential DGA/tunneling",
                    label.len()
                ));
            }
        }
        _ => {}
    }

    (risk.min(100.0), reasons, mitre)
}

/// Parse a single Windows Sysmon XML event into a normalized `SysmonEvent`.
pub fn parse_sysmon_xml(xml: &str) -> Option<SysmonEvent> {
    let trimmed = xml.trim();
    if trimmed.is_empty() || !trimmed.contains("<Event") {
        return None;
    }

    let system_xml = extract_tag_inner(trimmed, "System")?;
    let event_id = extract_tag_inner(system_xml, "EventID")
        .and_then(parse_u32_flexible)
        .unwrap_or(0);
    if event_id == 0 {
        return None;
    }

    let record_id = extract_tag_inner(system_xml, "EventRecordID").and_then(parse_u64_flexible);
    let system_time = extract_tag_attr(system_xml, "TimeCreated", "SystemTime").unwrap_or_default();

    let (fields, _) = extract_tag_inner(trimmed, "EventData")
        .map(parse_event_data_fields)
        .unwrap_or_default();

    let get_field = |k: &str| fields.get(k).cloned().unwrap_or_default();

    let image = {
        let img = get_field("Image");
        if !img.is_empty() {
            img
        } else {
            get_field("SourceImage")
        }
    };
    let process_name = basename(&image);
    let parent_image = get_field("ParentImage");
    let parent_name = basename(&parent_image);
    let command_line = get_field("CommandLine");
    let hashes = get_field("Hashes");
    let sha256 = extract_sha256(&hashes);
    let target_filename = get_field("TargetFilename");
    let destination_ip = get_field("DestinationIp");
    let destination_port = fields
        .get("DestinationPort")
        .and_then(|s| parse_u32_flexible(s))
        .and_then(|p| u16::try_from(p).ok());
    let query_name = get_field("QueryName");
    let user = get_field("User");
    let target_image = get_field("TargetImage");
    let pid = fields
        .get("ProcessId")
        .or_else(|| fields.get("SourceProcessId"))
        .and_then(|s| parse_u32_flexible(s));
    let parent_pid = fields
        .get("ParentProcessId")
        .and_then(|s| parse_u32_flexible(s));

    let raw_ts = if !system_time.is_empty() {
        system_time
    } else {
        get_field("UtcTime")
    };
    let timestamp = normalize_iso_ts(&raw_ts);

    let (risk_score, risk_reasons, mitre_hint) = score_sysmon_event(
        event_id,
        &image,
        &process_name,
        &command_line,
        &parent_name,
        &target_filename,
        &destination_ip,
        &query_name,
        &target_image,
    );

    Some(SysmonEvent {
        id: format!("sysmon_{}_{}", event_id, record_id.unwrap_or(0)),
        record_id,
        event_id,
        event_name: sysmon_event_name(event_id),
        timestamp,
        pid,
        image,
        process_name,
        command_line,
        parent_pid,
        parent_image,
        parent_name,
        hashes,
        sha256,
        target_filename,
        destination_ip,
        destination_port,
        query_name,
        user,
        risk_score,
        risk_reasons,
        mitre_hint,
    })
}

// ============================================================================
// Native Win32 wevtapi.dll Query & Real-Time EvtSubscribe Push Stream
// ============================================================================

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
unsafe fn render_event_xml(event_handle: windows_sys::Win32::System::EventLog::EVT_HANDLE) -> Option<String> {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};

    if event_handle == 0 {
        return None;
    }

    let mut buf: Vec<u16> = vec![0u16; 4096];
    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;

    let mut ok = EvtRender(
        0,
        event_handle,
        EvtRenderEventXml,
        (buf.len() * 2) as u32,
        buf.as_mut_ptr() as *mut c_void,
        &mut used,
        &mut prop_count,
    );

    if ok == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > 0 {
        let needed_u16 = (used as usize / 2).saturating_add(4);
        buf.resize(needed_u16, 0u16);
        ok = EvtRender(
            0,
            event_handle,
            EvtRenderEventXml,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr() as *mut c_void,
            &mut used,
            &mut prop_count,
        );
    }

    if ok == 0 {
        return None;
    }

    let max_u16 = ((used as usize) / 2).min(buf.len());
    let nul_pos = buf[..max_u16]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(max_u16);
    Some(String::from_utf16_lossy(&buf[..nul_pos]))
}

#[cfg(windows)]
fn get_channel_record_count(channel: &str) -> Option<usize> {
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtGetLogInfo, EvtLogNumberOfLogRecords, EvtOpenChannelPath, EvtOpenLog,
        EVT_VARIANT,
    };

    let wide = to_wide(channel);
    unsafe {
        let hlog = EvtOpenLog(0, wide.as_ptr(), EvtOpenChannelPath);
        if hlog == 0 {
            return None;
        }
        let mut var: EVT_VARIANT = std::mem::zeroed();
        let mut used: u32 = 0;
        let ok = EvtGetLogInfo(
            hlog,
            EvtLogNumberOfLogRecords,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            &mut var,
            &mut used,
        );
        EvtClose(hlog);
        if ok != 0 {
            Some(var.Anonymous.UInt64Val as usize)
        } else {
            None
        }
    }
}

#[cfg(windows)]
unsafe fn format_event_message(
    provider_name: &str,
    event_handle: windows_sys::Win32::System::EventLog::EVT_HANDLE,
    pub_cache: &mut HashMap<String, windows_sys::Win32::System::EventLog::EVT_HANDLE>,
) -> Option<String> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::System::EventLog::{
        EvtFormatMessage, EvtFormatMessageEvent, EvtOpenPublisherMetadata,
    };

    if provider_name.is_empty() || event_handle == 0 {
        return None;
    }

    let hpub = if let Some(&cached) = pub_cache.get(provider_name) {
        cached
    } else {
        let wide_pub = to_wide(provider_name);
        let h = EvtOpenPublisherMetadata(0, wide_pub.as_ptr(), std::ptr::null(), 0, 0);
        pub_cache.insert(provider_name.to_string(), h);
        h
    };
    if hpub == 0 {
        return None;
    }

    let mut buf: Vec<u16> = vec![0u16; 2048];
    let mut used: u32 = 0;
    let mut ok = EvtFormatMessage(
        hpub,
        event_handle,
        0,
        0,
        std::ptr::null(),
        EvtFormatMessageEvent,
        buf.len() as u32,
        buf.as_mut_ptr(),
        &mut used,
    );

    if ok == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used > 0 {
        buf.resize((used as usize).saturating_add(4), 0u16);
        ok = EvtFormatMessage(
            hpub,
            event_handle,
            0,
            0,
            std::ptr::null(),
            EvtFormatMessageEvent,
            buf.len() as u32,
            buf.as_mut_ptr(),
            &mut used,
        );
    }

    if ok == 0 || used == 0 {
        return None;
    }

    let max_u16 = (used as usize).min(buf.len());
    let nul_pos = buf[..max_u16]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(max_u16);
    let msg = String::from_utf16_lossy(&buf[..nul_pos]).trim().to_string();
    if msg.is_empty() {
        None
    } else {
        Some(msg)
    }
}

/// Fast native Win32 `wevtapi.dll` reverse-chronological Sysmon channel query.
pub fn query_sysmon_events(event_id_filter: Option<u32>, limit: usize) -> (bool, Vec<SysmonEvent>) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::EventLog::{
            EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
        };

        let safe_limit = limit.clamp(1, 500);
        let xpath = match event_id_filter {
            Some(eid) => format!("*[System[(EventID={eid})]]"),
            None => "*".to_string(),
        };

        let wide_ch = to_wide(SYSMON_CHANNEL);
        let wide_xpath = to_wide(&xpath);

        let rec_count = get_channel_record_count(SYSMON_CHANNEL);
        if let Some(rc) = rec_count {
            LAST_SYSMON_RECORD_COUNT.store(rc, Ordering::Relaxed);
        }

        let hquery = unsafe {
            EvtQuery(
                0,
                wide_ch.as_ptr(),
                wide_xpath.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        };
        if hquery == 0 {
            let active = is_service_running("Sysmon64") || is_service_running("Sysmon");
            return (active, Vec::new());
        }

        let mut events: Vec<SysmonEvent> = Vec::with_capacity(safe_limit.min(128));
        unsafe {
            const BATCH: usize = 40;
            let mut handles = [0isize; BATCH];
            while events.len() < safe_limit {
                let want = (safe_limit - events.len()).min(BATCH) as u32;
                let mut returned: u32 = 0;
                let ok = EvtNext(hquery, want, handles.as_mut_ptr(), 2000, 0, &mut returned);
                let cnt = (returned as usize).min(BATCH);
                if cnt == 0 {
                    break;
                }
                for &hev in &handles[..cnt] {
                    if hev == 0 {
                        continue;
                    }
                    if let Some(xml) = render_event_xml(hev) {
                        if let Some(parsed) = parse_sysmon_xml(&xml) {
                            events.push(parsed);
                        }
                    }
                    EvtClose(hev);
                }
                if ok == 0 {
                    break;
                }
            }
            EvtClose(hquery);
        }

        events.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| b.record_id.unwrap_or(0).cmp(&a.record_id.unwrap_or(0)))
        });
        events.truncate(safe_limit);

        if rec_count.is_none() && !events.is_empty() {
            LAST_SYSMON_RECORD_COUNT.fetch_max(events.len(), Ordering::Relaxed);
        }

        (true, events)
    }

    #[cfg(not(windows))]
    {
        let _ = (event_id_filter, limit);
        (false, Vec::new())
    }
}

#[cfg(windows)]
struct SysmonPushContext {
    on_event: Arc<dyn Fn(SysmonEvent) + Send + Sync>,
}

#[cfg(windows)]
unsafe extern "system" fn sysmon_evt_subscribe_callback(
    action: windows_sys::Win32::System::EventLog::EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const core::ffi::c_void,
    event: windows_sys::Win32::System::EventLog::EVT_HANDLE,
) -> u32 {
    use windows_sys::Win32::System::EventLog::EvtSubscribeActionDeliver;

    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if action != EvtSubscribeActionDeliver || event == 0 || user_context.is_null() {
            return;
        }
        // Per MSDN: Windows owns `event` passed into EVT_SUBSCRIBE_CALLBACK; never call EvtClose(event).
        if let Some(xml) = render_event_xml(event) {
            if let Some(parsed) = parse_sysmon_xml(&xml) {
                LAST_SYSMON_RECORD_COUNT.fetch_add(1, Ordering::Relaxed);
                let ctx = &*(user_context as *const SysmonPushContext);
                (ctx.on_event)(parsed);
            }
        }
    }));
    0
}

/// Start a real-time `<5 ms` Win32 `EvtSubscribe` push subscription on
/// `Microsoft-Windows-Sysmon/Operational`.
///
/// The subscription handle and callback context are stored cleanly for the process lifetime so
/// Windows Event Log notifications never use-after-free.
pub fn start_sysmon_push_subscription(
    on_event: Arc<dyn Fn(SysmonEvent) + Send + Sync>,
) -> bool {
    #[cfg(windows)]
    {
        use core::ffi::c_void;
        use windows_sys::Win32::System::EventLog::{EvtSubscribe, EvtSubscribeToFutureEvents};

        let wide_ch = to_wide(SYSMON_CHANNEL);
        let wide_query = to_wide("*");

        let ctx_ptr = Box::into_raw(Box::new(SysmonPushContext { on_event }));
        let handle = unsafe {
            EvtSubscribe(
                0,
                std::ptr::null_mut(),
                wide_ch.as_ptr(),
                wide_query.as_ptr(),
                0,
                ctx_ptr as *const c_void,
                Some(sysmon_evt_subscribe_callback),
                EvtSubscribeToFutureEvents,
            )
        };

        if handle == 0 {
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            return false;
        }

        let store = SYSMON_SUBSCRIPTIONS.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = store.lock() {
            guard.push((handle, ctx_ptr as usize));
        }
        true
    }

    #[cfg(not(windows))]
    {
        let _ = on_event;
        false
    }
}

// ============================================================================
// Native Windows Event Log Collector (PowerShell, Defender, System, Security)
// ============================================================================

fn normalize_eventlog_source(source: &str) -> String {
    match source.trim().to_ascii_lowercase().as_str() {
        "" | "all" => "all".to_string(),
        "powershell" | "microsoft-windows-powershell/operational" => "PowerShell".to_string(),
        "defender"
        | "windows defender"
        | "microsoft-windows-windows defender/operational" => "Defender".to_string(),
        "system" => "System".to_string(),
        "security" => "Security".to_string(),
        other => other.to_string(),
    }
}

fn level_num_to_name(level_num: u32) -> &'static str {
    match level_num {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Information",
    }
}

fn score_windows_event_log(
    source: &str,
    event_id: u32,
    level: &str,
    message: &str,
) -> (f64, Option<String>) {
    let msg_l = message.to_ascii_lowercase();
    let padded = format!(" {msg_l} ");
    let lvl_l = level.to_ascii_lowercase();

    if msg_l.contains("tracebox-canary") || msg_l.contains("tracebox_live_exfil_probe") {
        return (
            88.0,
            Some("T1005 Data from Local System (Canary / Probe Reference)".to_string()),
        );
    }

    let mut risk: f64 = 0.0;
    let mut mitre: Option<String> = None;

    match source {
        "PowerShell" => {
            if PS_HIGH_RISK_PATTERNS.iter().any(|pat| padded.contains(pat)) {
                risk = 78.0;
                mitre = Some("T1059.001 PowerShell — Encoded / Download-Cradle Script".to_string());
            } else if event_id == 4104 {
                if msg_l.contains("microsoft.powershell.cmdletization") {
                    risk = 12.0;
                    mitre = Some("T1059.001 PowerShell Script Block".to_string());
                } else if matches!(lvl_l.as_str(), "warning" | "error" | "critical") {
                    risk = 38.0;
                    mitre = Some("T1059.001 PowerShell Script Block Warning".to_string());
                } else {
                    risk = 15.0;
                    mitre = Some("T1059.001 PowerShell Script Block".to_string());
                }
            } else if matches!(event_id, 4103 | 400) {
                risk = 15.0;
                mitre = Some("T1059.001 PowerShell Execution".to_string());
            }
        }
        "Defender" => match event_id {
            1116 | 1117 | 1118 | 1119 => {
                risk = 92.0;
                mitre = Some("T1204 / Malware Threat Detected (Windows Defender)".to_string());
            }
            5001 | 5010 | 5012 => {
                risk = 82.0;
                mitre = Some("T1562.001 Impair Defenses — Defender Protection Disabled".to_string());
            }
            5007 => {
                risk = 42.0;
                mitre = Some("T1562.001 Impair Defenses — Defender Config Modified".to_string());
            }
            1150 | 1151 => {
                risk = 0.0;
            }
            _ if matches!(lvl_l.as_str(), "warning" | "error" | "critical") => {
                risk = 45.0;
                mitre = Some("T1562.001 Defender Security Alert".to_string());
            }
            _ => {}
        },
        "System" => match event_id {
            7045 => {
                risk = 68.0;
                mitre = Some("T1543.003 Create or Modify System Process: Windows Service".to_string());
            }
            104 => {
                risk = 90.0;
                mitre = Some("T1070.001 Indicator Removal: Event Log Cleared".to_string());
            }
            7040 => {
                risk = 35.0;
                mitre = Some("T1543.003 Service Start Type Changed".to_string());
            }
            1014 => {
                risk = 22.0;
                mitre = Some("T1071.004 DNS Name Resolution Timeout".to_string());
            }
            _ if matches!(lvl_l.as_str(), "error" | "critical") => {
                risk = 32.0;
                mitre = Some("T1499 / System Error Event".to_string());
            }
            _ if lvl_l == "warning" => {
                risk = 14.0;
            }
            _ => {}
        },
        "Security" => match event_id {
            1102 => {
                risk = 95.0;
                mitre = Some("T1070.001 Indicator Removal: Audit Log Cleared".to_string());
            }
            4625 => {
                risk = 55.0;
                mitre = Some("T1110 Brute Force — Failed Logon".to_string());
            }
            4720 => {
                risk = 70.0;
                mitre = Some("T1136.001 Local Account Created".to_string());
            }
            4672 => {
                risk = 24.0;
                mitre = Some("T1078 Valid Accounts — Special Privileges Assigned".to_string());
            }
            _ => {}
        },
        _ => {}
    }

    (risk.min(100.0), mitre)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

/// Query `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Windows Defender/Operational`,
/// `System`, and (when elevated) `Security` natively via `wevtapi.dll` `EvtQuery` (zero PowerShell spawn).
pub fn collect_windows_event_logs(source: &str, limit: usize) -> Vec<WindowsEventLog> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::EventLog::{
            EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EVT_HANDLE,
        };

        let safe_limit = limit.clamp(1, 300);
        let norm_src = normalize_eventlog_source(source);

        let channels: &[(&str, &str, usize)] = &[
            ("PowerShell", "Microsoft-Windows-PowerShell/Operational", 35),
            (
                "Defender",
                "Microsoft-Windows-Windows Defender/Operational",
                30,
            ),
            ("System", "System", 35),
            ("Security", "Security", 25),
        ];

        let mut records: Vec<WindowsEventLog> = Vec::new();
        let mut pub_cache: HashMap<String, EVT_HANDLE> = HashMap::new();
        let wide_star = to_wide("*");

        for &(label, ch_name, default_max) in channels {
            if norm_src != "all" && !norm_src.eq_ignore_ascii_case(label) {
                continue;
            }
            let want_total = if norm_src == "all" {
                default_max.min(safe_limit)
            } else {
                safe_limit
            };

            let wide_ch = to_wide(ch_name);
            let hquery = unsafe {
                EvtQuery(
                    0,
                    wide_ch.as_ptr(),
                    wide_star.as_ptr(),
                    EvtQueryChannelPath | EvtQueryReverseDirection,
                )
            };
            if hquery == 0 {
                // Gracefully skip channels requiring elevation (e.g. Security) or absent channels
                continue;
            }

            unsafe {
                const BATCH: usize = 32;
                let mut handles = [0isize; BATCH];
                let mut fetched = 0usize;
                while fetched < want_total {
                    let want = (want_total - fetched).min(BATCH) as u32;
                    let mut returned: u32 = 0;
                    let ok = EvtNext(hquery, want, handles.as_mut_ptr(), 1500, 0, &mut returned);
                    let cnt = (returned as usize).min(BATCH);
                    if cnt == 0 {
                        break;
                    }
                    for &hev in &handles[..cnt] {
                        if hev == 0 {
                            continue;
                        }
                        if let Some(xml) = render_event_xml(hev) {
                            if let Some(sys_xml) = extract_tag_inner(&xml, "System") {
                                let event_id = extract_tag_inner(sys_xml, "EventID")
                                    .and_then(parse_u32_flexible)
                                    .unwrap_or(0);
                                let record_id = extract_tag_inner(sys_xml, "EventRecordID")
                                    .and_then(parse_u64_flexible)
                                    .unwrap_or(fetched as u64);
                                let level_num = extract_tag_inner(sys_xml, "Level")
                                    .and_then(parse_u32_flexible)
                                    .unwrap_or(4);
                                let level = level_num_to_name(level_num).to_string();
                                let provider =
                                    extract_tag_attr(sys_xml, "Provider", "Name").unwrap_or_default();
                                let sys_time =
                                    extract_tag_attr(sys_xml, "TimeCreated", "SystemTime")
                                        .unwrap_or_default();
                                let ts = normalize_iso_ts(&sys_time);

                                let formatted =
                                    format_event_message(&provider, hev, &mut pub_cache);
                                let message_raw = match formatted {
                                    Some(m) => m,
                                    None => {
                                        let (fmap, ordered) = extract_tag_inner(&xml, "EventData")
                                            .map(parse_event_data_fields)
                                            .unwrap_or_default();
                                        if let Some(sb) = fmap.get("ScriptBlockText") {
                                            sb.clone()
                                        } else if !ordered.is_empty() {
                                            ordered
                                                .iter()
                                                .filter(|(_, v)| !v.is_empty())
                                                .map(|(k, v)| {
                                                    if k.is_empty() {
                                                        v.clone()
                                                    } else {
                                                        format!("{k}={v}")
                                                    }
                                                })
                                                .collect::<Vec<_>>()
                                                .join(" | ")
                                        } else {
                                            format!("{label} Event ID {event_id} ({provider})")
                                        }
                                    }
                                };
                                let message = truncate_chars(message_raw.trim(), 900);
                                let (risk_score, mitre_hint) =
                                    score_windows_event_log(label, event_id, &level, &message);

                                records.push(WindowsEventLog {
                                    id: format!(
                                        "evt_{}_{}_{}",
                                        label.to_ascii_lowercase(),
                                        event_id,
                                        record_id
                                    ),
                                    event_id,
                                    source: label.to_string(),
                                    level,
                                    timestamp: ts,
                                    message,
                                    risk_score,
                                    mitre_hint,
                                });
                                fetched += 1;
                            }
                        }
                        EvtClose(hev);
                    }
                    if ok == 0 {
                        break;
                    }
                }
                EvtClose(hquery);
            }
        }

        // Cleanly close all cached publisher metadata handles
        unsafe {
            for (_, hpub) in pub_cache {
                if hpub != 0 {
                    EvtClose(hpub);
                }
            }
        }

        records.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        records.truncate(safe_limit);
        records
    }

    #[cfg(not(windows))]
    {
        let _ = (source, limit);
        Vec::new()
    }
}

// ============================================================================
// Security SACL Tail Reader (data/security_events_tail.json)
// ============================================================================

fn read_json_file_safe(path: &Path) -> Option<Value> {
    if !path.is_file() {
        return None;
    }
    for attempt in 0..2 {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let cleaned = raw.trim_start_matches('\u{feff}').trim();
                if cleaned.is_empty() {
                    return None;
                }
                if let Ok(val) = serde_json::from_str::<Value>(cleaned) {
                    return Some(val);
                }
            }
            Err(_) => {}
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    None
}

fn value_to_u32(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
        Value::String(s) => parse_u32_flexible(s),
        _ => None,
    }
}

fn value_to_u64(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_u64_flexible(s),
        _ => None,
    }
}

fn value_to_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn check_sec_tail_status(tail_path: &Path) -> (bool, bool, Option<Value>) {
    if !tail_path.is_file() {
        return (false, false, None);
    }
    let mtime_age = std::fs::metadata(tail_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mt| SystemTime::now().duration_since(mt).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(f64::INFINITY);

    let data = read_json_file_safe(tail_path);
    let Some(ref val) = data else {
        return (false, false, None);
    };

    let mut ts_fresh = false;
    if let Some(ts_str) = val.get("ts").and_then(Value::as_str) {
        if let Ok(dt) = DateTime::parse_from_rfc3339(ts_str.trim()) {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let ts_secs = dt.timestamp() as f64;
            ts_fresh = (now_secs - ts_secs).abs() <= SEC_TAIL_FRESHNESS_SECS;
        }
    }

    let sec_tail_active = mtime_age <= SEC_TAIL_FRESHNESS_SECS || ts_fresh;
    let sacl_flag = val
        .get("sacl_active")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let sacl_4663_active = sec_tail_active && sacl_flag;
    (sec_tail_active, sacl_4663_active, data)
}

fn normalize_security_event(raw: &Value, idx: usize) -> Option<SecuritySaclEvent> {
    let obj = raw.as_object()?;
    let eid = value_to_u32(obj.get("event_id").or_else(|| obj.get("EventID")))?;
    if !matches!(eid, 4663 | 4625 | 4698 | 4720 | 4732 | 1102) {
        return None;
    }

    let rec_id = value_to_u64(obj.get("record_id").or_else(|| obj.get("RecordId")))
        .unwrap_or(idx as u64);
    let pid = value_to_u32(obj.get("pid").or_else(|| obj.get("ProcessId")));
    let process_name = value_to_str(obj.get("process_name").or_else(|| obj.get("ProcessName")));
    let object_name = value_to_str(obj.get("object_name").or_else(|| obj.get("ObjectName")));
    let raw_access = value_to_str(
        obj.get("access_list")
            .or_else(|| obj.get("AccessList"))
            .or_else(|| obj.get("accesses")),
    );
    let access_mask = {
        let m = value_to_str(obj.get("access_mask").or_else(|| obj.get("AccessMask")));
        if !m.is_empty() {
            m
        } else {
            whitespace_regex()
                .replace_all(raw_access.trim(), " ")
                .trim()
                .to_string()
        }
    };
    let accesses = translate_access_list(&raw_access);
    let user = value_to_str(obj.get("user").or_else(|| obj.get("User")));
    let source_ip = value_to_str(obj.get("source_ip").or_else(|| obj.get("IpAddress")));
    let task_name = value_to_str(obj.get("task_name").or_else(|| obj.get("TaskName")));
    let raw_ts = value_to_str(obj.get("timestamp").or_else(|| obj.get("TimeCreated")));
    let timestamp = normalize_iso_ts(&raw_ts);

    let obj_lower = object_name.to_ascii_lowercase();
    let (default_risk, default_mitre) = match eid {
        4663 => {
            let r = if obj_lower.contains("tracebox-canary") {
                98.0
            } else {
                70.0
            };
            (r, "T1005")
        }
        4625 => (75.0, "T1110"),
        4698 => (72.0, "T1053.005"),
        4720 | 4732 => (82.0, "T1136"),
        1102 => (95.0, "T1070.001"),
        _ => (45.0, "T1078"),
    };

    let mut risk_score = obj
        .get("risk_score")
        .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(default_risk);
    if eid == 4663 && obj_lower.contains("tracebox-canary") {
        risk_score = risk_score.max(98.0);
    }
    risk_score = risk_score.clamp(0.0, 100.0);

    let mitre_raw = value_to_str(obj.get("mitre_hint"));
    let mitre_hint = if !mitre_raw.is_empty() {
        Some(mitre_raw)
    } else {
        Some(default_mitre.to_string())
    };

    let raw_msg = value_to_str(obj.get("message"));
    let message = if !raw_msg.is_empty() {
        clean_security_message(&raw_msg, &accesses)
    } else {
        match eid {
            4663 => {
                let acc_suffix = if accesses.is_empty() {
                    String::new()
                } else {
                    format!(" [{accesses}]")
                };
                format!(
                    "KERNEL SACL FILE ACCESS on {} by {} (PID {}, User {}){}",
                    if object_name.is_empty() {
                        "unknown"
                    } else {
                        &object_name
                    },
                    if process_name.is_empty() {
                        "unknown"
                    } else {
                        &process_name
                    },
                    pid.map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                    if user.is_empty() { "unknown" } else { &user },
                    acc_suffix
                )
            }
            4625 => format!(
                "FAILED LOGON for {} from {}",
                if user.is_empty() { "unknown" } else { &user },
                if source_ip.is_empty() {
                    "local"
                } else {
                    &source_ip
                }
            ),
            4698 => format!(
                "SCHEDULED TASK CREATED {} by {}",
                task_name,
                if user.is_empty() { "unknown" } else { &user }
            )
            .replace("  ", " "),
            1102 => format!(
                "SECURITY AUDIT LOG CLEARED by {}",
                if user.is_empty() { "unknown" } else { &user }
            ),
            _ => format!(
                "SECURITY PRIVILEGE/ACCOUNT CHANGE (Event ID {eid}) by {}",
                if user.is_empty() { "unknown" } else { &user }
            ),
        }
    };

    let level = {
        let l = value_to_str(obj.get("level"));
        if !l.is_empty() {
            l.to_ascii_uppercase()
        } else if risk_score >= 80.0 {
            "CRITICAL".to_string()
        } else {
            "WARNING".to_string()
        }
    };
    let source = {
        let s = value_to_str(obj.get("source"));
        if !s.is_empty() {
            s
        } else {
            "Security".to_string()
        }
    };
    let ev_id_str = {
        let s = value_to_str(obj.get("id"));
        if !s.is_empty() {
            s
        } else {
            format!("sec_{rec_id}")
        }
    };

    Some(SecuritySaclEvent {
        id: ev_id_str,
        record_id: Some(rec_id),
        event_id: eid,
        event_name: security_event_name(eid),
        timestamp,
        pid,
        process_name,
        object_name,
        access_mask,
        accesses: accesses.clone(),
        user,
        source_ip,
        task_name,
        message,
        risk_score,
        mitre_hint,
        details: json!({
            "source": source,
            "level": level,
            "access_list": accesses,
        }),
    })
}

/// Read kernel-verified Security SACL events (`data/security_events_tail.json`), translating
/// `%%NNNN` access masks and filtering out `exclude_pid` on Event ID 4663.
pub fn read_security_sacl_tail(
    project_root: &Path,
    limit: usize,
    exclude_pid: Option<u32>,
) -> (bool, Vec<SecuritySaclEvent>) {
    let tail_path = project_root.join("data").join("security_events_tail.json");
    let (is_fresh, _, data_opt) = check_sec_tail_status(&tail_path);
    let Some(data) = data_opt else {
        return (false, Vec::new());
    };

    let raw_events: Vec<Value> = match &data {
        Value::Object(map) => match map.get("events") {
            Some(Value::Array(arr)) => arr.clone(),
            Some(single @ Value::Object(_)) => vec![single.clone()],
            _ => Vec::new(),
        },
        Value::Array(arr) => arr.clone(),
        _ => Vec::new(),
    };

    let raw_non_empty = !raw_events.is_empty();
    let mut parsed: Vec<SecuritySaclEvent> = Vec::new();
    for (idx, item) in raw_events.iter().enumerate() {
        if let Some(ev) = normalize_security_event(item, idx) {
            if let Some(excl) = exclude_pid {
                if ev.event_id == 4663 && ev.pid == Some(excl) {
                    continue;
                }
            }
            parsed.push(ev);
        }
    }

    parsed.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| b.record_id.unwrap_or(0).cmp(&a.record_id.unwrap_or(0)))
    });
    let safe_limit = limit.max(1);
    parsed.truncate(safe_limit);

    let active = is_fresh || raw_non_empty || !parsed.is_empty();
    (active, parsed)
}

// ============================================================================
// Native Win32 SCM & Registry Kernel Posture Collector (<1 ms, zero subprocess)
// ============================================================================

#[cfg(windows)]
fn is_service_running(service_name: &str) -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let wide = to_wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok != 0 && status.dwCurrentState == SERVICE_RUNNING
    }
}

#[cfg(not(windows))]
fn is_service_running(_service_name: &str) -> bool {
    false
}

#[cfg(windows)]
fn is_rdp_firewall_hardened(rule_name: &str) -> bool {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let fw_path =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let Ok(key) = hklm.open_subkey(fw_path) else {
        return false;
    };

    // Fast O(1) lookup by exact PowerShell -Name value
    if let Ok(val) = key.get_value::<String, _>(rule_name) {
        if val.contains("Active=TRUE") || !val.contains("Active=FALSE") {
            return true;
        }
    }

    // Secondary scan in case rule was stored under a GUID value name with Name=<rule_name>
    let needle = format!("Name={rule_name}|");
    let suffix = format!("Name={rule_name}");
    for item in key.enum_values().flatten() {
        let (name, reg_val) = item;
        let val_s = reg_val.to_string();
        if (name == rule_name || val_s.contains(&needle) || val_s.ends_with(&suffix))
            && (val_s.contains("Active=TRUE") || !val_s.contains("Active=FALSE"))
        {
            return true;
        }
    }
    false
}

#[cfg(not(windows))]
fn is_rdp_firewall_hardened(_rule_name: &str) -> bool {
    false
}

/// Collect live Windows kernel defense posture using native Win32 SCM, Registry, and `wevtapi.dll`.
pub fn collect_kernel_posture(
    project_root: &Path,
    netpulse_raw: bool,
    alerting_configured: bool,
    unsigned_procs: usize,
) -> KernelPosture {
    let sysmon_active = is_service_running("Sysmon64") || is_service_running("Sysmon");
    let crowdsec_active = is_service_running("CrowdSec");
    let crowdsec_bouncer_active = is_service_running("cs-windows-firewall-bouncer");

    let tail_path = project_root.join("data").join("security_events_tail.json");
    let (sec_tail_active, sacl_4663_active, _) = check_sec_tail_status(&tail_path);

    let sysmon_events_count = if sysmon_active {
        #[cfg(windows)]
        {
            let count = get_channel_record_count(SYSMON_CHANNEL)
                .unwrap_or_else(|| LAST_SYSMON_RECORD_COUNT.load(Ordering::Relaxed));
            LAST_SYSMON_RECORD_COUNT.store(count, Ordering::Relaxed);
            count
        }
        #[cfg(not(windows))]
        {
            0
        }
    } else {
        0
    };

    let rdp_hardened = is_rdp_firewall_hardened(RDP_FIREWALL_RULE_NAME);

    KernelPosture {
        sysmon_active,
        sysmon_events_count,
        sacl_4663_active,
        sec_tail_active,
        netpulse_raw_packet: netpulse_raw,
        crowdsec_active,
        crowdsec_bouncer_active,
        rdp_hardened,
        alerting_configured,
        unsigned_process_count: unsigned_procs,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_parse_sysmon_xml_office_to_powershell() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>
    <EventID>1</EventID>
    <EventRecordID>9001</EventRecordID>
    <TimeCreated SystemTime="2026-11-22T01:20:30.1234567Z"/>
  </System>
  <EventData>
    <Data Name="ProcessId">4242</Data>
    <Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -NoP -W Hidden</Data>
    <Data Name="ParentProcessId">1100</Data>
    <Data Name="ParentImage">C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE</Data>
    <Data Name="Hashes">MD5=1234,SHA256=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789</Data>
    <Data Name="User">WORKSTATION-01\Analyst</Data>
  </EventData>
</Event>"#;

        let ev = parse_sysmon_xml(xml).expect("valid sysmon event");
        assert_eq!(ev.event_id, 1);
        assert_eq!(ev.event_name, "ProcessCreate");
        assert_eq!(ev.record_id, Some(9001));
        assert_eq!(ev.pid, Some(4242));
        assert_eq!(ev.parent_pid, Some(1100));
        assert_eq!(ev.process_name, "powershell.exe");
        assert_eq!(ev.parent_name, "WINWORD.EXE");
        assert_eq!(
            ev.sha256,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        );
        assert_eq!(ev.timestamp, "2026-11-22T01:20:30Z");
        assert!(ev.risk_score >= 92.0, "risk_score={}", ev.risk_score);
        assert_eq!(ev.mitre_hint.as_deref(), Some("T1204 / T1059"));
    }

    #[test]
    fn test_parse_sysmon_xml_encoded_powershell() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <EventRecordID>9002</EventRecordID>
    <TimeCreated SystemTime="2026-11-22T01:25:00Z"/>
  </System>
  <EventData>
    <Data Name="ProcessId">5150</Data>
    <Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQp &amp; echo ok</Data>
    <Data Name="ParentProcessId">900</Data>
    <Data Name="ParentImage">C:\Windows\explorer.exe</Data>
    <Data Name="User">WORKSTATION-01\Analyst</Data>
  </EventData>
</Event>"#;

        let ev = parse_sysmon_xml(xml).expect("valid encoded ps event");
        assert!(ev.command_line.contains("& echo ok"));
        assert!(ev.risk_score >= 88.0, "risk_score={}", ev.risk_score);
        assert_eq!(ev.mitre_hint.as_deref(), Some("T1059.001"));
    }

    #[test]
    fn test_parse_sysmon_xml_id11_canary() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>11</EventID>
    <EventRecordID>9003</EventRecordID>
    <TimeCreated SystemTime="2026-11-22T01:30:00Z"/>
  </System>
  <EventData>
    <Data Name="ProcessId">7777</Data>
    <Data Name="Image">C:\Python313\python.exe</Data>
    <Data Name="TargetFilename">C:\Users\Analyst\Documents\Tracebox-Canary\2026_Client_TFN.csv</Data>
  </EventData>
</Event>"#;

        let ev = parse_sysmon_xml(xml).expect("valid ID 11 canary event");
        assert_eq!(ev.event_id, 11);
        assert_eq!(ev.event_name, "FileCreate");
        assert!(ev.risk_score >= 96.0);
        assert_eq!(ev.mitre_hint.as_deref(), Some("T1005 / T1565"));
    }

    #[test]
    fn test_parse_sysmon_xml_id22_dns_entropy() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>22</EventID>
    <EventRecordID>9004</EventRecordID>
    <TimeCreated SystemTime="2026-11-22T01:35:00Z"/>
  </System>
  <EventData>
    <Data Name="ProcessId">8888</Data>
    <Data Name="Image">C:\Windows\System32\curl.exe</Data>
    <Data Name="QueryName">a9f3k8z1q7w2x4m6p0v5n8b3c1d2e4.exfil-tunnel.xyz</Data>
  </EventData>
</Event>"#;

        let ev = parse_sysmon_xml(xml).expect("valid ID 22 dns event");
        assert_eq!(ev.event_id, 22);
        assert_eq!(ev.event_name, "DnsQuery");
        assert!(ev.risk_score >= 78.0);
        assert_eq!(ev.mitre_hint.as_deref(), Some("T1071.004"));
    }

    #[test]
    fn test_parse_sysmon_xml_benign() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <EventRecordID>9005</EventRecordID>
    <TimeCreated SystemTime="2026-11-22T01:40:00Z"/>
  </System>
  <EventData>
    <Data Name="ProcessId">1234</Data>
    <Data Name="Image">C:\Windows\System32\notepad.exe</Data>
    <Data Name="CommandLine">notepad.exe notes.txt</Data>
    <Data Name="ParentProcessId">500</Data>
    <Data Name="ParentImage">C:\Windows\explorer.exe</Data>
    <Data Name="User">WORKSTATION-01\Analyst</Data>
  </EventData>
</Event>"#;

        let ev = parse_sysmon_xml(xml).expect("valid benign event");
        assert_eq!(ev.risk_score, 0.0);
        assert!(ev.risk_reasons.is_empty());
        assert!(ev.mitre_hint.is_none());
    }

    #[test]
    fn test_sacl_access_mask_translation_and_self_pid_filter() {
        assert_eq!(
            translate_access_list("%%4416\n\t\t%%4417; %%1537, %%4416"),
            "ReadData, WriteData, DELETE"
        );

        let tmp = std::env::temp_dir().join(format!(
            "tracebox_sacl_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let data_dir = tmp.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let payload = json!({
            "ts": utc_now_iso(),
            "sacl_active": true,
            "events": [
                {
                    "id": "sec_100",
                    "record_id": 100,
                    "event_id": 4663,
                    "timestamp": utc_now_iso(),
                    "pid": 9999,
                    "process_name": "C:\\Program Files\\tracebox.exe",
                    "object_name": "C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\secret.csv",
                    "access_list": "%%4416\n\t\t",
                    "user": "WORKSTATION-01\\Analyst",
                    "message": "KERNEL SACL FILE ACCESS [%%4416\n\t\t]"
                },
                {
                    "id": "sec_101",
                    "record_id": 101,
                    "event_id": 4663,
                    "timestamp": utc_now_iso(),
                    "pid": 4321,
                    "process_name": "C:\\Python313\\python.exe",
                    "object_name": "C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\secret.csv",
                    "access_list": "%%4416 %%4417 %%1537",
                    "user": "WORKSTATION-01\\Analyst",
                    "message": "KERNEL SACL FILE ACCESS [%%4416\n\t%%4417]"
                },
                {
                    "id": "sec_102",
                    "record_id": 102,
                    "event_id": 4625,
                    "timestamp": utc_now_iso(),
                    "pid": 9999,
                    "user": "Administrator",
                    "source_ip": "185.220.101.4"
                }
            ]
        });
        fs::write(
            data_dir.join("security_events_tail.json"),
            serde_json::to_string_pretty(&payload).unwrap(),
        )
        .unwrap();

        let (active, events) = read_security_sacl_tail(&tmp, 20, Some(9999));
        assert!(active);
        // Self-PID 9999 filtered on 4663, but NOT filtered on 4625!
        assert_eq!(events.len(), 2);
        let ev4663 = events.iter().find(|e| e.event_id == 4663).unwrap();
        assert_eq!(ev4663.pid, Some(4321));
        assert_eq!(ev4663.accesses, "ReadData, WriteData, DELETE");
        assert!(ev4663.message.contains("[ReadData, WriteData, DELETE]"));
        assert!(ev4663.risk_score >= 98.0);
        assert!(events.iter().any(|e| e.event_id == 4625 && e.pid == Some(9999)));

        let _ = fs::remove_dir_all(&tmp);
    }
}
