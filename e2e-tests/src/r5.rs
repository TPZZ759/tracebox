use std::net::{IpAddr, UdpSocket};
use std::sync::OnceLock;

use serde_json::Value;

fn is_path_boundary(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(ch) => {
            ch.is_ascii_whitespace()
                || matches!(
                    ch,
                    b'\\' | b'/' | b'"' | b'\'' | b'`' | b':' | b';' | b',' | b')' | b']' | b'}' | b'>' | b'?' | b'#'
                )
        }
    }
}

fn contains_user_home_pattern(lower: &str, profile_lower: &str, sep: &str) -> bool {
    if profile_lower.is_empty() {
        return false;
    }
    let normalized = profile_lower.replace(['\\', '/'], sep);
    let prefix = normalized.trim_end_matches(sep);
    if prefix.is_empty() {
        return false;
    }
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(prefix) {
        let idx = start + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + prefix.len();
        let next_b = bytes.get(after_idx).copied();
        if prev_ok && is_path_boundary(next_b) {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn contains_local_subnet_pattern(text: &str, subnet_prefix: &str) -> bool {
    if subnet_prefix.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find(subnet_prefix) {
        let idx = start + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_digit();
        let after_idx = idx + subnet_prefix.len();
        let next_is_digit = bytes.get(after_idx).is_some_and(u8::is_ascii_digit);
        if prev_ok && next_is_digit {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn detected_host_tokens() -> &'static (Option<String>, Option<String>, Option<String>) {
    static TOKENS: OnceLock<(Option<String>, Option<String>, Option<String>)> = OnceLock::new();
    TOKENS.get_or_init(|| {
        let host = std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() >= 3 && s != "workstation" && s != "localhost");

        let profile = std::env::var("USERPROFILE")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() >= 6);

        let subnet = UdpSocket::bind("0.0.0.0:0")
            .ok()
            .and_then(|sock| {
                sock.connect("1.1.1.1:80").ok()?;
                match sock.local_addr().ok()?.ip() {
                    IpAddr::V4(ip) if ip.is_private() => {
                        let o = ip.octets();
                        if o[0] == 10 && o[1] == 0 && o[2] == 0 {
                            None
                        } else {
                            Some(format!("{}.{}.{}.", o[0], o[1], o[2]))
                        }
                    }
                    _ => None,
                }
            });

        (host, profile, subnet)
    })
}

fn contains_windows_user_sid(lower: &str) -> bool {
    let prefix = ["s", "1", "5", "21", ""].join("-");
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(&prefix) {
        let idx = start + rel;
        let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        if prev_ok {
            let tail = &lower[idx + prefix.len()..];
            let mut seg_count = 0usize;
            let mut cur = tail;
            let mut valid = true;
            for _ in 0..3 {
                let digits_len = cur.bytes().take_while(u8::is_ascii_digit).count();
                if digits_len == 0 {
                    valid = false;
                    break;
                }
                seg_count += 1;
                cur = &cur[digits_len..];
                if seg_count < 3 {
                    if !cur.starts_with('-') {
                        valid = false;
                        break;
                    }
                    cur = &cur[1..];
                }
            }
            if valid && seg_count == 3 {
                return true;
            }
        }
        start = idx + 1;
    }
    false
}

/// Checks whether `text` contains any unredacted host/user/network/SID identifiers
/// supplied explicitly (used by unit tests and dynamic host detection).
pub fn contains_r5_leak_with_context(
    text: &str,
    host_token: Option<&str>,
    user_profile: Option<&str>,
    subnet_prefix: Option<&str>,
) -> Option<String> {
    let lower = text.to_ascii_lowercase();

    if let Some(host) = host_token {
        let h = host.trim().to_ascii_lowercase();
        if !h.is_empty() && lower.contains(&h) {
            return Some("R5 leak: unredacted workstation hostname".to_string());
        }
    }

    if let Some(profile) = user_profile {
        let p = profile.trim().to_ascii_lowercase();
        if contains_user_home_pattern(&lower, &p, "\\") || contains_user_home_pattern(&lower, &p, "/") {
            return Some("R5 leak: unredacted user home directory path".to_string());
        }
    }

    if let Some(prefix) = subnet_prefix {
        if contains_local_subnet_pattern(&lower, prefix) {
            return Some("R5 leak: unredacted local LAN subnet IPv4".to_string());
        }
    }

    if contains_windows_user_sid(&lower) {
        return Some("R5 leak: unredacted Windows user SID".to_string());
    }

    None
}

/// Checks whether `text` contains any unredacted runtime host/user/network/SID leak
/// dynamically derived from the current execution environment.
pub fn contains_r5_leak(text: &str) -> Option<String> {
    let (host, profile, subnet) = detected_host_tokens();
    contains_r5_leak_with_context(text, host.as_deref(), profile.as_deref(), subnet.as_deref())
}

/// Asserts that `text` contains zero R5 personal host/user/network/app/SID leaks.
pub fn assert_no_r5_leaks(text: &str) -> Result<(), String> {
    if let Some(reason) = contains_r5_leak(text) {
        Err(reason)
    } else {
        Ok(())
    }
}

/// Checks whether `text` contains any Tailwind/CSS class forbidden by the Matte-Carbon R5 palette.
pub fn contains_forbidden_palette_class(text: &str) -> Option<String> {
    const FORBIDDEN_PREFIXES: [&str; 5] = ["cyan-", "glow-", "indigo-", "sky-", "rose-"];

    for raw_token in text.split(|c: char| {
        c.is_ascii_whitespace()
            || matches!(c, '"' | '\'' | '`' | '<' | '>' | ';' | ',' | '(' | ')' | '{' | '}')
    }) {
        if raw_token.is_empty() {
            continue;
        }
        let base = raw_token.rsplit(':').next().unwrap_or(raw_token);
        let base = base.trim_start_matches('!').trim_start_matches('-');
        if base.is_empty() {
            continue;
        }

        for prefix in FORBIDDEN_PREFIXES {
            if let Some(rest) = base.strip_prefix(prefix) {
                if rest.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'[') {
                    return Some(format!("forbidden palette class '{raw_token}' (prefix '{prefix}')"));
                }
            }
            let dashed = format!("-{prefix}");
            if let Some(pos) = base.find(&dashed) {
                let after = &base[pos + dashed.len()..];
                if after.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'[') {
                    return Some(format!("forbidden palette class '{raw_token}' (prefix '{prefix}')"));
                }
            }
        }
    }

    None
}

/// Asserts that `text` contains zero Tailwind/CSS classes forbidden by the Matte-Carbon R5 palette.
pub fn assert_no_forbidden_palette_classes(text: &str) -> Result<(), String> {
    if let Some(reason) = contains_forbidden_palette_class(text) {
        Err(reason)
    } else {
        Ok(())
    }
}

/// Asserts that `value` is a JSON object containing every key listed in `fields`.
pub fn assert_json_fields(value: &Value, fields: &[&str]) -> Result<(), String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("expected JSON object, got {value}"))?;
    let missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|field| !obj.contains_key(*field))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("missing JSON fields: {}", missing.join(", ")))
    }
}
