use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DEFAULT_MULLVAD_EXE: &str = r"C:\Program Files\Mullvad VPN\resources\mullvad.exe";
const CLI_TIMEOUT: Duration = Duration::from_secs(8);
const RELAY_CACHE_TTL: Duration = Duration::from_secs(300);
const ACTION_LOG_CAPACITY: usize = 100;
const THREAT_COOLDOWN: Duration = Duration::from_secs(120);

const VALID_OBFUSCATION_MODES: &[&str] = &[
    "auto",
    "off",
    "wireguard-port",
    "udp2tcp",
    "shadowsocks",
    "quic",
    "lwo",
];

// ============================================================================
// Public Contract v4.0 Schemas
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadDnsBlocking {
    pub custom_dns: bool,
    pub block_ads: bool,
    pub block_trackers: bool,
    pub block_malware: bool,
    pub block_adult_content: bool,
    pub block_gambling: bool,
    pub block_social_media: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadSplitTunnel {
    pub enabled: bool,
    pub excluded_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatDefensePolicy {
    pub armed: bool,
    pub auto_rotate_on_critical: bool,
    pub auto_lockdown_on_exfil: bool,
    pub auto_malware_dns_shield: bool,
    pub triggered_count: u64,
    pub last_trigger_ts: Option<String>,
    pub last_trigger_reason: Option<String>,
}

impl Default for ThreatDefensePolicy {
    fn default() -> Self {
        Self {
            armed: false,
            auto_rotate_on_critical: true,
            auto_lockdown_on_exfil: false,
            auto_malware_dns_shield: true,
            triggered_count: 0,
            last_trigger_ts: None,
            last_trigger_reason: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadActionEntry {
    pub ts: String,
    pub action: String,
    pub source: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadStatus {
    pub installed: bool,
    pub service_running: bool,
    pub cli_version: Option<String>,
    pub state: String,
    pub connected: bool,
    pub connecting: bool,
    pub blocked: bool,
    pub hostname: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub exit_ipv4: Option<String>,
    pub exit_ipv6: Option<String>,
    pub endpoint_address: Option<String>,
    pub protocol: Option<String>,
    pub tunnel_interface: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub entry_hostname: Option<String>,
    pub entry_city: Option<String>,
    pub entry_country: Option<String>,
    pub quantum_resistant: bool,
    pub daita: bool,
    pub multihop: bool,
    pub multihop_entry: Option<String>,
    pub lockdown_mode: bool,
    pub auto_connect: bool,
    pub lan_sharing: bool,
    pub ipv6: bool,
    pub obfuscation_mode: String,
    pub wg_public_key: Option<String>,
    pub wg_key_created: Option<String>,
    pub location_constraint: Option<String>,
    pub dns_blocking: MullvadDnsBlocking,
    pub split_tunnel: MullvadSplitTunnel,
    pub threat_defense: ThreatDefensePolicy,
    pub action_log: Vec<MullvadActionEntry>,
    pub error: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadRelay {
    pub hostname: String,
    pub ipv4: String,
    pub provider: String,
    pub ownership: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadCity {
    pub code: String,
    pub name: String,
    pub relay_count: usize,
    pub relays: Vec<MullvadRelay>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadCountry {
    pub code: String,
    pub name: String,
    pub cities: Vec<MullvadCity>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MullvadRelayListResponse {
    pub total_countries: usize,
    pub total_relays: usize,
    pub countries: Vec<MullvadCountry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MullvadActionResponse {
    pub ok: bool,
    pub message: String,
    pub status: MullvadStatus,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocationRequest {
    pub country: String,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SettingsUpdateRequest {
    #[serde(default)]
    pub lockdown_mode: Option<bool>,
    #[serde(default)]
    pub auto_connect: Option<bool>,
    #[serde(default)]
    pub lan_sharing: Option<bool>,
    #[serde(default)]
    pub quantum_resistant: Option<bool>,
    #[serde(default)]
    pub daita: Option<bool>,
    #[serde(default)]
    pub multihop: Option<bool>,
    #[serde(default)]
    pub multihop_entry_country: Option<String>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub obfuscation_mode: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DnsUpdateRequest {
    #[serde(default)]
    pub block_ads: bool,
    #[serde(default)]
    pub block_trackers: bool,
    #[serde(default)]
    pub block_malware: bool,
    #[serde(default)]
    pub block_adult_content: bool,
    #[serde(default)]
    pub block_gambling: bool,
    #[serde(default)]
    pub block_social_media: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SplitTunnelRequest {
    pub action: String,
    #[serde(default)]
    pub app_path: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThreatDefenseUpdateRequest {
    #[serde(default)]
    pub armed: Option<bool>,
    #[serde(default)]
    pub auto_rotate_on_critical: Option<bool>,
    #[serde(default)]
    pub auto_lockdown_on_exfil: Option<bool>,
    #[serde(default)]
    pub auto_malware_dns_shield: Option<bool>,
}

// ============================================================================
// Pure Parsers for mullvad-cli 2026.5 Outputs
// ============================================================================

#[derive(Debug, Clone, Default, Deserialize)]
struct RawStatusJson {
    #[serde(default)]
    state: String,
    #[serde(default)]
    details: Option<RawStatusDetails>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawStatusDetails {
    #[serde(default)]
    endpoint: Option<RawEndpoint>,
    #[serde(default)]
    location: Option<RawLocation>,
    #[serde(default)]
    locked_down: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawEndpoint {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    quantum_resistant: Option<bool>,
    #[serde(default)]
    tunnel_interface: Option<String>,
    #[serde(default)]
    daita: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawLocation {
    #[serde(default)]
    latitude: Option<f64>,
    #[serde(default)]
    longitude: Option<f64>,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    entry_hostname: Option<String>,
    #[serde(default)]
    entry_city: Option<String>,
    #[serde(default)]
    entry_country: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedStatusJson {
    pub state: String,
    pub connected: bool,
    pub connecting: bool,
    pub blocked: bool,
    pub hostname: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub exit_ipv4: Option<String>,
    pub exit_ipv6: Option<String>,
    pub endpoint_address: Option<String>,
    pub protocol: Option<String>,
    pub tunnel_interface: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub entry_hostname: Option<String>,
    pub entry_city: Option<String>,
    pub entry_country: Option<String>,
    pub endpoint_quantum_resistant: Option<bool>,
    pub endpoint_daita: Option<bool>,
}

pub fn parse_status_json(input: &str) -> Result<ParsedStatusJson, String> {
    let raw: RawStatusJson =
        serde_json::from_str(input.trim()).map_err(|e| format!("Invalid status JSON: {e}"))?;
    let state = raw.state.trim().to_ascii_lowercase();
    let connected = state == "connected";
    let connecting = state == "connecting" || state == "reconnecting";
    let locked_down_detail = raw
        .details
        .as_ref()
        .and_then(|d| d.locked_down)
        .unwrap_or(false);
    let blocked = state == "error" || state == "blocked" || locked_down_detail;

    let endpoint = raw.details.as_ref().and_then(|d| d.endpoint.as_ref());
    let location = raw.details.as_ref().and_then(|d| d.location.as_ref());

    let hostname = location.and_then(|l| l.hostname.clone()).filter(|s| !s.is_empty());
    let country_code = hostname
        .as_deref()
        .and_then(extract_country_code_from_hostname);

    Ok(ParsedStatusJson {
        state: if state.is_empty() {
            "unknown".to_string()
        } else {
            state
        },
        connected,
        connecting,
        blocked,
        hostname,
        country: location.and_then(|l| l.country.clone()),
        country_code,
        city: location.and_then(|l| l.city.clone()),
        exit_ipv4: location.and_then(|l| l.ipv4.clone()),
        exit_ipv6: location.and_then(|l| l.ipv6.clone()),
        endpoint_address: endpoint.and_then(|e| e.address.clone()),
        protocol: endpoint.and_then(|e| e.protocol.clone()),
        tunnel_interface: endpoint.and_then(|e| e.tunnel_interface.clone()),
        latitude: location.and_then(|l| l.latitude),
        longitude: location.and_then(|l| l.longitude),
        entry_hostname: location.and_then(|l| l.entry_hostname.clone()),
        entry_city: location.and_then(|l| l.entry_city.clone()),
        entry_country: location.and_then(|l| l.entry_country.clone()),
        endpoint_quantum_resistant: endpoint.and_then(|e| e.quantum_resistant),
        endpoint_daita: endpoint.and_then(|e| e.daita),
    })
}

pub fn extract_country_code_from_hostname(hostname: &str) -> Option<String> {
    let prefix = hostname.split('-').next()?.trim();
    if prefix.len() == 2 && prefix.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(prefix.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn extract_country_code_from_constraint(constraint: &str) -> Option<String> {
    let parts: Vec<&str> = constraint.split_whitespace().collect();
    if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("country") {
        let code = parts[1].trim_matches(|c: char| !c.is_ascii_alphabetic());
        if code.len() == 2 {
            return Some(code.to_ascii_lowercase());
        }
    }
    None
}

pub fn parse_cli_version(input: &str) -> Option<String> {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_lowercase().starts_with("current version") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub fn parse_on_off_after_colon(input: &str) -> bool {
    for line in input.lines() {
        if let Some((_, val)) = line.split_once(':') {
            let v = val.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "on" | "true" | "enabled" | "yes" | "allow") {
                return true;
            }
            if matches!(v.as_str(), "off" | "false" | "disabled" | "no" | "block") {
                return false;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedTunnelConfig {
    pub quantum_resistant: bool,
    pub daita: bool,
    pub ipv6: bool,
    pub wg_public_key: Option<String>,
    pub wg_key_created: Option<String>,
}

pub fn parse_tunnel_get(input: &str) -> ParsedTunnelConfig {
    let mut cfg = ParsedTunnelConfig::default();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Created ") {
            let v = rest.trim();
            if !v.is_empty() {
                cfg.wg_key_created = Some(v.to_string());
            }
            continue;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim();
            let vl = v.to_ascii_lowercase();
            match k.as_str() {
                "quantum resistance" => {
                    cfg.quantum_resistant = !matches!(vl.as_str(), "off" | "false" | "no");
                }
                "daita" => {
                    cfg.daita = matches!(vl.as_str(), "true" | "on" | "yes" | "enabled");
                }
                "public key" => {
                    if !v.is_empty() && !vl.eq("unset") {
                        cfg.wg_public_key = Some(v.to_string());
                    }
                }
                "ipv6" => {
                    cfg.ipv6 = matches!(vl.as_str(), "on" | "true" | "yes" | "enabled");
                }
                _ => {}
            }
        }
    }
    cfg
}

pub fn parse_dns_get(input: &str) -> MullvadDnsBlocking {
    let mut dns = MullvadDnsBlocking::default();
    for line in input.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let vl = val.trim().to_ascii_lowercase();
            let is_true = matches!(vl.as_str(), "true" | "yes" | "on" | "enabled");
            match k.as_str() {
                "custom dns" => {
                    dns.custom_dns = !matches!(vl.as_str(), "no" | "false" | "off" | "none" | "");
                }
                "block ads" => dns.block_ads = is_true,
                "block trackers" => dns.block_trackers = is_true,
                "block malware" => dns.block_malware = is_true,
                "block adult content" => dns.block_adult_content = is_true,
                "block gambling" => dns.block_gambling = is_true,
                "block social media" => dns.block_social_media = is_true,
                _ => {}
            }
        }
    }
    dns
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedRelayConstraints {
    pub location_constraint: Option<String>,
    pub multihop: bool,
    pub multihop_entry: Option<String>,
}

pub fn parse_relay_get(input: &str) -> ParsedRelayConstraints {
    let mut out = ParsedRelayConstraints::default();
    for line in input.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim();
            let vl = v.to_ascii_lowercase();
            match k.as_str() {
                "location" => {
                    if !v.is_empty() {
                        out.location_constraint = Some(v.to_string());
                    }
                }
                "multihop state" => {
                    out.multihop = matches!(vl.as_str(), "enabled" | "on" | "true" | "yes");
                }
                "multihop entry" if !v.is_empty() => {
                    out.multihop_entry = Some(v.to_string());
                }
                _ => {}
            }
        }
    }
    out
}

pub fn parse_anti_censorship_get(input: &str) -> String {
    for line in input.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("mode") {
                let mode = val.trim().to_ascii_lowercase();
                if !mode.is_empty() {
                    return mode;
                }
            }
        }
    }
    "auto".to_string()
}

pub fn parse_split_tunnel_get(input: &str) -> MullvadSplitTunnel {
    let mut out = MullvadSplitTunnel::default();
    let mut reading_apps = false;
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("split tunneling state") {
            out.enabled = parse_on_off_after_colon(trimmed);
            reading_apps = false;
            continue;
        }
        if lower.starts_with("excluded applications") {
            reading_apps = true;
            if let Some((_, rest)) = trimmed.split_once(':') {
                let r = rest.trim();
                if !r.is_empty() && !r.eq_ignore_ascii_case("none") && !r.eq_ignore_ascii_case("(none)") {
                    out.excluded_apps.push(r.to_string());
                }
            }
            continue;
        }
        if reading_apps && !lower.eq("none") && !lower.eq("(none)") {
            out.excluded_apps.push(trimmed.to_string());
        }
    }
    out
}

/// Parses `mullvad relay list` hierarchical tab-indented text output into structured countries -> cities -> WireGuard relays.
pub fn parse_relay_list(input: &str) -> MullvadRelayListResponse {
    let mut countries: Vec<MullvadCountry> = Vec::new();
    let mut total_relays = 0usize;

    for raw_line in input.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }

        // Count indentation depth (tabs or leading 4-space blocks)
        let tab_count = raw_line.chars().take_while(|&c| c == '\t').count();
        let space_count = if tab_count == 0 {
            raw_line.chars().take_while(|&c| c == ' ').count()
        } else {
            0
        };
        let depth = if tab_count > 0 {
            tab_count
        } else if space_count >= 8 {
            2
        } else if space_count >= 2 {
            1
        } else {
            0
        };

        let trimmed = raw_line.trim();

        match depth {
            0 => {
                // Example: `Australia (au)`
                if let Some((name, code)) = parse_name_and_code(trimmed) {
                    countries.push(MullvadCountry {
                        code,
                        name,
                        cities: Vec::new(),
                    });
                }
            }
            1 => {
                // Example: `Sydney (syd) @ -33.86148°N, 151.20548°W`
                let before_at = trimmed.split('@').next().unwrap_or(trimmed).trim();
                if let Some((name, code)) = parse_name_and_code(before_at) {
                    if let Some(country) = countries.last_mut() {
                        country.cities.push(MullvadCity {
                            code,
                            name,
                            relay_count: 0,
                            relays: Vec::new(),
                        });
                    }
                }
            }
            _ => {
                // Example:
                // `au-syd-wg-001 (146.70.200.2, 2001:ac8:84:5::f001) - hosted by M247 (rented)`
                // `dk-cph-wg-001 (45.129.56.67, 2a03:1b20:8:f011::f001) - hosted by 31173 (Mullvad-owned)`
                if let Some(relay) = parse_relay_line(trimmed) {
                    if let Some(country) = countries.last_mut() {
                        if let Some(city) = country.cities.last_mut() {
                            city.relays.push(relay);
                            city.relay_count = city.relays.len();
                            total_relays += 1;
                        }
                    }
                }
            }
        }
    }

    // Filter out any empty cities/countries that may have had only unsupported lines
    for country in &mut countries {
        country.cities.retain(|c| !c.relays.is_empty());
    }
    countries.retain(|c| !c.cities.is_empty());

    MullvadRelayListResponse {
        total_countries: countries.len(),
        total_relays,
        countries,
    }
}

fn parse_name_and_code(s: &str) -> Option<(String, String)> {
    let open = s.rfind('(')?;
    let close = s.rfind(')')?;
    if close <= open + 1 {
        return None;
    }
    let name = s[..open].trim();
    let code = s[open + 1..close].trim().to_ascii_lowercase();
    if name.is_empty() || code.is_empty() || code.len() > 8 {
        return None;
    }
    Some((name.to_string(), code))
}

fn parse_relay_line(line: &str) -> Option<MullvadRelay> {
    let (left, hosted_right) = line.split_once(" - hosted by ")?;
    let paren_open = left.find('(')?;
    let paren_close = left.rfind(')')?;
    if paren_close <= paren_open {
        return None;
    }
    let hostname = left[..paren_open].trim();
    if hostname.is_empty() {
        return None;
    }
    let ips_raw = &left[paren_open + 1..paren_close];
    let ipv4 = ips_raw
        .split(',')
        .next()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    let (provider, ownership) = if let (Some(o_open), Some(o_close)) =
        (hosted_right.rfind('('), hosted_right.rfind(')'))
    {
        if o_close > o_open {
            let prov = hosted_right[..o_open].trim();
            let own_raw = hosted_right[o_open + 1..o_close].trim().to_ascii_lowercase();
            let own = if own_raw.contains("owned") {
                "owned"
            } else {
                "rented"
            };
            (prov.to_string(), own.to_string())
        } else {
            (hosted_right.trim().to_string(), "rented".to_string())
        }
    } else {
        (hosted_right.trim().to_string(), "rented".to_string())
    };

    Some(MullvadRelay {
        hostname: hostname.to_string(),
        ipv4,
        provider,
        ownership,
    })
}

// ============================================================================
// Pure CLI Argument Builders (Unit-Tested Without Mutating Live VPN)
// ============================================================================

fn is_safe_location_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn build_location_args(req: &LocationRequest) -> Result<Vec<String>, String> {
    let country = req.country.trim().to_ascii_lowercase();
    if !is_safe_location_token(&country) {
        return Err(format!("Invalid country code: '{}'", req.country));
    }
    if country == "any" {
        return Ok(vec![
            "relay".into(),
            "set".into(),
            "location".into(),
            "any".into(),
        ]);
    }

    let mut args = vec!["relay".into(), "set".into(), "location".into(), country];

    if let Some(city_raw) = req.city.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let city = city_raw.to_ascii_lowercase();
        if !is_safe_location_token(&city) {
            return Err(format!("Invalid city code: '{city_raw}'"));
        }
        args.push(city);
    }

    if let Some(host_raw) = req
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let host = host_raw.to_ascii_lowercase();
        if !is_safe_location_token(&host) {
            return Err(format!("Invalid relay hostname: '{host_raw}'"));
        }
        // If hostname was given without a city, Mullvad CLI accepts `relay set location <hostname>`
        if args.len() == 4 {
            args.pop(); // remove country so single-arg hostname works cleanly
        }
        args.push(host);
    }

    Ok(args)
}

pub fn build_dns_args(req: &DnsUpdateRequest) -> Vec<&'static str> {
    let mut args = vec!["dns", "set", "default"];
    if req.block_ads {
        args.push("--block-ads");
    }
    if req.block_trackers {
        args.push("--block-trackers");
    }
    if req.block_malware {
        args.push("--block-malware");
    }
    if req.block_adult_content {
        args.push("--block-adult-content");
    }
    if req.block_gambling {
        args.push("--block-gambling");
    }
    if req.block_social_media {
        args.push("--block-social-media");
    }
    args
}

pub fn build_settings_commands(req: &SettingsUpdateRequest) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut cmds: Vec<(String, Vec<String>)> = Vec::new();

    if let Some(v) = req.lockdown_mode {
        cmds.push((
            format!("lockdown_mode={}", if v { "on" } else { "off" }),
            vec![
                "lockdown-mode".into(),
                "set".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(v) = req.auto_connect {
        cmds.push((
            format!("auto_connect={}", if v { "on" } else { "off" }),
            vec![
                "auto-connect".into(),
                "set".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(v) = req.lan_sharing {
        cmds.push((
            format!("lan_sharing={}", if v { "allow" } else { "block" }),
            vec![
                "lan".into(),
                "set".into(),
                if v { "allow" } else { "block" }.into(),
            ],
        ));
    }
    if let Some(v) = req.quantum_resistant {
        cmds.push((
            format!("quantum_resistant={}", if v { "on" } else { "off" }),
            vec![
                "tunnel".into(),
                "set".into(),
                "quantum-resistant".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(v) = req.daita {
        cmds.push((
            format!("daita={}", if v { "on" } else { "off" }),
            vec![
                "tunnel".into(),
                "set".into(),
                "daita".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(v) = req.ipv6 {
        cmds.push((
            format!("ipv6={}", if v { "on" } else { "off" }),
            vec![
                "tunnel".into(),
                "set".into(),
                "ipv6".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(v) = req.multihop {
        cmds.push((
            format!("multihop={}", if v { "on" } else { "off" }),
            vec![
                "relay".into(),
                "set".into(),
                "multihop".into(),
                if v { "on" } else { "off" }.into(),
            ],
        ));
    }
    if let Some(ref cc_raw) = req.multihop_entry_country {
        let cc = cc_raw.trim().to_ascii_lowercase();
        if !is_safe_location_token(&cc) {
            return Err(format!("Invalid multihop entry country: '{cc_raw}'"));
        }
        cmds.push((
            format!("multihop_entry={cc}"),
            vec![
                "relay".into(),
                "set".into(),
                "entry".into(),
                "location".into(),
                cc,
            ],
        ));
    }
    if let Some(ref mode_raw) = req.obfuscation_mode {
        let mode = mode_raw.trim().to_ascii_lowercase();
        if !VALID_OBFUSCATION_MODES.contains(&mode.as_str()) {
            return Err(format!(
                "Invalid obfuscation_mode '{mode_raw}'. Allowed: {}",
                VALID_OBFUSCATION_MODES.join(", ")
            ));
        }
        cmds.push((
            format!("obfuscation_mode={mode}"),
            vec!["anti-censorship".into(), "set".into(), "mode".into(), mode],
        ));
    }

    Ok(cmds)
}

pub fn build_split_tunnel_args(req: &SplitTunnelRequest) -> Result<Vec<String>, String> {
    let action = req.action.trim().to_ascii_lowercase();
    match action.as_str() {
        "enable" => Ok(vec!["split-tunnel".into(), "set".into(), "on".into()]),
        "disable" => Ok(vec!["split-tunnel".into(), "set".into(), "off".into()]),
        "clear" => Ok(vec!["split-tunnel".into(), "app".into(), "clear".into()]),
        "add" | "remove" => {
            let path = req
                .app_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("split-tunnel '{action}' requires a non-empty app_path"))?;
            Ok(vec![
                "split-tunnel".into(),
                "app".into(),
                action,
                path.to_string(),
            ])
        }
        _ => Err(format!(
            "Unsupported split-tunnel action '{}'. Expected enable|disable|add|remove|clear",
            req.action
        )),
    }
}

// ============================================================================
// Autonomous Threat-Triggered Defense Logic (Pure Evaluator + Cooldown)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct EngineDetection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default, rename = "type")]
    pub detection_type: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
struct EngineDetectionsResponse {
    #[serde(default)]
    detections: Vec<EngineDetection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThreatTriggerKind {
    RotateKey,
    LockdownExfil,
    MalwareDnsShield,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatDefenseDecision {
    pub kind: ThreatTriggerKind,
    pub detection_id: String,
    pub reason: String,
}

/// Pure deterministic evaluator for newly observed engine detections against the active policy and 120s per-category cooldowns.
pub fn evaluate_threat_defense(
    policy: &ThreatDefensePolicy,
    detections: &[EngineDetection],
    seen_ids: &mut HashSet<String>,
    cooldowns: &mut HashMap<ThreatTriggerKind, Instant>,
    now: Instant,
) -> Vec<ThreatDefenseDecision> {
    let mut decisions = Vec::new();
    if !policy.armed {
        for det in detections {
            if !det.id.is_empty() {
                seen_ids.insert(det.id.clone());
            }
        }
        return decisions;
    }

    for det in detections {
        if det.id.is_empty() || !seen_ids.insert(det.id.clone()) {
            continue;
        }
        if !det.status.is_empty() && !det.status.eq_ignore_ascii_case("open") {
            continue;
        }

        let sev = det.severity.trim().to_ascii_uppercase();
        let cat = if !det.category.is_empty() {
            det.category.trim().to_ascii_lowercase()
        } else {
            det.detection_type.trim().to_ascii_lowercase()
        };
        let title_l = det.title.to_ascii_lowercase();

        let is_critical = sev == "CRITICAL";
        let is_high_or_crit = sev == "CRITICAL" || sev == "HIGH";

        let is_canary_or_mem_or_mb = matches!(
            cat.as_str(),
            "canary_trip" | "sacl_canary_read" | "memory_injection" | "malwarebazaar_hit"
        );
        let is_exfil = cat.contains("exfil")
            || cat == "c2_beacon"
            || (cat == "canary_trip" && title_l.contains("exfil"));
        let is_dns_or_malware = matches!(
            cat.as_str(),
            "dns_entropy" | "dns_tunnel" | "malwarebazaar_hit" | "c2_beacon"
        );

        if policy.auto_rotate_on_critical
            && is_critical
            && is_canary_or_mem_or_mb
            && cooldown_elapsed(cooldowns, ThreatTriggerKind::RotateKey, now)
        {
            cooldowns.insert(ThreatTriggerKind::RotateKey, now);
            decisions.push(ThreatDefenseDecision {
                kind: ThreatTriggerKind::RotateKey,
                detection_id: det.id.clone(),
                reason: format!("CRITICAL {cat}: {}", det.title),
            });
        }

        if policy.auto_lockdown_on_exfil
            && is_critical
            && is_exfil
            && cooldown_elapsed(cooldowns, ThreatTriggerKind::LockdownExfil, now)
        {
            cooldowns.insert(ThreatTriggerKind::LockdownExfil, now);
            decisions.push(ThreatDefenseDecision {
                kind: ThreatTriggerKind::LockdownExfil,
                detection_id: det.id.clone(),
                reason: format!("CRITICAL exfiltration ({cat}): {}", det.title),
            });
        }

        if policy.auto_malware_dns_shield
            && is_high_or_crit
            && is_dns_or_malware
            && cooldown_elapsed(cooldowns, ThreatTriggerKind::MalwareDnsShield, now)
        {
            cooldowns.insert(ThreatTriggerKind::MalwareDnsShield, now);
            decisions.push(ThreatDefenseDecision {
                kind: ThreatTriggerKind::MalwareDnsShield,
                detection_id: det.id.clone(),
                reason: format!("{sev} {cat}: {}", det.title),
            });
        }
    }

    decisions
}

fn cooldown_elapsed(
    cooldowns: &HashMap<ThreatTriggerKind, Instant>,
    kind: ThreatTriggerKind,
    now: Instant,
) -> bool {
    match cooldowns.get(&kind) {
        Some(&last) => now.saturating_duration_since(last) >= THREAT_COOLDOWN,
        None => true,
    }
}

// ============================================================================
// Windows Service Status Check (Native Win32 SCM, Zero Subprocesses)
// ============================================================================

#[cfg(windows)]
pub fn is_mullvad_service_running() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let name_wide: Vec<u16> = OsStr::new("MullvadVPN")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, name_wide.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok && status.dwCurrentState == SERVICE_RUNNING
    }
}

#[cfg(not(windows))]
pub fn is_mullvad_service_running() -> bool {
    false
}

// ============================================================================
// Native Rust MullvadController
// ============================================================================

struct RelayCache {
    fetched_at: Instant,
    data: MullvadRelayListResponse,
}

pub struct MullvadController {
    cli_path: String,
    installed: bool,
    defense_config_path: PathBuf,
    cached_version: RwLock<Option<String>>,
    relay_cache: Mutex<Option<RelayCache>>,
    threat_policy: RwLock<ThreatDefensePolicy>,
    action_log: RwLock<VecDeque<MullvadActionEntry>>,
    last_observed_signature: Mutex<Option<String>>,
    active_critical_alert: AtomicBool,
}

impl MullvadController {
    pub fn new(project_root: &Path) -> Arc<Self> {
        let (cli_path, installed) = locate_mullvad_cli();
        let defense_config_path = project_root.join("data").join("mullvad_defense.json");
        let policy = load_threat_policy(&defense_config_path);

        Arc::new(Self {
            cli_path,
            installed,
            defense_config_path,
            cached_version: RwLock::new(None),
            relay_cache: Mutex::new(None),
            threat_policy: RwLock::new(policy),
            action_log: RwLock::new(VecDeque::with_capacity(ACTION_LOG_CAPACITY)),
            last_observed_signature: Mutex::new(None),
            active_critical_alert: AtomicBool::new(false),
        })
    }

    pub fn has_active_critical_alert(&self) -> bool {
        self.active_critical_alert.load(Ordering::Relaxed)
    }

    async fn push_action_log(&self, action: &str, source: &str, ok: bool, detail: String) {
        let mut log = self.action_log.write().await;
        log.push_front(MullvadActionEntry {
            ts: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            action: action.to_string(),
            source: source.to_string(),
            ok,
            detail,
        });
        while log.len() > ACTION_LOG_CAPACITY {
            log.pop_back();
        }
    }

    async fn run_cli<I, S>(&self, args: I) -> Result<String, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let mut cmd = Command::new(&self.cli_path);
        cmd.args(args);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let output = tokio::time::timeout(CLI_TIMEOUT, cmd.output())
            .await
            .map_err(|_| "mullvad CLI timed out after 8s".to_string())?
            .map_err(|e| format!("Failed to invoke mullvad CLI ({}): {e}", self.cli_path))?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if output.status.success() {
            Ok(stdout)
        } else {
            let msg = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("mullvad exited with status {}", output.status)
            };
            Err(msg)
        }
    }

    async fn get_cli_version(&self) -> Option<String> {
        if let Some(v) = self.cached_version.read().await.clone() {
            return Some(v);
        }
        if let Ok(out) = self.run_cli(["version"]).await {
            if let Some(v) = parse_cli_version(&out) {
                *self.cached_version.write().await = Some(v.clone());
                return Some(v);
            }
        }
        None
    }

    /// Collects real-time Mullvad VPN tunnel status, cryptographic settings, DNS blockers,
    /// split-tunnel state, threat defense policy, and recent action log directly from the host.
    pub async fn get_status(&self) -> MullvadStatus {
        let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let service_running_scm = tokio::task::spawn_blocking(is_mullvad_service_running)
            .await
            .unwrap_or(false);

        if !self.installed {
            return MullvadStatus {
                installed: false,
                service_running: service_running_scm,
                cli_version: None,
                state: "not_installed".into(),
                connected: false,
                connecting: false,
                blocked: false,
                hostname: None,
                country: None,
                country_code: None,
                city: None,
                exit_ipv4: None,
                exit_ipv6: None,
                endpoint_address: None,
                protocol: None,
                tunnel_interface: None,
                latitude: None,
                longitude: None,
                entry_hostname: None,
                entry_city: None,
                entry_country: None,
                quantum_resistant: false,
                daita: false,
                multihop: false,
                multihop_entry: None,
                lockdown_mode: false,
                auto_connect: false,
                lan_sharing: false,
                ipv6: false,
                obfuscation_mode: "auto".into(),
                wg_public_key: None,
                wg_key_created: None,
                location_constraint: None,
                dns_blocking: MullvadDnsBlocking::default(),
                split_tunnel: MullvadSplitTunnel::default(),
                threat_defense: self.threat_policy.read().await.clone(),
                action_log: self.action_log.read().await.iter().cloned().collect(),
                error: Some("Mullvad VPN CLI not found on this host".into()),
                updated_at: now_iso,
            };
        }

        let (
            status_res,
            lockdown_res,
            autoconnect_res,
            lan_res,
            tunnel_res,
            dns_res,
            relay_res,
            anticensor_res,
            split_res,
            cli_version,
        ) = tokio::join!(
            self.run_cli(["status", "--json"]),
            self.run_cli(["lockdown-mode", "get"]),
            self.run_cli(["auto-connect", "get"]),
            self.run_cli(["lan", "get"]),
            self.run_cli(["tunnel", "get"]),
            self.run_cli(["dns", "get"]),
            self.run_cli(["relay", "get"]),
            self.run_cli(["anti-censorship", "get"]),
            self.run_cli(["split-tunnel", "get"]),
            self.get_cli_version(),
        );

        let mut error_msg: Option<String> = None;
        let parsed_status = match status_res {
            Ok(ref json_str) => match parse_status_json(json_str) {
                Ok(p) => p,
                Err(e) => {
                    error_msg = Some(e);
                    ParsedStatusJson {
                        state: "unknown".into(),
                        ..Default::default()
                    }
                }
            },
            Err(e) => {
                error_msg = Some(e);
                ParsedStatusJson {
                    state: "error".into(),
                    ..Default::default()
                }
            }
        };

        let lockdown_mode = lockdown_res
            .as_deref()
            .map(parse_on_off_after_colon)
            .unwrap_or(false);
        let auto_connect = autoconnect_res
            .as_deref()
            .map(parse_on_off_after_colon)
            .unwrap_or(false);
        let lan_sharing = lan_res
            .as_deref()
            .map(parse_on_off_after_colon)
            .unwrap_or(false);
        let tunnel_cfg = tunnel_res
            .as_deref()
            .map(parse_tunnel_get)
            .unwrap_or_default();
        let dns_blocking = dns_res.as_deref().map(parse_dns_get).unwrap_or_default();
        let relay_cfg = relay_res
            .as_deref()
            .map(parse_relay_get)
            .unwrap_or_default();
        let obfuscation_mode = anticensor_res
            .as_deref()
            .map(parse_anti_censorship_get)
            .unwrap_or_else(|_| "auto".into());
        let split_tunnel = split_res
            .as_deref()
            .map(parse_split_tunnel_get)
            .unwrap_or_default();

        let country_code = parsed_status.country_code.clone().or_else(|| {
            relay_cfg
                .location_constraint
                .as_deref()
                .and_then(extract_country_code_from_constraint)
        });

        let blocked = parsed_status.blocked
            || (!parsed_status.connected && !parsed_status.connecting && lockdown_mode);
        let service_running = service_running_scm || error_msg.is_none();

        // Log initial status sync or tunnel state/relay transitions once without spamming
        let signature = format!(
            "{}|{}|{}",
            parsed_status.state,
            parsed_status.hostname.as_deref().unwrap_or("-"),
            parsed_status.exit_ipv4.as_deref().unwrap_or("-")
        );
        let mut last_sig = self.last_observed_signature.lock().await;
        if last_sig.as_deref() != Some(signature.as_str()) {
            *last_sig = Some(signature);
            drop(last_sig);
            let detail = if parsed_status.connected {
                format!(
                    "Connected to {} ({})",
                    parsed_status.hostname.as_deref().unwrap_or("unknown"),
                    parsed_status.exit_ipv4.as_deref().unwrap_or("no-ip")
                )
            } else {
                format!("Tunnel state: {}", parsed_status.state)
            };
            self.push_action_log("status_sync", "tray", error_msg.is_none(), detail)
                .await;
        }

        MullvadStatus {
            installed: self.installed,
            service_running,
            cli_version,
            state: parsed_status.state,
            connected: parsed_status.connected,
            connecting: parsed_status.connecting,
            blocked,
            hostname: parsed_status.hostname,
            country: parsed_status.country,
            country_code,
            city: parsed_status.city,
            exit_ipv4: parsed_status.exit_ipv4,
            exit_ipv6: parsed_status.exit_ipv6,
            endpoint_address: parsed_status.endpoint_address,
            protocol: parsed_status.protocol,
            tunnel_interface: parsed_status.tunnel_interface,
            latitude: parsed_status.latitude,
            longitude: parsed_status.longitude,
            entry_hostname: parsed_status.entry_hostname,
            entry_city: parsed_status.entry_city,
            entry_country: parsed_status.entry_country,
            quantum_resistant: tunnel_cfg.quantum_resistant
                || parsed_status.endpoint_quantum_resistant.unwrap_or(false),
            daita: tunnel_cfg.daita || parsed_status.endpoint_daita.unwrap_or(false),
            multihop: relay_cfg.multihop,
            multihop_entry: relay_cfg.multihop_entry,
            lockdown_mode,
            auto_connect,
            lan_sharing,
            ipv6: tunnel_cfg.ipv6,
            obfuscation_mode,
            wg_public_key: tunnel_cfg.wg_public_key,
            wg_key_created: tunnel_cfg.wg_key_created,
            location_constraint: relay_cfg.location_constraint,
            dns_blocking,
            split_tunnel,
            threat_defense: self.threat_policy.read().await.clone(),
            action_log: self.action_log.read().await.iter().cloned().collect(),
            error: error_msg,
            updated_at: now_iso,
        }
    }

    pub async fn get_relays(&self, force_refresh: bool) -> Result<MullvadRelayListResponse, String> {
        if !force_refresh {
            let guard = self.relay_cache.lock().await;
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < RELAY_CACHE_TTL {
                    return Ok(cached.data.clone());
                }
            }
        }

        let raw = self.run_cli(["relay", "list"]).await?;
        let parsed = parse_relay_list(&raw);

        let mut guard = self.relay_cache.lock().await;
        *guard = Some(RelayCache {
            fetched_at: Instant::now(),
            data: parsed.clone(),
        });
        Ok(parsed)
    }

    pub async fn connect(&self, source: &str) -> MullvadActionResponse {
        let res = self.run_cli(["connect"]).await;
        self.finish_action("connect", source, res, "Initiated Mullvad VPN connection")
            .await
    }

    pub async fn disconnect(&self, source: &str) -> MullvadActionResponse {
        let res = self.run_cli(["disconnect"]).await;
        self.finish_action("disconnect", source, res, "Disconnected Mullvad VPN tunnel")
            .await
    }

    pub async fn reconnect(&self, source: &str) -> MullvadActionResponse {
        let res = self.run_cli(["reconnect"]).await;
        self.finish_action(
            "reconnect",
            source,
            res,
            "Triggered Mullvad VPN reconnect & relay rotation",
        )
        .await
    }

    pub async fn rotate_key(&self, source: &str) -> MullvadActionResponse {
        let res = match self.run_cli(["tunnel", "set", "rotate-key"]).await {
            Ok(out) => match self.run_cli(["reconnect"]).await {
                Ok(_) => Ok(if out.is_empty() {
                    "WireGuard keypair rotated and tunnel reconnected".to_string()
                } else {
                    format!("{out} — tunnel reconnected")
                }),
                Err(e) => Err(format!("Key rotated, but reconnect failed: {e}")),
            },
            Err(e) => Err(e),
        };
        self.finish_action(
            "rotate_key",
            source,
            res,
            "Rotated WireGuard keypair and reconnected tunnel",
        )
        .await
    }

    pub async fn set_location(&self, req: &LocationRequest, source: &str) -> MullvadActionResponse {
        let res = match build_location_args(req) {
            Ok(args) => self.run_cli(args.iter().map(String::as_str)).await,
            Err(e) => Err(e),
        };
        let label = format!(
            "Updated relay location to {}{}{}",
            req.country,
            req.city
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|c| format!("/{c}"))
                .unwrap_or_default(),
            req.hostname
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|h| format!(" ({h})"))
                .unwrap_or_default()
        );
        self.finish_action("set_location", source, res, &label)
            .await
    }

    pub async fn apply_settings(
        &self,
        req: &SettingsUpdateRequest,
        source: &str,
    ) -> MullvadActionResponse {
        let commands = match build_settings_commands(req) {
            Ok(c) => c,
            Err(e) => {
                self.push_action_log("apply_settings", source, false, e.clone())
                    .await;
                let status = self.get_status().await;
                return MullvadActionResponse {
                    ok: false,
                    message: e,
                    status,
                };
            }
        };

        if commands.is_empty() {
            let status = self.get_status().await;
            return MullvadActionResponse {
                ok: true,
                message: "No setting changes requested".into(),
                status,
            };
        }

        let mut applied = Vec::new();
        let mut errors = Vec::new();
        for (label, args) in commands {
            match self.run_cli(args.iter().map(String::as_str)).await {
                Ok(_) => applied.push(label),
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }

        let ok = errors.is_empty();
        let detail = if ok {
            format!("Applied settings: {}", applied.join(", "))
        } else {
            format!(
                "Partial/failed settings (applied: [{}], errors: [{}])",
                applied.join(", "),
                errors.join("; ")
            )
        };
        self.push_action_log("apply_settings", source, ok, detail.clone())
            .await;
        let status = self.get_status().await;
        MullvadActionResponse {
            ok,
            message: detail,
            status,
        }
    }

    pub async fn set_dns(&self, req: &DnsUpdateRequest, source: &str) -> MullvadActionResponse {
        let args = build_dns_args(req);
        let res = self.run_cli(args.iter().copied()).await;
        let enabled: Vec<&str> = [
            (req.block_ads, "ads"),
            (req.block_trackers, "trackers"),
            (req.block_malware, "malware"),
            (req.block_adult_content, "adult"),
            (req.block_gambling, "gambling"),
            (req.block_social_media, "social"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        let detail = if enabled.is_empty() {
            "Set default Mullvad DNS (no content blockers)".to_string()
        } else {
            format!("Updated Mullvad DNS blocking: {}", enabled.join(", "))
        };
        self.finish_action("set_dns", source, res, &detail).await
    }

    pub async fn set_split_tunnel(
        &self,
        req: &SplitTunnelRequest,
        source: &str,
    ) -> MullvadActionResponse {
        let res = match build_split_tunnel_args(req) {
            Ok(args) => self.run_cli(args.iter().map(String::as_str)).await,
            Err(e) => Err(e),
        };
        let detail = match req.app_path.as_deref() {
            Some(p) if !p.trim().is_empty() => format!("Split-tunnel {}: {}", req.action, p.trim()),
            _ => format!("Split-tunnel action: {}", req.action),
        };
        self.finish_action("split_tunnel", source, res, &detail)
            .await
    }

    /// Explicitly excludes an executable path from Mullvad tunnel (never called on startup or in tests).
    pub async fn exclude_app_explicit(&self, exe_path: &str) -> Result<String, String> {
        if !self.installed {
            return Err("Mullvad CLI not installed".to_string());
        }
        let req = SplitTunnelRequest {
            action: "add".to_string(),
            app_path: Some(exe_path.to_string()),
        };
        let args = build_split_tunnel_args(&req)?;
        self.run_cli(args.iter().map(String::as_str)).await
    }

    pub async fn update_threat_defense(
        &self,
        req: &ThreatDefenseUpdateRequest,
        source: &str,
    ) -> MullvadActionResponse {
        let updated = {
            let mut guard = self.threat_policy.write().await;
            if let Some(v) = req.armed {
                guard.armed = v;
            }
            if let Some(v) = req.auto_rotate_on_critical {
                guard.auto_rotate_on_critical = v;
            }
            if let Some(v) = req.auto_lockdown_on_exfil {
                guard.auto_lockdown_on_exfil = v;
            }
            if let Some(v) = req.auto_malware_dns_shield {
                guard.auto_malware_dns_shield = v;
            }
            guard.clone()
        };

        let save_res = save_threat_policy(&self.defense_config_path, &updated);
        let ok = save_res.is_ok();
        let detail = match save_res {
            Ok(()) => format!(
                "Threat-defense policy saved (armed={}, rotate_critical={}, lockdown_exfil={}, malware_dns={})",
                updated.armed,
                updated.auto_rotate_on_critical,
                updated.auto_lockdown_on_exfil,
                updated.auto_malware_dns_shield
            ),
            Err(e) => format!("Updated policy in memory, but persist failed: {e}"),
        };

        self.push_action_log("threat_defense_config", source, ok, detail.clone())
            .await;
        let status = self.get_status().await;
        MullvadActionResponse {
            ok,
            message: detail,
            status,
        }
    }

    async fn finish_action(
        &self,
        action: &str,
        source: &str,
        res: Result<String, String>,
        default_ok_msg: &str,
    ) -> MullvadActionResponse {
        let (ok, message) = match res {
            Ok(out) => {
                let msg = if out.is_empty() {
                    default_ok_msg.to_string()
                } else {
                    format!("{default_ok_msg}: {out}")
                };
                (true, msg)
            }
            Err(e) => (false, e),
        };
        self.push_action_log(action, source, ok, message.clone())
            .await;
        // Brief yield so Mullvad daemon reflects state transition cleanly
        if ok && matches!(action, "connect" | "disconnect" | "reconnect" | "rotate_key") {
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
        let status = self.get_status().await;
        MullvadActionResponse {
            ok,
            message,
            status,
        }
    }

    /// Background Tokio loop polling the in-process pure-Rust `TraceboxEngine` detections every 5s.
    /// Tracks active CRITICAL alert posture for the tray icon and executes armed Threat->Mullvad
    /// defense actions deterministically with 120s per-category cooldowns.
    pub fn spawn_threat_defense_loop(
        self: &Arc<Self>,
        engine: Arc<crate::engine::TraceboxEngine>,
        shutdown: Arc<AtomicBool>,
    ) {
        let controller = Arc::clone(self);
        tokio::spawn(async move {
            let mut seen_ids: HashSet<String> = HashSet::new();
            let mut cooldowns: HashMap<ThreatTriggerKind, Instant> = HashMap::new();
            let mut baseline_seeded = false;

            while !shutdown.load(Ordering::Relaxed) {
                let raw_dets = engine.store.list_detections(15, None, None);
                let parsed: Vec<EngineDetection> = raw_dets
                    .into_iter()
                    .filter(|d| !engine.allowlist.matches_detection_readonly(d))
                    .map(|d| EngineDetection {
                        id: d.id,
                        category: d.category,
                        detection_type: d.det_type,
                        severity: d.severity,
                        title: d.title,
                        status: d.status,
                    })
                    .collect();

                let has_critical = parsed.iter().any(|d| {
                    d.severity.eq_ignore_ascii_case("CRITICAL")
                        && (d.status.is_empty() || d.status.eq_ignore_ascii_case("open"))
                });
                controller
                    .active_critical_alert
                    .store(has_critical, Ordering::Relaxed);

                if !baseline_seeded {
                    for det in &parsed {
                        if !det.id.is_empty() {
                            seen_ids.insert(det.id.clone());
                        }
                    }
                    baseline_seeded = true;
                } else {
                    let policy = controller.threat_policy.read().await.clone();
                    let decisions = evaluate_threat_defense(
                        &policy,
                        &parsed,
                        &mut seen_ids,
                        &mut cooldowns,
                        Instant::now(),
                    );

                    for decision in decisions {
                        let toast_title = format!("Mullvad Threat-Guard: {:?}", decision.kind);
                        let toast_body = decision.reason.clone();
                        controller.execute_threat_decision(decision).await;
                        engine.toast.notify(
                            &toast_title,
                            &toast_body,
                            engine.allowlist.is_toast_enabled(),
                        );
                    }
                }

                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    async fn execute_threat_decision(&self, decision: ThreatDefenseDecision) {
        info!(
            "Threat-Guard triggered {:?} for detection {}: {}",
            decision.kind, decision.detection_id, decision.reason
        );

        let ok = match decision.kind {
            ThreatTriggerKind::RotateKey => {
                let r = self.rotate_key("threat_guard").await;
                r.ok
            }
            ThreatTriggerKind::LockdownExfil => {
                let r = self
                    .apply_settings(
                        &SettingsUpdateRequest {
                            lockdown_mode: Some(true),
                            ..Default::default()
                        },
                        "threat_guard",
                    )
                    .await;
                r.ok
            }
            ThreatTriggerKind::MalwareDnsShield => {
                let current = self.get_status().await.dns_blocking;
                let req = DnsUpdateRequest {
                    block_ads: current.block_ads,
                    // Preserve operator's tracker-blocking choice (forcing trackers=on breaks YouTube/streaming)
                    block_trackers: current.block_trackers,
                    block_malware: true,
                    block_adult_content: current.block_adult_content,
                    block_gambling: current.block_gambling,
                    block_social_media: current.block_social_media,
                };
                let r = self.set_dns(&req, "threat_guard").await;
                r.ok
            }
        };

        let updated = {
            let mut guard = self.threat_policy.write().await;
            guard.triggered_count = guard.triggered_count.saturating_add(1);
            guard.last_trigger_ts =
                Some(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            guard.last_trigger_reason = Some(format!(
                "{} [{}]",
                decision.reason,
                if ok { "executed" } else { "failed" }
            ));
            guard.clone()
        };

        if let Err(e) = save_threat_policy(&self.defense_config_path, &updated) {
            warn!("Failed to persist threat defense trigger metadata: {e}");
        }
    }
}

fn locate_mullvad_cli() -> (String, bool) {
    let default_path = Path::new(DEFAULT_MULLVAD_EXE);
    if default_path.exists() {
        return (DEFAULT_MULLVAD_EXE.to_string(), true);
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("mullvad.exe");
            if candidate.exists() {
                return (candidate.to_string_lossy().to_string(), true);
            }
        }
    }
    ("mullvad".to_string(), false)
}

fn load_threat_policy(path: &Path) -> ThreatDefensePolicy {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => ThreatDefensePolicy::default(),
    }
}

fn save_threat_policy(path: &Path, policy: &ThreatDefensePolicy) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(policy)
        .map_err(|e| format!("Failed to serialize threat defense policy: {e}"))?;
    std::fs::write(path, json).map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

// ============================================================================
// Comprehensive Pure Unit Tests (ZERO live VPN mutations!)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const CAPTURED_STATUS_CONNECTED: &str = r#"{"state":"connected","details":{"endpoint":{"address":"138.199.60.2:4772","protocol":"udp","quantum_resistant":false,"obfuscation":null,"entry_endpoint":null,"tunnel_interface":"Mullvad","daita":false},"location":{"latitude":1.293056,"longitude":103.855833,"ipv4":"138.199.60.10","ipv6":null,"mullvad_exit_ip":true,"hostname":"sg-sin-wg-001","city":"Singapore","country":"Singapore","entry_hostname":null,"entry_city":null,"entry_country":null},"feature_indicators":[]}}"#;

    const CAPTURED_STATUS_DISCONNECTED: &str = r#"{"state":"disconnected","details":{"location":{"latitude":-33.8688,"longitude":151.2093,"ipv4":"203.0.113.42","ipv6":null,"mullvad_exit_ip":false,"hostname":null,"city":"Sydney","country":"Australia","entry_hostname":null,"entry_city":null,"entry_country":null}}}"#;

    const CAPTURED_TUNNEL_GET: &str = r#"WireGuard options
    MTU:                    unset
    Quantum resistance:     off
    DAITA:                  false
    Public key:             7jLze3CYVNqESBqtOfKEwZNebF0K6x1f0XCmsmWU/AU=
                            Created 2026-10-24 21:11:39 +11:00
    Rotation interval:      unset
    Allowed IPs:            0.0.0.0/0, ::/0
Generic options
    IPv6:                   off"#;

    const CAPTURED_DNS_GET: &str = r#"Custom DNS: no
Block ads: true
Block trackers: true
Block malware: true
Block adult content: false
Block gambling: false
Block social media: false"#;

    const CAPTURED_RELAY_GET: &str = r#"Generic constraints
    Location:               country sg
    Provider(s):            any
    Ownership:              any
WireGuard constraints
    IP protocol:            any
    Multihop state:         enabled
    Multihop entry:         country se"#;

    const CAPTURED_ANTI_CENSORSHIP: &str = r#"mode: shadowsocks
udp2tcp settings: any port
shadowsocks settings: any port
wireguard-port settings: any port
lwo settings: any port"#;

    const CAPTURED_SPLIT_TUNNEL: &str = r#"Split tunneling state: on
Excluded applications:
    C:\Program Files\Example\app.exe
    C:\Windows\System32\notepad.exe"#;

    const CAPTURED_RELAY_LIST: &str = "Australia (au)\n\
\tSydney (syd) @ -33.86148°N, 151.20548°W\n\
\t\tau-syd-wg-001 (146.70.200.2, 2001:ac8:84:5::f001) - hosted by M247 (rented)\n\
\t\tau-syd-wg-101 (103.136.147.3, 2a11:3:500::f001) - hosted by xtom (rented)\n\
\tMelbourne (mel) @ -37.81502°N, 144.94601°W\n\
\t\tau-mel-wg-401 (163.47.16.146, 2406:d501:f:dfa::f001) - hosted by hostuniversal (rented)\n\
\n\
Denmark (dk)\n\
\tCopenhagen (cph) @ 55.67594°N, 12.56553°E\n\
\t\tdk-cph-wg-001 (45.129.56.67, 2a03:1b20:8:f011::f001) - hosted by 31173 (Mullvad-owned)\n";

    #[test]
    fn parses_mullvad_2026_5_status_json_connected_and_disconnected() {
        let connected = parse_status_json(CAPTURED_STATUS_CONNECTED).unwrap();
        assert_eq!(connected.state, "connected");
        assert!(connected.connected);
        assert!(!connected.connecting);
        assert!(!connected.blocked);
        assert_eq!(connected.hostname.as_deref(), Some("sg-sin-wg-001"));
        assert_eq!(connected.country_code.as_deref(), Some("sg"));
        assert_eq!(connected.country.as_deref(), Some("Singapore"));
        assert_eq!(connected.city.as_deref(), Some("Singapore"));
        assert_eq!(connected.exit_ipv4.as_deref(), Some("138.199.60.10"));
        assert_eq!(connected.endpoint_address.as_deref(), Some("138.199.60.2:4772"));
        assert_eq!(connected.protocol.as_deref(), Some("udp"));
        assert_eq!(connected.tunnel_interface.as_deref(), Some("Mullvad"));

        let disconnected = parse_status_json(CAPTURED_STATUS_DISCONNECTED).unwrap();
        assert_eq!(disconnected.state, "disconnected");
        assert!(!disconnected.connected);
        assert!(disconnected.hostname.is_none());
        assert!(disconnected.country_code.is_none());
    }

    #[test]
    fn parses_tunnel_dns_relay_anticensorship_split_tunnel_and_version() {
        assert_eq!(
            parse_cli_version("Current version       : 2026.5\nIs supported          : true"),
            Some("2026.5".to_string())
        );
        assert!(!parse_on_off_after_colon("Block traffic when the VPN is disconnected: off"));
        assert!(parse_on_off_after_colon("Block traffic when the VPN is disconnected: on"));
        assert!(!parse_on_off_after_colon("Local network sharing setting: block"));
        assert!(parse_on_off_after_colon("Local network sharing setting: allow"));

        let tunnel = parse_tunnel_get(CAPTURED_TUNNEL_GET);
        assert!(!tunnel.quantum_resistant);
        assert!(!tunnel.daita);
        assert!(!tunnel.ipv6);
        assert_eq!(
            tunnel.wg_public_key.as_deref(),
            Some("7jLze3CYVNqESBqtOfKEwZNebF0K6x1f0XCmsmWU/AU=")
        );
        assert_eq!(
            tunnel.wg_key_created.as_deref(),
            Some("2026-10-24 21:11:39 +11:00")
        );

        let dns = parse_dns_get(CAPTURED_DNS_GET);
        assert!(!dns.custom_dns);
        assert!(dns.block_ads);
        assert!(dns.block_trackers);
        assert!(dns.block_malware);
        assert!(!dns.block_adult_content);

        let relay = parse_relay_get(CAPTURED_RELAY_GET);
        assert_eq!(relay.location_constraint.as_deref(), Some("country sg"));
        assert!(relay.multihop);
        assert_eq!(relay.multihop_entry.as_deref(), Some("country se"));

        assert_eq!(parse_anti_censorship_get(CAPTURED_ANTI_CENSORSHIP), "shadowsocks");

        let split = parse_split_tunnel_get(CAPTURED_SPLIT_TUNNEL);
        assert!(split.enabled);
        assert_eq!(split.excluded_apps.len(), 2);
        assert_eq!(split.excluded_apps[0], r"C:\Program Files\Example\app.exe");
    }

    #[test]
    fn parses_hierarchical_relay_list_with_owned_and_rented_tags() {
        let list = parse_relay_list(CAPTURED_RELAY_LIST);
        assert_eq!(list.total_countries, 2);
        assert_eq!(list.total_relays, 4);
        assert_eq!(list.countries[0].code, "au");
        assert_eq!(list.countries[0].name, "Australia");
        assert_eq!(list.countries[0].cities.len(), 2);
        assert_eq!(list.countries[0].cities[0].code, "syd");
        assert_eq!(list.countries[0].cities[0].relay_count, 2);
        assert_eq!(list.countries[0].cities[0].relays[0].hostname, "au-syd-wg-001");
        assert_eq!(list.countries[0].cities[0].relays[0].ipv4, "146.70.200.2");
        assert_eq!(list.countries[0].cities[0].relays[0].provider, "M247");
        assert_eq!(list.countries[0].cities[0].relays[0].ownership, "rented");

        assert_eq!(list.countries[1].code, "dk");
        assert_eq!(list.countries[1].cities[0].relays[0].provider, "31173");
        assert_eq!(list.countries[1].cities[0].relays[0].ownership, "owned");
    }

    #[test]
    fn builds_exact_cli_arguments_and_rejects_unsafe_inputs() {
        let dns_args = build_dns_args(&DnsUpdateRequest {
            block_ads: true,
            block_trackers: true,
            block_malware: true,
            block_adult_content: false,
            block_gambling: true,
            block_social_media: false,
        });
        assert_eq!(
            dns_args,
            vec![
                "dns",
                "set",
                "default",
                "--block-ads",
                "--block-trackers",
                "--block-malware",
                "--block-gambling"
            ]
        );

        let loc_any = build_location_args(&LocationRequest {
            country: "any".into(),
            city: None,
            hostname: None,
        })
        .unwrap();
        assert_eq!(loc_any, vec!["relay", "set", "location", "any"]);

        let loc_exact = build_location_args(&LocationRequest {
            country: "au".into(),
            city: Some("syd".into()),
            hostname: Some("au-syd-wg-001".into()),
        })
        .unwrap();
        assert_eq!(
            loc_exact,
            vec!["relay", "set", "location", "au", "syd", "au-syd-wg-001"]
        );

        assert!(build_location_args(&LocationRequest {
            country: "--help".into(),
            city: None,
            hostname: None,
        })
        .is_err());

        let settings = build_settings_commands(&SettingsUpdateRequest {
            lockdown_mode: Some(true),
            lan_sharing: Some(false),
            quantum_resistant: Some(true),
            daita: Some(true),
            multihop: Some(true),
            multihop_entry_country: Some("se".into()),
            obfuscation_mode: Some("quic".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(settings.len(), 7);
        assert_eq!(settings[0].1, vec!["lockdown-mode", "set", "on"]);
        assert_eq!(settings[1].1, vec!["lan", "set", "block"]);
        assert_eq!(settings[2].1, vec!["tunnel", "set", "quantum-resistant", "on"]);
        assert_eq!(settings[3].1, vec!["tunnel", "set", "daita", "on"]);
        assert_eq!(settings[4].1, vec!["relay", "set", "multihop", "on"]);
        assert_eq!(settings[5].1, vec!["relay", "set", "entry", "location", "se"]);
        assert_eq!(settings[6].1, vec!["anti-censorship", "set", "mode", "quic"]);

        assert!(build_settings_commands(&SettingsUpdateRequest {
            obfuscation_mode: Some("invalid-mode".into()),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn threat_defense_evaluator_respects_arming_and_120s_cooldown() {
        let mut policy = ThreatDefensePolicy {
            armed: false,
            auto_rotate_on_critical: true,
            auto_lockdown_on_exfil: true,
            auto_malware_dns_shield: true,
            ..Default::default()
        };
        let mut seen = HashSet::new();
        let mut cooldowns = HashMap::new();
        let t0 = Instant::now();

        let det1 = EngineDetection {
            id: "det_001".into(),
            category: "canary_trip".into(),
            detection_type: "canary_trip".into(),
            severity: "CRITICAL".into(),
            title: "Canary file accessed by unauthorized process".into(),
            status: "open".into(),
        };

        // Disarmed -> zero actions
        let actions = evaluate_threat_defense(&policy, std::slice::from_ref(&det1), &mut seen, &mut cooldowns, t0);
        assert!(actions.is_empty());

        // Arm policy and emit fresh detections
        policy.armed = true;
        let det2 = EngineDetection {
            id: "det_002".into(),
            category: "memory_injection".into(),
            detection_type: "memory_injection".into(),
            severity: "CRITICAL".into(),
            title: "RWX Reflective PE injected into explorer.exe".into(),
            status: "open".into(),
        };
        let det3 = EngineDetection {
            id: "det_003".into(),
            category: "dns_entropy".into(),
            detection_type: "dns_entropy".into(),
            severity: "HIGH".into(),
            title: "High Shannon entropy DGA subdomain tunneling".into(),
            status: "open".into(),
        };
        let actions = evaluate_threat_defense(&policy, &[det2, det3], &mut seen, &mut cooldowns, t0);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].kind, ThreatTriggerKind::RotateKey);
        assert_eq!(actions[1].kind, ThreatTriggerKind::MalwareDnsShield);

        // Another CRITICAL canary within 120s cooldown must NOT double-trigger RotateKey
        let det4 = EngineDetection {
            id: "det_004".into(),
            category: "sacl_canary_read".into(),
            detection_type: "sacl_canary_read".into(),
            severity: "CRITICAL".into(),
            title: "NTFS SACL 4663 read on canary vault".into(),
            status: "open".into(),
        };
        let actions_cooling = evaluate_threat_defense(
            &policy,
            &[det4],
            &mut seen,
            &mut cooldowns,
            t0 + Duration::from_secs(30),
        );
        assert!(actions_cooling.is_empty());

        // After 121s cooldown, a new CRITICAL canary triggers RotateKey again
        let det5 = EngineDetection {
            id: "det_005".into(),
            category: "canary_trip".into(),
            detection_type: "canary_trip".into(),
            severity: "CRITICAL".into(),
            title: "Second canary vault breach".into(),
            status: "open".into(),
        };
        let actions_after = evaluate_threat_defense(
            &policy,
            &[det5],
            &mut seen,
            &mut cooldowns,
            t0 + Duration::from_secs(121),
        );
        assert_eq!(actions_after.len(), 1);
        assert_eq!(actions_after[0].kind, ThreatTriggerKind::RotateKey);
    }
}
