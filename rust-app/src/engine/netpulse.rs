//! Read-only bridge to the NetPulse 3D live snapshot & SQLite forensic vault (`netpulse.db`),
//! plus Windows DNS client cache collection with Shannon entropy DGA/tunneling scoring.
//!
//! Opens `netpulse.db` strictly in `SQLITE_OPEN_READ_ONLY` mode so tracebox never mutates
//! or write-locks NetPulse's live WAL database.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

use crate::engine::types::{
    AnalyticsBucket, DnsCacheEntry, EndpointGeo, LanDevice, NetworkAnalytics, NetworkEndpoint,
    NetworkThroughputSample,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DNS_CACHE_TTL_SECS: f64 = 15.0;
const DNS_CMD_TIMEOUT_MS: u64 = 5_000;

const SUSPICIOUS_TLDS: &[&str] = &[
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "su", "zip", "mov", "click", "lol",
    "work", "icu", "buzz", "rest", "cam",
];

struct DnsCacheState {
    last_fetched: Option<Instant>,
    entries: Vec<DnsCacheEntry>,
}

static DNS_CACHE: OnceLock<Mutex<DnsCacheState>> = OnceLock::new();

fn epoch_to_iso(ts: i64) -> Option<String> {
    if ts <= 0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn non_empty_opt(s: String) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn val_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn val_opt_str(v: Option<&Value>) -> Option<String> {
    non_empty_opt(val_str(v))
}

fn val_f64(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn val_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i.max(0) as u64))
            .or_else(|| n.as_f64().map(|f| f.max(0.0) as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn val_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn val_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

fn parse_json_str_vec(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|item| match item {
                Value::String(s) => non_empty_opt(s),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_json_u16_vec(raw: &str) -> Vec<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|item| match item {
                Value::Number(n) => n.as_u64().and_then(|u| u16::try_from(u).ok()),
                Value::String(s) => s.trim().parse::<u16>().ok(),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn value_str_vec(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => non_empty_opt(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => parse_json_str_vec(s),
        _ => Vec::new(),
    }
}

fn value_u16_vec(v: Option<&Value>) -> Vec<u16> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| match item {
                Value::Number(n) => n.as_u64().and_then(|u| u16::try_from(u).ok()),
                Value::String(s) => s.trim().parse::<u16>().ok(),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => parse_json_u16_vec(s),
        _ => Vec::new(),
    }
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

/// Safe read-only reader for NetPulse 3D live telemetry and SQLite forensic vault.
#[derive(Debug, Clone)]
pub struct NetPulseVaultReader {
    #[allow(dead_code)]
    vault_dir: PathBuf,
    snapshot_path: PathBuf,
    db_path: PathBuf,
}

impl Default for NetPulseVaultReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NetPulseVaultReader {
    /// Locate `C:\Users\<user>\.netpulse-3d\netpulse.db` and `live_snapshot.json`.
    pub fn new() -> Self {
        let vault_dir = if let Ok(explicit) = std::env::var("TRACEBOX_NETPULSE_DIR") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                Self::default_vault_dir()
            }
        } else {
            Self::default_vault_dir()
        };
        Self::with_dir(vault_dir)
    }

    fn default_vault_dir() -> PathBuf {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        home.join(".netpulse-3d")
    }

    /// Construct a reader rooted at an explicit directory (useful for isolated tests).
    pub fn with_dir(vault_dir: PathBuf) -> Self {
        let snapshot_path = vault_dir.join("live_snapshot.json");
        let db_path = vault_dir.join("netpulse.db");
        Self {
            vault_dir,
            snapshot_path,
            db_path,
        }
    }

    #[allow(dead_code)]
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Returns `true` if NetPulse 3D snapshot or SQLite vault is present on disk.
    pub fn is_connected(&self) -> bool {
        self.snapshot_path.is_file() || self.db_path.is_file()
    }

    /// Returns the active NetPulse capture mode (e.g., `"RawPacketActive"`), if available.
    pub fn get_capture_mode(&self) -> Option<String> {
        let snap = self.read_snapshot_json()?;
        val_opt_str(snap.get("capture_mode"))
    }

    fn read_snapshot_json(&self) -> Option<Value> {
        if !self.snapshot_path.is_file() {
            return None;
        }
        for attempt in 0..2 {
            if let Ok(raw) = std::fs::read_to_string(&self.snapshot_path) {
                let cleaned = raw.trim_start_matches('\u{feff}').trim();
                if !cleaned.is_empty() {
                    if let Ok(val) = serde_json::from_str::<Value>(cleaned) {
                        if val.is_object() {
                            return Some(val);
                        }
                    }
                }
            }
            if attempt == 0 {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        None
    }

    fn connect_ro(&self) -> Option<Connection> {
        if !self.db_path.is_file() {
            return None;
        }
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let _ = conn.busy_timeout(Duration::from_secs(2));
        Some(conn)
    }

    fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
        let mut cols = HashSet::new();
        let sql = format!("PRAGMA table_info({table})");
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) {
                for name in rows.flatten() {
                    cols.insert(name);
                }
            }
        }
        cols
    }

    fn read_vault_lan_devices(&self) -> HashMap<String, (LanDevice, i64)> {
        let mut out: HashMap<String, (LanDevice, i64)> = HashMap::new();
        let Some(conn) = self.connect_ro() else {
            return out;
        };
        let cols = Self::table_columns(&conn, "lan_devices");
        if cols.is_empty() {
            return out;
        }

        let ip_expr = if cols.contains("ip") { "COALESCE(ip, '')" } else { "''" };
        let mac_expr = if cols.contains("mac") { "COALESCE(mac, '')" } else { "''" };
        let vendor_expr = if cols.contains("vendor") { "COALESCE(vendor, '')" } else { "''" };
        let host_expr = if cols.contains("hostname") { "COALESCE(hostname, '')" } else { "''" };
        let gw_expr = if cols.contains("is_gateway") { "COALESCE(is_gateway, 0)" } else { "0" };
        let last_expr = if cols.contains("last_seen") { "COALESCE(last_seen, 0)" } else { "0" };

        let sql = format!(
            "SELECT {ip_expr}, {mac_expr}, {vendor_expr}, {host_expr}, {gw_expr}, {last_expr} \
             FROM lan_devices ORDER BY {last_expr} DESC"
        );
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0).unwrap_or_default(),
                    row.get::<_, String>(1).unwrap_or_default(),
                    row.get::<_, String>(2).unwrap_or_default(),
                    row.get::<_, String>(3).unwrap_or_default(),
                    row.get::<_, i64>(4).unwrap_or(0) != 0,
                    row.get::<_, i64>(5).unwrap_or(0),
                ))
            }) {
                for (ip, mac_raw, vendor, hostname, is_gateway, last_seen) in rows.flatten() {
                    let mac = mac_raw.trim().to_ascii_uppercase();
                    let ip_clean = ip.trim().to_string();
                    let key = if !ip_clean.is_empty() {
                        ip_clean.clone()
                    } else {
                        mac.clone()
                    };
                    if key.is_empty() {
                        continue;
                    }
                    let dev = LanDevice {
                        ip: ip_clean,
                        mac: non_empty_opt(mac),
                        vendor: non_empty_opt(vendor).or_else(|| Some("Unknown Vendor".to_string())),
                        hostname: non_empty_opt(hostname),
                        severity: "normal".to_string(),
                        status: "offline".to_string(),
                        is_self: false,
                        is_gateway,
                        last_seen: epoch_to_iso(last_seen),
                        open_ports: Vec::new(),
                        source: "vault".to_string(),
                    };
                    out.insert(key, (dev, last_seen));
                }
            }
        }
        out
    }

    /// Read live endpoints, LAN devices, live NetPulse alerts, and capture mode from
    /// `live_snapshot.json` (merging historical LAN inventory from `netpulse.db`).
    pub fn read_live_snapshot(
        &self,
    ) -> (
        Vec<NetworkEndpoint>,
        Vec<LanDevice>,
        Vec<Value>,
        Option<String>,
    ) {
        let mut lan_merged = self.read_vault_lan_devices();
        let Some(snap) = self.read_snapshot_json() else {
            let mut devs: Vec<(LanDevice, i64)> = lan_merged.into_values().collect();
            devs.sort_by(|(a, a_ts), (b, b_ts)| {
                let a_rank = if a.is_gateway { 0 } else if a.is_self { 1 } else { 2 };
                let b_rank = if b.is_gateway { 0 } else if b.is_self { 1 } else { 2 };
                a_rank
                    .cmp(&b_rank)
                    .then_with(|| b_ts.cmp(a_ts))
                    .then_with(|| a.ip.cmp(&b.ip))
            });
            return (
                Vec::new(),
                devs.into_iter().map(|(d, _)| d).collect(),
                Vec::new(),
                None,
            );
        };

        let capture_mode = val_opt_str(snap.get("capture_mode"));
        let snap_ts = val_i64(snap.get("ts"));
        let snap_ts_iso = epoch_to_iso(snap_ts);

        // 1. Live external remote endpoints
        let mut live_endpoints: Vec<NetworkEndpoint> = Vec::new();
        if let Some(arr) = snap.get("remote_endpoints").and_then(Value::as_array) {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let ip = val_str(obj.get("ip"));
                if ip.is_empty() {
                    continue;
                }
                let geo_obj = obj.get("geo").and_then(Value::as_object);
                let geo = geo_obj.map(|g| EndpointGeo {
                    country: val_opt_str(g.get("country")),
                    country_code: val_opt_str(g.get("countryCode").or_else(|| g.get("country_code"))),
                    city: val_opt_str(g.get("city")),
                    org: val_opt_str(g.get("org")),
                    isp: val_opt_str(g.get("isp")),
                    asn: val_opt_str(g.get("asn")),
                    proxy: g.get("proxy").and_then(Value::as_bool),
                    hosting: g.get("hosting").and_then(Value::as_bool),
                });

                let score = val_f64(obj.get("score"));
                let max_score = val_f64(obj.get("max_score")).max(score);
                let beacon_score = round4(val_f64(
                    obj.get("beacon_score")
                        .or_else(|| obj.get("max_beacon_score")),
                ));
                let severity = {
                    let s = val_str(obj.get("severity"));
                    if !s.is_empty() {
                        s
                    } else if max_score >= 70.0 {
                        "critical".to_string()
                    } else if max_score >= 40.0 || beacon_score >= 0.6 {
                        "anomaly".to_string()
                    } else if max_score > 0.0 {
                        "watch".to_string()
                    } else {
                        "normal".to_string()
                    }
                };

                let country = val_opt_str(obj.get("country"))
                    .or_else(|| geo.as_ref().and_then(|g| g.country.clone()));
                let country_code = val_opt_str(obj.get("country_code"))
                    .or_else(|| geo.as_ref().and_then(|g| g.country_code.clone()));
                let city = val_opt_str(obj.get("city"))
                    .or_else(|| geo.as_ref().and_then(|g| g.city.clone()));
                let org = val_opt_str(obj.get("org"))
                    .or_else(|| geo.as_ref().and_then(|g| g.org.clone()));

                live_endpoints.push(NetworkEndpoint {
                    ip,
                    domain: val_opt_str(obj.get("domain")),
                    cloud_provider: val_opt_str(obj.get("cloud_provider")),
                    org,
                    country,
                    country_code,
                    city,
                    geo,
                    processes: value_str_vec(obj.get("processes")),
                    ports: value_u16_vec(obj.get("ports")),
                    hit_count: val_u64(obj.get("hit_count")) as usize,
                    connection_count: val_u64(obj.get("connection_count")).max(1) as usize,
                    beacon_score,
                    score,
                    max_score,
                    severity,
                    reasons: value_str_vec(obj.get("reasons")),
                    last_seen: epoch_to_iso(val_i64(obj.get("last_seen")))
                        .or_else(|| snap_ts_iso.clone()),
                    first_seen: epoch_to_iso(val_i64(obj.get("first_seen"))),
                    bytes_sent: val_u64(obj.get("tx_bytes").or_else(|| obj.get("bytes_sent"))),
                    bytes_recv: val_u64(obj.get("rx_bytes").or_else(|| obj.get("bytes_recv"))),
                });
            }
        }
        live_endpoints.sort_by(|a, b| {
            b.max_score
                .total_cmp(&a.max_score)
                .then_with(|| b.beacon_score.total_cmp(&a.beacon_score))
                .then_with(|| b.hit_count.cmp(&a.hit_count))
        });

        // 2. Overlay freshest live LAN devices
        if let Some(arr) = snap.get("lan_devices").and_then(Value::as_array) {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let ip = val_str(obj.get("ip"));
                let mac = val_str(obj.get("mac")).to_ascii_uppercase();
                let key = if !ip.is_empty() {
                    ip.clone()
                } else {
                    mac.clone()
                };
                if key.is_empty() {
                    continue;
                }
                let existing = lan_merged.get(&key);
                let last_seen_epoch = {
                    let live_ls = val_i64(obj.get("lastSeen").or_else(|| obj.get("last_seen")));
                    if live_ls > 0 {
                        live_ls
                    } else {
                        existing.map(|(_, ts)| *ts).unwrap_or(snap_ts)
                    }
                };
                let is_gateway = val_bool(obj.get("isGateway").or_else(|| obj.get("is_gateway")))
                    || existing.map(|(d, _)| d.is_gateway).unwrap_or(false);
                let is_self = val_bool(obj.get("isSelf").or_else(|| obj.get("is_self")));
                let vendor = val_opt_str(obj.get("vendor"))
                    .or_else(|| existing.and_then(|(d, _)| d.vendor.clone()))
                    .or_else(|| Some("Unknown Vendor".to_string()));
                let hostname = val_opt_str(obj.get("hostname"))
                    .or_else(|| existing.and_then(|(d, _)| d.hostname.clone()));
                let severity = {
                    let s = val_str(obj.get("severity"));
                    if s.is_empty() {
                        "normal".to_string()
                    } else {
                        s
                    }
                };
                let source = {
                    let s = val_str(obj.get("entryType").or_else(|| obj.get("entry_type")));
                    if s.is_empty() {
                        "live".to_string()
                    } else {
                        s
                    }
                };
                let dev = LanDevice {
                    ip: if !ip.is_empty() {
                        ip
                    } else {
                        existing.map(|(d, _)| d.ip.clone()).unwrap_or_default()
                    },
                    mac: non_empty_opt(mac)
                        .or_else(|| existing.and_then(|(d, _)| d.mac.clone())),
                    vendor,
                    hostname,
                    severity,
                    status: "online".to_string(),
                    is_self,
                    is_gateway,
                    last_seen: epoch_to_iso(last_seen_epoch),
                    open_ports: value_u16_vec(obj.get("open_ports")),
                    source,
                };
                lan_merged.insert(key, (dev, last_seen_epoch));
            }
        }

        let mut lan_list: Vec<(LanDevice, i64)> = lan_merged.into_values().collect();
        lan_list.sort_by(|(a, a_ts), (b, b_ts)| {
            let a_role = if a.is_gateway { 0 } else if a.is_self { 1 } else { 2 };
            let b_role = if b.is_gateway { 0 } else if b.is_self { 1 } else { 2 };
            let a_on = if a.status == "online" { 0 } else { 1 };
            let b_on = if b.status == "online" { 0 } else { 1 };
            a_role
                .cmp(&b_role)
                .then_with(|| a_on.cmp(&b_on))
                .then_with(|| b_ts.cmp(a_ts))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        let lan_devices: Vec<LanDevice> = lan_list.into_iter().map(|(d, _)| d).collect();

        // 3. Live alerts
        let alerts: Vec<Value> = snap
            .get("alerts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        (live_endpoints, lan_devices, alerts, capture_mode)
    }

    /// Read historical external endpoints strictly read-only from `netpulse.db` (`endpoints`).
    pub fn read_vault_endpoints(&self, limit: usize) -> Vec<NetworkEndpoint> {
        let Some(conn) = self.connect_ro() else {
            return Vec::new();
        };
        let cols = Self::table_columns(&conn, "endpoints");
        if cols.is_empty() {
            return Vec::new();
        }

        let sel_str = |c: &str| {
            if cols.contains(c) {
                format!("COALESCE({c}, '')")
            } else {
                "''".to_string()
            }
        };
        let sel_i64 = |c: &str| {
            if cols.contains(c) {
                format!("COALESCE({c}, 0)")
            } else {
                "0".to_string()
            }
        };
        let sel_f64 = |c: &str| {
            if cols.contains(c) {
                format!("COALESCE({c}, 0.0)")
            } else {
                "0.0".to_string()
            }
        };

        let mut order_parts: Vec<&str> = Vec::new();
        if cols.contains("max_score") {
            order_parts.push("COALESCE(max_score, 0) DESC");
        }
        if cols.contains("last_seen") {
            order_parts.push("COALESCE(last_seen, 0) DESC");
        }
        let order_sql = if order_parts.is_empty() {
            String::new()
        } else {
            format!("ORDER BY {}", order_parts.join(", "))
        };

        let sql = format!(
            "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
             FROM endpoints {} LIMIT ?1",
            sel_str("ip"),                  // 0
            sel_str("domain"),              // 1
            sel_str("cloud_provider"),      // 2
            sel_str("country_code"),        // 3
            sel_str("country"),             // 4
            sel_str("city"),                // 5
            sel_str("org"),                 // 6
            sel_str("asn"),                 // 7
            sel_str("threat_match"),        // 8
            sel_f64("max_score"),           // 9
            sel_f64("max_beacon_score"),    // 10
            sel_i64("cleartext_http"),      // 11
            sel_str("dns_entropy_warning"), // 12
            sel_str("ports_json"),          // 13
            sel_str("processes_json"),      // 14
            sel_i64("total_tx_bytes"),      // 15
            sel_i64("total_rx_bytes"),      // 16
            sel_i64("first_seen"),          // 17
            sel_i64("last_seen"),           // 18
            sel_i64("hit_count"),           // 19
            order_sql
        );

        let safe_limit = limit.max(1) as i64;
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([safe_limit], |row| {
            let ip: String = row.get(0).unwrap_or_default();
            let domain: String = row.get(1).unwrap_or_default();
            let cloud_provider: String = row.get(2).unwrap_or_default();
            let country_code: String = row.get(3).unwrap_or_default();
            let country: String = row.get(4).unwrap_or_default();
            let city: String = row.get(5).unwrap_or_default();
            let org: String = row.get(6).unwrap_or_default();
            let asn: String = row.get(7).unwrap_or_default();
            let threat_match: String = row.get(8).unwrap_or_default();
            let max_score: f64 = row.get(9).unwrap_or(0.0);
            let beacon: f64 = round4(row.get::<_, f64>(10).unwrap_or(0.0));
            let cleartext: bool = row.get::<_, i64>(11).unwrap_or(0) != 0;
            let dns_warn: String = row.get(12).unwrap_or_default();
            let ports_json: String = row.get(13).unwrap_or_default();
            let processes_json: String = row.get(14).unwrap_or_default();
            let tx_bytes: u64 = row.get::<_, i64>(15).unwrap_or(0).max(0) as u64;
            let rx_bytes: u64 = row.get::<_, i64>(16).unwrap_or(0).max(0) as u64;
            let first_seen: i64 = row.get(17).unwrap_or(0);
            let last_seen: i64 = row.get(18).unwrap_or(0);
            let hit_count: usize = row.get::<_, i64>(19).unwrap_or(0).max(0) as usize;

            let mut reasons: Vec<String> = Vec::new();
            if !threat_match.trim().is_empty() {
                reasons.push(format!("Threat Intel match: {}", threat_match.trim()));
            }
            if beacon >= 0.6 {
                reasons.push(format!("RITA C2 beaconing score {:.0}%", beacon * 100.0));
            }
            if cleartext {
                reasons.push("Unencrypted cleartext HTTP traffic".to_string());
            }
            if !dns_warn.trim().is_empty() {
                reasons.push(format!("DNS entropy warning: {}", dns_warn.trim()));
            }

            let severity = if !threat_match.trim().is_empty() || max_score >= 70.0 {
                "critical".to_string()
            } else if max_score >= 40.0
                || beacon >= 0.6
                || cleartext
                || !dns_warn.trim().is_empty()
            {
                "anomaly".to_string()
            } else if max_score > 0.0 {
                "watch".to_string()
            } else {
                "normal".to_string()
            };

            let geo = Some(EndpointGeo {
                country: non_empty_opt(country.clone()),
                country_code: non_empty_opt(country_code.clone()),
                city: non_empty_opt(city.clone()),
                org: non_empty_opt(org.clone()),
                isp: None,
                asn: non_empty_opt(asn),
                proxy: None,
                hosting: None,
            });

            Ok(NetworkEndpoint {
                ip,
                domain: non_empty_opt(domain),
                cloud_provider: non_empty_opt(cloud_provider),
                org: non_empty_opt(org),
                country: non_empty_opt(country),
                country_code: non_empty_opt(country_code),
                city: non_empty_opt(city),
                geo,
                processes: parse_json_str_vec(&processes_json),
                ports: parse_json_u16_vec(&ports_json),
                hit_count,
                connection_count: hit_count.max(1),
                beacon_score: beacon,
                score: max_score,
                max_score,
                severity,
                reasons,
                last_seen: epoch_to_iso(last_seen),
                first_seen: epoch_to_iso(first_seen),
                bytes_sent: tx_bytes,
                bytes_recv: rx_bytes,
            })
        }) else {
            return Vec::new();
        };

        rows.flatten().collect()
    }

    /// Read historical throughput samples chronologically from `throughput_samples`.
    pub fn read_throughput_history(&self, limit: usize) -> Vec<NetworkThroughputSample> {
        let Some(conn) = self.connect_ro() else {
            return Vec::new();
        };
        let cols = Self::table_columns(&conn, "throughput_samples");
        if cols.is_empty() {
            return Vec::new();
        }
        let order_sql = if cols.contains("ts") {
            "ORDER BY ts DESC"
        } else {
            ""
        };
        let ts_expr = if cols.contains("ts") { "COALESCE(ts, 0)" } else { "0" };
        let tx_expr = if cols.contains("tx_bps") { "COALESCE(tx_bps, 0)" } else { "0" };
        let rx_expr = if cols.contains("rx_bps") { "COALESCE(rx_bps, 0)" } else { "0" };

        let sql = format!(
            "SELECT {ts_expr}, {tx_expr}, {rx_expr} FROM throughput_samples {order_sql} LIMIT ?1"
        );
        let safe_limit = limit.max(1) as i64;
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([safe_limit], |row| {
            let ts: i64 = row.get(0).unwrap_or(0);
            let tx_bps: i64 = row.get(1).unwrap_or(0).max(0);
            let rx_bps: i64 = row.get(2).unwrap_or(0).max(0);
            Ok(NetworkThroughputSample {
                ts: epoch_to_iso(ts).unwrap_or_else(|| ts.to_string()),
                tx_kbps: round2((tx_bps as f64) / 1024.0),
                rx_kbps: round2((rx_bps as f64) / 1024.0),
                bytes_sent: tx_bps as u64,
                bytes_recv: rx_bps as u64,
            })
        }) else {
            return Vec::new();
        };

        let mut samples: Vec<NetworkThroughputSample> = rows.flatten().collect();
        samples.reverse();
        samples
    }

    /// Aggregate endpoint counts by country and cloud provider / ASN organization.
    pub fn compute_analytics(
        vault_eps: &[NetworkEndpoint],
        history: Vec<NetworkThroughputSample>,
    ) -> NetworkAnalytics {
        let mut country_counts: HashMap<String, usize> = HashMap::new();
        let mut provider_counts: HashMap<String, usize> = HashMap::new();

        for ep in vault_eps {
            let country = ep
                .country
                .as_deref()
                .or_else(|| ep.geo.as_ref().and_then(|g| g.country.as_deref()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Unknown")
                .to_string();
            *country_counts.entry(country).or_insert(0) += 1;

            let provider = ep
                .cloud_provider
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| ep.org.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                .or_else(|| {
                    ep.geo
                        .as_ref()
                        .and_then(|g| g.org.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("Unknown")
                .to_string();
            *provider_counts.entry(provider).or_insert(0) += 1;
        }

        let mut by_country: Vec<AnalyticsBucket> = country_counts
            .into_iter()
            .map(|(name, count)| AnalyticsBucket { name, count })
            .collect();
        by_country.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        by_country.truncate(15);

        let mut by_provider: Vec<AnalyticsBucket> = provider_counts
            .into_iter()
            .map(|(name, count)| AnalyticsBucket { name, count })
            .collect();
        by_provider.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        by_provider.truncate(15);

        NetworkAnalytics {
            by_country,
            by_provider,
            throughput_history: history,
        }
    }
}

// ============================================================================
// Shannon Entropy & Live Windows DNS Client Cache Collector
// ============================================================================

/// Compute real Shannon entropy (bits/char) of a string, rounded to 4 decimal places.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut len: usize = 0;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        len += 1;
    }
    if len == 0 {
        return 0.0;
    }
    let len_f = len as f64;
    let mut entropy = 0.0;
    for &c in counts.values() {
        let p = (c as f64) / len_f;
        entropy -= p * p.log2();
    }
    round4(entropy)
}

fn select_analysis_label(domain: &str) -> (String, usize, String, usize) {
    let clean = domain.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.is_empty() {
        return (String::new(), 0, String::new(), 0);
    }

    let tld = if labels.len() >= 2 {
        labels[labels.len() - 1].to_string()
    } else {
        String::new()
    };
    let candidates: &[&str] = if labels.len() >= 3 {
        &labels[..labels.len() - 2]
    } else {
        &labels[..1]
    };

    let mut best_label = candidates[0];
    let mut best_metric = shannon_entropy(best_label) * ((best_label.len() + 1) as f64).log2();
    for &lbl in candidates.iter().skip(1) {
        let metric = shannon_entropy(lbl) * ((lbl.len() + 1) as f64).log2();
        if metric > best_metric
            || ((metric - best_metric).abs() < f64::EPSILON && lbl.len() > best_label.len())
        {
            best_label = lbl;
            best_metric = metric;
        }
    }
    let max_len = candidates.iter().map(|l| l.len()).max().unwrap_or(0);
    (best_label.to_string(), max_len, tld, labels.len())
}

struct DnsScore {
    entropy: f64,
    label_length: usize,
    risk_score: f64,
    is_high_entropy: bool,
    reason: String,
}

fn score_dns_domain(domain: &str, first_ip: &str) -> DnsScore {
    let (label, max_len, tld, label_count) = select_analysis_label(domain);
    let entropy = shannon_entropy(&label);

    // Single-label local / LAN / Tailscale hostnames (e.g., `workstation-local-node`) have no TLD
    // and cannot represent external DNS tunneling or public DGA domains.
    if label_count < 2 {
        return DnsScore {
            entropy,
            label_length: max_len,
            risk_score: 0.0,
            is_high_entropy: false,
            reason: String::new(),
        };
    }

    let mut reasons: Vec<String> = Vec::new();
    let mut score: f64 = 0.0;

    if entropy >= 4.2 && max_len >= 14 {
        score += 65.0;
        reasons.push(format!(
            "Very high subdomain Shannon entropy ({entropy:.2} bits, len {max_len}) — likely DGA or encoded payload"
        ));
    } else if entropy >= 3.8 && max_len >= 18 {
        score += 55.0;
        reasons.push(format!(
            "High subdomain Shannon entropy ({entropy:.2} bits, len {max_len}) — potential DNS tunneling/DGA"
        ));
    } else if entropy >= 3.6 && max_len >= 14 {
        score += 25.0;
        reasons.push(format!("Elevated subdomain entropy ({entropy:.2} bits)"));
    }

    if max_len >= 32 {
        score += 30.0;
        reasons.push(format!("Unusually long subdomain label ({max_len} chars)"));
    } else if max_len >= 24 {
        score += 12.0;
        reasons.push(format!("Long subdomain label ({max_len} chars)"));
    }

    if label.len() >= 12 {
        let alnum: Vec<char> = label.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if !alnum.is_empty() {
            let digits = alnum.iter().filter(|c| c.is_ascii_digit()).count();
            let digit_ratio = (digits as f64) / (alnum.len() as f64);
            let is_pure_hex = alnum.len() >= 16
                && alnum
                    .iter()
                    .all(|c| matches!(c, '0'..='9' | 'a'..='f'));
            if is_pure_hex {
                score += 28.0;
                reasons.push(format!(
                    "Hex-encoded subdomain label ({} hex chars)",
                    alnum.len()
                ));
            } else if digit_ratio >= 0.45 {
                score += 20.0;
                reasons.push(format!(
                    "High numeric ratio ({:.0}%) in subdomain",
                    digit_ratio * 100.0
                ));
            }
        }
    }

    if !tld.is_empty() && SUSPICIOUS_TLDS.contains(&tld.as_str()) {
        score += 20.0;
        reasons.push(format!("Elevated-risk TLD (.{tld})"));
    }

    if label_count >= 6 {
        score += 15.0;
        reasons.push(format!("Deep subdomain nesting ({label_count} labels)"));
    }

    if first_ip == "0.0.0.0" && reasons.is_empty() {
        reasons.push("Locally sinkholed (0.0.0.0)".to_string());
    }

    let is_high_entropy = entropy >= 3.8 && max_len >= 18;
    DnsScore {
        entropy,
        label_length: max_len,
        risk_score: score.min(100.0),
        is_high_entropy,
        reason: reasons.join("; "),
    }
}

fn run_hidden_command_with_timeout(program: &str, args: &[&str], timeout_ms: u64) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;

    // Drain stdout on a dedicated thread so a full OS pipe buffer never deadlocks `try_wait`.
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }

    let bytes = reader.join().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

struct RawDnsRow {
    entry: String,
    data: String,
    ttl: u32,
    status: u32,
}

fn fetch_dns_via_powershell() -> Vec<RawDnsRow> {
    const PS_CMD: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        @(Get-DnsClientCache | Select-Object Entry, Data, TimeToLive, Status) | ConvertTo-Json -Compress";
    let Some(raw) = run_hidden_command_with_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_CMD,
        ],
        DNS_CMD_TIMEOUT_MS,
    ) else {
        return Vec::new();
    };

    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    let rows: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
        single @ Value::Object(_) => vec![single],
        _ => return Vec::new(),
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let entry = val_str(obj.get("Entry"));
        if entry.is_empty() {
            continue;
        }
        let data = val_str(obj.get("Data"));
        let ttl = val_u64(obj.get("TimeToLive")).min(u32::MAX as u64) as u32;
        let status = val_u64(obj.get("Status")).min(u32::MAX as u64) as u32;
        out.push(RawDnsRow {
            entry,
            data,
            ttl,
            status,
        });
    }
    out
}

fn fetch_dns_via_ipconfig() -> Vec<RawDnsRow> {
    let Some(raw) =
        run_hidden_command_with_timeout("ipconfig", &["/displaydns"], DNS_CMD_TIMEOUT_MS)
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut cur_entry = String::new();
    let mut cur_ttl: u32 = 0;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((_, val)) = trimmed.split_once(':') {
            let key_l = trimmed
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let v = val.trim();
            if key_l.starts_with("record name") {
                cur_entry = v.to_string();
                cur_ttl = 0;
            } else if key_l.starts_with("time to live") {
                cur_ttl = v.parse::<u32>().unwrap_or(0);
            } else if (key_l.contains("a (host) record")
                || key_l.contains("aaaa record")
                || key_l.contains("cname record"))
                && !cur_entry.is_empty()
            {
                out.push(RawDnsRow {
                    entry: cur_entry.clone(),
                    data: v.to_string(),
                    ttl: cur_ttl,
                    status: 0,
                });
            }
        }
    }
    out
}

fn build_dns_entries(rows: Vec<RawDnsRow>) -> Vec<DnsCacheEntry> {
    let mut by_domain: HashMap<String, Vec<RawDnsRow>> = HashMap::new();
    for row in rows {
        by_domain
            .entry(row.entry.to_ascii_lowercase())
            .or_default()
            .push(row);
    }

    let mut results: Vec<DnsCacheEntry> = Vec::with_capacity(by_domain.len());
    for (_, group) in by_domain {
        let resolved: Vec<&RawDnsRow> = group.iter().filter(|g| !g.data.is_empty()).collect();
        let selected: Vec<&RawDnsRow> = if !resolved.is_empty() {
            resolved
        } else {
            group.iter().take(1).collect()
        };
        let Some(rep) = selected.first() else {
            continue;
        };

        let mut unique_ips: Vec<String> = Vec::new();
        let mut seen_data: HashSet<String> = HashSet::new();
        for g in &selected {
            if !g.data.is_empty() && seen_data.insert(g.data.to_ascii_lowercase()) {
                unique_ips.push(g.data.clone());
            }
        }

        let joined_data = unique_ips
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let max_ttl = selected.iter().map(|g| g.ttl).max().unwrap_or(0);
        let best_status_code = if selected.iter().any(|g| g.status == 0) {
            0
        } else {
            rep.status
        };
        let status_str = if best_status_code == 0 {
            "Success".to_string()
        } else {
            format!("Code {best_status_code}")
        };

        let first_ip = unique_ips.first().map(String::as_str).unwrap_or("");
        let score = score_dns_domain(&rep.entry, first_ip);

        results.push(DnsCacheEntry {
            entry: rep.entry.clone(),
            domain: rep.entry.clone(),
            data: joined_data,
            resolved_ips: unique_ips,
            ttl: max_ttl,
            status: status_str,
            entropy: score.entropy,
            label_length: score.label_length,
            risk_score: score.risk_score,
            is_high_entropy: score.is_high_entropy,
            reason: score.reason,
        });
    }

    results.sort_by(|a, b| {
        b.risk_score
            .total_cmp(&a.risk_score)
            .then_with(|| b.entropy.total_cmp(&a.entropy))
            .then_with(|| {
                a.entry
                    .to_ascii_lowercase()
                    .cmp(&b.entry.to_ascii_lowercase())
            })
    });
    results
}

/// Collect live Windows DNS client cache entries scored for Shannon entropy & DGA tunneling
/// (15s cache, hidden `CREATE_NO_WINDOW` PowerShell with `ipconfig /displaydns` fallback).
pub fn collect_dns_cache(limit: usize) -> Vec<DnsCacheEntry> {
    let safe_limit = limit.max(1);
    #[cfg(not(windows))]
    {
        let _ = safe_limit;
        return Vec::new();
    }

    #[cfg(windows)]
    {
        let cache = DNS_CACHE.get_or_init(|| {
            Mutex::new(DnsCacheState {
                last_fetched: None,
                entries: Vec::new(),
            })
        });

        let needs_refresh = if let Ok(guard) = cache.lock() {
            match guard.last_fetched {
                Some(ts) => ts.elapsed().as_secs_f64() >= DNS_CACHE_TTL_SECS,
                None => true,
            }
        } else {
            true
        };

        if needs_refresh {
            let mut rows = fetch_dns_via_powershell();
            if rows.is_empty() {
                rows = fetch_dns_via_ipconfig();
            }
            let built = build_dns_entries(rows);
            if let Ok(mut guard) = cache.lock() {
                if !built.is_empty() || guard.entries.is_empty() {
                    guard.entries = built;
                }
                guard.last_fetched = Some(Instant::now());
            }
        }

        if let Ok(guard) = cache.lock() {
            guard.entries.iter().take(safe_limit).cloned().collect()
        } else {
            Vec::new()
        }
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
    fn test_shannon_entropy_math() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaa"), 0.0);
        assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-4);
        assert!((shannon_entropy("0123456789abcdef") - 4.0).abs() < 1e-4);

        let benign = shannon_entropy("google");
        assert!(benign < 2.5, "benign entropy={benign}");

        let dga = shannon_entropy("a9f3k8z1q7w2x4m6p0v5n8b3c1d2e4");
        assert!(dga >= 3.8, "dga entropy={dga}");
    }

    #[test]
    fn test_dns_domain_scoring() {
        let benign = score_dns_domain("www.google.com", "142.250.70.4");
        assert!(!benign.is_high_entropy);
        assert_eq!(benign.risk_score, 0.0);

        let tunnel = score_dns_domain(
            "a9f3k8z1q7w2x4m6p0v5n8b3c1d2e4.exfil-c2.xyz",
            "185.220.101.4",
        );
        assert!(tunnel.is_high_entropy);
        assert!(tunnel.entropy >= 3.8);
        assert!(tunnel.label_length >= 18);
        assert!(tunnel.risk_score >= 75.0, "risk={}", tunnel.risk_score);
        assert!(tunnel.reason.contains(".xyz"));
    }

    #[test]
    fn test_analytics_bucketing() {
        let eps = vec![
            NetworkEndpoint {
                ip: "1.1.1.1".into(),
                country: Some("United States".into()),
                cloud_provider: Some("Cloudflare".into()),
                org: Some("Cloudflare, Inc.".into()),
                ..Default::default()
            },
            NetworkEndpoint {
                ip: "8.8.8.8".into(),
                country: Some("United States".into()),
                cloud_provider: Some("Google / GCP".into()),
                org: Some("Google LLC".into()),
                ..Default::default()
            },
            NetworkEndpoint {
                ip: "1.0.0.1".into(),
                country: Some("Australia".into()),
                cloud_provider: Some("Cloudflare".into()),
                ..Default::default()
            },
            NetworkEndpoint {
                ip: "9.9.9.9".into(),
                country: None,
                cloud_provider: None,
                org: Some("Quad9".into()),
                ..Default::default()
            },
        ];

        let history = vec![NetworkThroughputSample {
            ts: "2026-11-22T01:00:00Z".into(),
            tx_kbps: 12.5,
            rx_kbps: 48.0,
            bytes_sent: 12800,
            bytes_recv: 49152,
        }];

        let analytics = NetPulseVaultReader::compute_analytics(&eps, history);
        assert_eq!(analytics.by_country[0].name, "United States");
        assert_eq!(analytics.by_country[0].count, 2);
        assert_eq!(analytics.by_country[1].name, "Australia");
        assert_eq!(analytics.by_country[1].count, 1);
        assert_eq!(analytics.by_country[2].name, "Unknown");
        assert_eq!(analytics.by_country[2].count, 1);

        assert_eq!(analytics.by_provider[0].name, "Cloudflare");
        assert_eq!(analytics.by_provider[0].count, 2);
        assert!(analytics
            .by_provider
            .iter()
            .any(|b| b.name == "Quad9" && b.count == 1));
        assert_eq!(analytics.throughput_history.len(), 1);
    }

    #[test]
    fn test_vault_reader_readonly_sqlite_and_snapshot() {
        let tmp = std::env::temp_dir().join(format!(
            "tracebox_netpulse_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let db_path = tmp.join("netpulse.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE endpoints (
                ip TEXT PRIMARY KEY,
                domain TEXT NOT NULL DEFAULT '',
                cloud_provider TEXT,
                country_code TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                org TEXT NOT NULL DEFAULT '',
                asn TEXT NOT NULL DEFAULT '',
                ja4 TEXT NOT NULL DEFAULT '',
                threat_match TEXT,
                max_score INTEGER NOT NULL DEFAULT 0,
                max_beacon_score REAL NOT NULL DEFAULT 0.0,
                cleartext_http INTEGER NOT NULL DEFAULT 0,
                dns_entropy_warning TEXT,
                protocols_json TEXT NOT NULL DEFAULT '[]',
                ports_json TEXT NOT NULL DEFAULT '[]',
                processes_json TEXT NOT NULL DEFAULT '[]',
                total_tx_bytes INTEGER NOT NULL DEFAULT 0,
                total_rx_bytes INTEGER NOT NULL DEFAULT 0,
                total_packets INTEGER NOT NULL DEFAULT 0,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE throughput_samples (
                ts INTEGER PRIMARY KEY,
                tx_bps INTEGER NOT NULL,
                rx_bps INTEGER NOT NULL,
                total_packets INTEGER NOT NULL,
                active_connections INTEGER NOT NULL,
                external_endpoints INTEGER NOT NULL,
                lan_devices INTEGER NOT NULL,
                anomaly_count INTEGER NOT NULL,
                icmp_flows INTEGER NOT NULL,
                udp_flows INTEGER NOT NULL
            );
            INSERT INTO endpoints (ip, domain, cloud_provider, country_code, country, city, org, asn, threat_match, max_score, max_beacon_score, ports_json, processes_json, total_tx_bytes, total_rx_bytes, first_seen, last_seen, hit_count)
            VALUES ('185.220.101.4', 'c2.bad.xyz', '', 'DE', 'Germany', 'Frankfurt', 'Tor Exit', 'AS205100', 'Spamhaus DROP', 95, 0.88, '[4444]', '[\"powershell.exe\"]', 512000, 4096, 1732200000, 1732203600, 12);
            INSERT INTO throughput_samples VALUES (1732200000, 2048, 8192, 10, 2, 1, 5, 1, 0, 1);
            INSERT INTO throughput_samples VALUES (1732200060, 4096, 16384, 20, 3, 2, 5, 1, 0, 1);",
        )
        .unwrap();
        drop(conn);

        let snap = serde_json::json!({
            "ts": 1732203600,
            "capture_mode": "RawPacketActive",
            "remote_endpoints": [{
                "ip": "74.125.68.132",
                "cloud_provider": "Google / GCP",
                "beacon_score": 0.0,
                "score": 15,
                "severity": "watch",
                "ports": [443],
                "processes": ["chrome.exe"],
                "connection_count": 2,
                "hit_count": 10,
                "geo": { "country": "United States", "countryCode": "US", "city": "Mountain View", "org": "Google LLC", "asn": "AS15169" }
            }],
            "lan_devices": [{
                "ip": "192.0.2.1",
                "mac": "AA:BB:CC:DD:EE:FF",
                "vendor": "Ubiquiti",
                "isGateway": true,
                "isSelf": false,
                "severity": "normal"
            }],
            "alerts": [{ "title": "Test alert" }]
        });
        fs::write(
            tmp.join("live_snapshot.json"),
            serde_json::to_string(&snap).unwrap(),
        )
        .unwrap();

        let reader = NetPulseVaultReader::with_dir(tmp.clone());
        assert!(reader.is_connected());
        assert_eq!(reader.get_capture_mode().as_deref(), Some("RawPacketActive"));

        let (live_eps, lan_devs, alerts, mode) = reader.read_live_snapshot();
        assert_eq!(mode.as_deref(), Some("RawPacketActive"));
        assert_eq!(live_eps.len(), 1);
        assert_eq!(live_eps[0].ip, "74.125.68.132");
        assert_eq!(lan_devs.len(), 1);
        assert!(lan_devs[0].is_gateway);
        assert_eq!(lan_devs[0].status, "online");
        assert_eq!(alerts.len(), 1);

        let vault_eps = reader.read_vault_endpoints(50);
        assert_eq!(vault_eps.len(), 1);
        assert_eq!(vault_eps[0].severity, "critical");
        assert_eq!(vault_eps[0].ports, vec![4444]);
        assert_eq!(vault_eps[0].processes, vec!["powershell.exe"]);

        let history = reader.read_throughput_history(10);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].tx_kbps, 2.0);
        assert_eq!(history[1].tx_kbps, 4.0);

        let _ = fs::remove_dir_all(&tmp);
    }
}
