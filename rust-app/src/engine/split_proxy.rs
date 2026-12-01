//! Pure-Rust Local Split-Proxy (RFC 1928 SOCKS5 + HTTP CONNECT + Split-DNS + PAC).
//!
//! Designed for coexistence with Mullvad VPN:
//! - Binds strictly to loopback (`127.0.0.1` or `::1`), rejecting `0.0.0.0` / invalid binds.
//! - Enforces strict SSRF protection (loopback, metadata `169.254.169.254`, RFC 1918, CGNAT, ULA).
//! - Enforces configured bypass domain allowlist across SOCKS5, HTTP CONNECT, and Split-DNS (`REFUSED`).
//! - Serves dynamic `FindProxyForURL(url, host)` PAC scripts at `/proxy.pac` & `/api/mullvad/split-proxy/pac`.
//! - Never mutates Mullvad automatically on startup or in tests; Mullvad exclusion is explicit opt-in only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::engine::types::{SplitProxyStatus, SplitProxyUpdateRequest};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1";
const DEFAULT_UPSTREAM_DNS: &str = "1.1.1.1:53";
const MAX_CONNECT_HEADER_BYTES: usize = 8192;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

// ============================================================================
// Pure Validation, SSRF & Allowlist Logic
// ============================================================================

pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    let canon = ip.to_canonical();
    match canon {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
            {
                return true;
            }
            let o = v4.octets();
            // 0.0.0.0/8 ("this network")
            if o[0] == 0 {
                return true;
            }
            // 100.64.0.0/10 (CGNAT / Tailscale)
            if o[0] == 100 && (o[1] & 0xC0) == 64 {
                return true;
            }
            // 192.0.0.0/24 (IETF protocol assignments)
            if o[0] == 192 && o[1] == 0 && o[2] == 0 {
                return true;
            }
            // 198.18.0.0/15 (benchmarking)
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return true;
            }
            // 240.0.0.0/4 (reserved)
            if o[0] >= 240 {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let seg = v6.segments();
            // IPv4-compatible IPv6 (::/96, e.g. ::127.0.0.1)
            if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
                return true;
            }
            // RFC 2765 / RFC 6145 IPv4-translated IPv6 (::ffff:0:0:0/96, e.g. ::ffff:0:127.0.0.1)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0
            {
                return true;
            }
            // NAT64 (64:ff9b::/96 and local-use 64:ff9b:1::/48)
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return true;
            }
            // 6to4 (2002::/16, embeds IPv4 in octets[2..6])
            if seg[0] == 0x2002 {
                return true;
            }
            // Teredo (2001::/32)
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            // Discard-only (100::/64)
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return true;
            }
            // Benchmarking (2001:2::/48)
            if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
                return true;
            }
            // ORCHIDv2 (2001:20::/28)
            if seg[0] == 0x2001 && (seg[1] & 0xFFF0) == 0x0020 {
                return true;
            }
            // ULA fc00::/7
            if (seg[0] & 0xFE00) == 0xFC00 {
                return true;
            }
            // Link-local fe80::/10 & deprecated site-local fec0::/10
            if (seg[0] & 0xFFC0) == 0xFE80 || (seg[0] & 0xFFC0) == 0xFEC0 {
                return true;
            }
            // Documentation 2001:db8::/32
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return true;
            }
            false
        }
    }
}

pub fn validate_bind_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed == "127.0.0.1" || trimmed == "::1" {
        Ok(trimmed.to_string())
    } else {
        Err(format!(
            "bind_addr '{trimmed}' rejected: only loopback ('127.0.0.1' or '::1') is allowed"
        ))
    }
}

pub fn validate_domain_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let clean = trimmed.trim_end_matches('.');
    if clean.is_empty() {
        return Err("Bypass domain cannot be empty or whitespace".to_string());
    }
    if clean.len() > 253 {
        return Err(format!("Bypass domain exceeds 253 chars: {}", clean.len()));
    }
    if clean.contains("://")
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains(' ')
        || clean.contains('\t')
        || clean.contains('<')
        || clean.contains('>')
        || clean.contains('"')
        || clean.contains('\'')
        || clean.contains(';')
    {
        return Err(format!("Invalid characters or URL syntax in domain '{raw}'"));
    }

    let check_host = clean.strip_prefix("*.").unwrap_or(clean);
    let is_numeric_or_hex_ipv4 = check_host.split('.').all(|l| {
        if l.is_empty() {
            return false;
        }
        if let Some(hex_part) = l.strip_prefix("0x") {
            !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            l.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if clean.parse::<IpAddr>().is_ok()
        || check_host.parse::<IpAddr>().is_ok()
        || is_numeric_or_hex_ipv4
    {
        return Err(format!(
            "Raw IP address '{raw}' is not allowed as a bypass domain pattern"
        ));
    }
    if check_host.is_empty()
        || !check_host.contains('.')
        || check_host == "localhost"
        || check_host.ends_with(".localhost")
        || check_host.ends_with(".local")
    {
        return Err(format!("Invalid or reserved bypass domain '{raw}'"));
    }
    for label in check_host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("Invalid DNS label in domain '{raw}'"));
        }
    }
    Ok(clean.to_string())
}

pub fn is_domain_bypass_allowed(host: &str, allowed_domains: &[String]) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || !clean.contains('.')
        || clean == "localhost"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
    {
        return false;
    }
    for pat in allowed_domains {
        let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if let Some(base) = p.strip_prefix("*.") {
            if clean == base || clean.ends_with(&format!(".{base}")) {
                return true;
            }
        } else if clean == p || clean.ends_with(&format!(".{p}")) {
            return true;
        }
    }
    false
}

fn parse_authority(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 265 {
        return Err("Invalid or oversized authority".to_string());
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| "Malformed IPv6 authority".to_string())?;
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| "Missing port on IPv6 authority".to_string())?;
        (h, p)
    } else {
        trimmed
            .rsplit_once(':')
            .ok_or_else(|| "Authority missing :port".to_string())?
    };

    if host.is_empty() || host.len() > 253 {
        return Err("Invalid host length".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "Invalid port number".to_string())?;
    if port == 0 {
        return Err("Port 0 is not allowed".to_string());
    }
    Ok((host.to_string(), port))
}

// ============================================================================
// SplitProxyManager
// ============================================================================

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct TaskSlot {
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl TaskSlot {
    fn stop_nowait(self) {
        let _ = self.shutdown_tx.send(true);
        self.handle.abort();
    }

    async fn stop_and_wait(self) {
        let _ = self.shutdown_tx.send(true);
        self.handle.abort();
        if !self.handle.is_finished() {
            let _ = tokio::time::timeout(Duration::from_millis(500), self.handle).await;
        }
    }
}

struct RuntimeConfig {
    enabled: bool,
    bind_addr: String,
    socks5_port: u16,
    http_port: u16,
    split_dns_port: u16,
    domains: Vec<String>,
    upstream_dns: SocketAddr,
    mullvad_app_excluded: bool,
    mullvad_exclusion_status: String,
    socks_task: Option<TaskSlot>,
    http_task: Option<TaskSlot>,
    dns_task: Option<TaskSlot>,
}

struct ProxyCounters {
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    ssrf_blocked_count: AtomicU64,
    allowlist_blocked_count: AtomicU64,
    bytes_proxied: AtomicU64,
    dns_queries_resolved: AtomicU64,
    dns_queries_refused: AtomicU64,
}

impl Default for ProxyCounters {
    fn default() -> Self {
        Self {
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            ssrf_blocked_count: AtomicU64::new(0),
            allowlist_blocked_count: AtomicU64::new(0),
            bytes_proxied: AtomicU64::new(0),
            dns_queries_resolved: AtomicU64::new(0),
            dns_queries_refused: AtomicU64::new(0),
        }
    }
}

pub struct SplitProxyManager {
    state: Mutex<RuntimeConfig>,
    update_lock: tokio::sync::Mutex<()>,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    upstream_dns_shared: Arc<RwLock<SocketAddr>>,
    counters: Arc<ProxyCounters>,
}

impl Default for SplitProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SplitProxyManager {
    pub fn new() -> Self {
        let default_upstream: SocketAddr = DEFAULT_UPSTREAM_DNS.parse().expect("valid default dns");
        Self {
            state: Mutex::new(RuntimeConfig {
                enabled: false,
                bind_addr: DEFAULT_BIND_ADDR.to_string(),
                socks5_port: 0,
                http_port: 0,
                split_dns_port: 0,
                domains: Vec::new(),
                upstream_dns: default_upstream,
                mullvad_app_excluded: false,
                mullvad_exclusion_status: "not_requested".to_string(),
                socks_task: None,
                http_task: None,
                dns_task: None,
            }),
            update_lock: tokio::sync::Mutex::new(()),
            allowed_domains: Arc::new(RwLock::new(Vec::new())),
            upstream_dns_shared: Arc::new(RwLock::new(default_upstream)),
            counters: Arc::new(ProxyCounters::default()),
        }
    }

    pub fn status(&self) -> SplitProxyStatus {
        let Ok(st) = self.state.lock() else {
            return SplitProxyStatus::default();
        };
        self.build_status(&st)
    }

    fn build_status(&self, st: &RuntimeConfig) -> SplitProxyStatus {
        SplitProxyStatus {
            enabled: st.enabled,
            bind_addr: st.bind_addr.clone(),
            socks5_port: st.socks5_port,
            http_port: st.http_port,
            http_connect_port: st.http_port,
            split_dns_port: st.split_dns_port,
            socks5_addr: if st.enabled && st.socks5_port > 0 {
                format_host_port(&st.bind_addr, st.socks5_port)
            } else {
                String::new()
            },
            http_addr: if st.enabled && st.http_port > 0 {
                format_host_port(&st.bind_addr, st.http_port)
            } else {
                String::new()
            },
            split_dns_addr: if st.enabled && st.split_dns_port > 0 {
                format_host_port(&st.bind_addr, st.split_dns_port)
            } else {
                String::new()
            },
            pac_url: "/proxy.pac".to_string(),
            domains: st.domains.clone(),
            bypass_domains: st.domains.clone(),
            upstream_dns: st.upstream_dns.to_string(),
            mullvad_app_excluded: st.mullvad_app_excluded,
            mullvad_exclusion_status: st.mullvad_exclusion_status.clone(),
            active_connections: self.counters.active_connections.load(Ordering::Relaxed),
            total_connections: self.counters.total_connections.load(Ordering::Relaxed),
            ssrf_blocked_count: self.counters.ssrf_blocked_count.load(Ordering::Relaxed),
            allowlist_blocked_count: self.counters.allowlist_blocked_count.load(Ordering::Relaxed),
            bytes_proxied: self.counters.bytes_proxied.load(Ordering::Relaxed),
            dns_queries_resolved: self.counters.dns_queries_resolved.load(Ordering::Relaxed),
            dns_queries_refused: self.counters.dns_queries_refused.load(Ordering::Relaxed),
        }
    }

    pub fn set_mullvad_exclusion_result(&self, excluded: bool, status: String) {
        if let Ok(mut st) = self.state.lock() {
            st.mullvad_app_excluded = excluded;
            st.mullvad_exclusion_status = status;
        }
    }

    pub fn generate_pac_js(&self) -> String {
        let st = match self.state.lock() {
            Ok(g) => (
                g.enabled,
                g.bind_addr.clone(),
                g.socks5_port,
                g.http_port,
                g.domains.clone(),
            ),
            Err(_) => (false, DEFAULT_BIND_ADDR.to_string(), 0, 0, Vec::new()),
        };
        let (enabled, bind_addr, socks_port, http_port, domains) = st;

        let mut script = String::from(
            "// tracebox v2.0 Split-Proxy PAC Autoconfig\nfunction FindProxyForURL(url, host) {\n  var h = (host || \"\").toLowerCase();\n  if (isPlainHostName(h) || h === \"localhost\" || h === \"127.0.0.1\" || h === \"::1\" || shExpMatch(h, \"*.local\") || shExpMatch(h, \"*.localhost\")) {\n    return \"DIRECT\";\n  }\n  if (isInNet(h, \"10.0.0.0\", \"255.0.0.0\") || isInNet(h, \"172.16.0.0\", \"255.240.0.0\") || isInNet(h, \"192.168.0.0\", \"255.255.0.0\") || isInNet(h, \"169.254.0.0\", \"255.255.0.0\")) {\n    return \"DIRECT\";\n  }\n",
        );

        if enabled && socks_port > 0 && http_port > 0 && !domains.is_empty() {
            let socks_ep = format_host_port(&bind_addr, socks_port);
            let http_ep = format_host_port(&bind_addr, http_port);
            let proxy_chain = format!("SOCKS5 {socks_ep}; PROXY {http_ep}; DIRECT");
            for dom in &domains {
                let base = dom.strip_prefix("*.").unwrap_or(dom);
                script.push_str(&format!(
                    "  if (h === \"{base}\" || shExpMatch(h, \"*.{base}\") || dnsDomainIs(h, \".{base}\")) {{\n    return \"{proxy_chain}\";\n  }}\n"
                ));
            }
        }

        script.push_str("  return \"DIRECT\";\n}\n");
        script
    }

    pub async fn apply_update(&self, req: &SplitProxyUpdateRequest) -> Result<SplitProxyStatus, String> {
        let _op_guard = self.update_lock.lock().await;

        // 1. Validate request before stopping any listeners or mutating state
        let (
            prev_enabled,
            prev_bind,
            prev_socks,
            prev_http,
            prev_dns,
            prev_domains,
            prev_upstream,
            live_socks,
            live_http,
            live_dns,
        ) = {
            let st = self
                .state
                .lock()
                .map_err(|_| "SplitProxy state lock poisoned".to_string())?;
            (
                st.enabled,
                st.bind_addr.clone(),
                st.socks5_port,
                st.http_port,
                st.split_dns_port,
                st.domains.clone(),
                st.upstream_dns,
                st.socks_task.as_ref().is_some_and(|t| !t.handle.is_finished()),
                st.http_task.as_ref().is_some_and(|t| !t.handle.is_finished()),
                st.dns_task.as_ref().is_some_and(|t| !t.handle.is_finished()),
            )
        };

        let next_bind = match req.bind_addr.as_deref() {
            Some(b) => validate_bind_addr(b)?,
            None => prev_bind.clone(),
        };

        // Reconcile port validation: `socks5_port: Some(0)` alone without `http_port: Some(0)` is rejected (400),
        // while `(Some(0), Some(0))` or `(None, None)` allocates ephemeral loopback ports.
        match (req.socks5_port, req.http_port) {
            (Some(0), None) | (None, Some(0)) => {
                return Err(
                    "Port 0 cannot be specified for only one proxy listener; specify both socks5_port=0 and http_port=0 or omit both for ephemeral allocation"
                        .to_string(),
                );
            }
            (Some(0), Some(p)) | (Some(p), Some(0)) if p != 0 => {
                return Err("Cannot mix explicit port 0 with non-zero port".to_string());
            }
            (Some(a), Some(b)) if a != 0 && a == b => {
                return Err("socks5_port and http_port must be distinct".to_string());
            }
            _ => {}
        }

        let incoming_domains = req.domains.as_ref().or(req.bypass_domains.as_ref());
        let next_domains: Vec<String> = if let Some(list) = incoming_domains {
            let mut clean = Vec::with_capacity(list.len());
            for item in list {
                let norm = validate_domain_pattern(item)?;
                if !clean.contains(&norm) {
                    clean.push(norm);
                }
            }
            clean
        } else {
            prev_domains
        };

        let next_upstream = if let Some(ref u) = req.upstream_dns {
            let addr = u
                .trim()
                .parse::<SocketAddr>()
                .map_err(|_| format!("Invalid upstream_dns SocketAddr '{u}'"))?;
            if addr.port() == 0 {
                return Err("upstream_dns port cannot be 0".to_string());
            }
            if is_forbidden_ssrf_ip(addr.ip()) {
                return Err(format!(
                    "upstream_dns '{}' rejected: forbidden SSRF/private/loopback IP",
                    addr.ip()
                ));
            }
            addr
        } else {
            prev_upstream
        };

        let target_enabled = req.enabled.unwrap_or(prev_enabled);
        if !target_enabled {
            let (old_s, old_h, old_d, status_out) = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| "SplitProxy state lock poisoned".to_string())?;
                let old_s = st.socks_task.take();
                let old_h = st.http_task.take();
                let old_d = st.dns_task.take();
                st.enabled = false;
                st.bind_addr = next_bind;
                st.socks5_port = 0;
                st.http_port = 0;
                st.split_dns_port = 0;
                st.domains = next_domains.clone();
                st.upstream_dns = next_upstream;
                (old_s, old_h, old_d, self.build_status(&st))
            };
            if let Some(s) = old_s {
                s.stop_and_wait().await;
            }
            if let Some(h) = old_h {
                h.stop_and_wait().await;
            }
            if let Some(d) = old_d {
                d.stop_and_wait().await;
            }
            if let Ok(mut dom_guard) = self.allowed_domains.write() {
                *dom_guard = next_domains;
            }
            if let Ok(mut up_guard) = self.upstream_dns_shared.write() {
                *up_guard = next_upstream;
            }
            return Ok(status_out);
        }

        let bind_ip: IpAddr = next_bind
            .parse()
            .map_err(|e| format!("Invalid bind IP '{next_bind}': {e}"))?;
        let req_socks = req.socks5_port.unwrap_or(if prev_enabled { prev_socks } else { 0 });
        let req_http = req.http_port.unwrap_or(if prev_enabled { prev_http } else { 0 });
        let req_dns = req
            .split_dns_port
            .unwrap_or(if prev_enabled { prev_dns } else { 0 });

        if req_socks != 0 && req_socks == req_http {
            return Err("socks5_port and http_port must be distinct".to_string());
        }

        let same_bind = prev_enabled && next_bind == prev_bind;
        let mut reuse_socks = same_bind && live_socks && req_socks != 0 && req_socks == prev_socks;
        let mut reuse_http = same_bind && live_http && req_http != 0 && req_http == prev_http;
        let mut reuse_dns = same_bind && live_dns && req_dns != 0 && req_dns == prev_dns;

        let port_swap_collision = same_bind
            && ((!reuse_socks && req_socks != 0 && (req_socks == prev_http || req_socks == prev_dns))
                || (!reuse_http && req_http != 0 && (req_http == prev_socks || req_http == prev_dns))
                || (!reuse_dns && req_dns != 0 && (req_dns == prev_socks || req_dns == prev_http)));

        // If a port swap collides with another running listener on the same bind_addr,
        // stop the old listeners cleanly first and roll back to `enabled = false` if binding fails.
        if port_swap_collision {
            let (old_s, old_h, old_d) = {
                let mut st = self
                    .state
                    .lock()
                    .map_err(|_| "SplitProxy state lock poisoned".to_string())?;
                st.enabled = false;
                st.socks5_port = 0;
                st.http_port = 0;
                st.split_dns_port = 0;
                (
                    st.socks_task.take(),
                    st.http_task.take(),
                    st.dns_task.take(),
                )
            };
            if let Some(s) = old_s {
                s.stop_and_wait().await;
            }
            if let Some(h) = old_h {
                h.stop_and_wait().await;
            }
            if let Some(d) = old_d {
                d.stop_and_wait().await;
            }
            reuse_socks = false;
            reuse_http = false;
            reuse_dns = false;
        }

        // 2. Bind new candidate sockets BEFORE tearing down non-colliding live listeners or mutating state
        let new_socks_listener = if !reuse_socks {
            Some(
                TcpListener::bind(SocketAddr::new(bind_ip, req_socks))
                    .await
                    .map_err(|e| {
                        format!("Failed to bind SOCKS5 listener on {next_bind}:{req_socks}: {e}")
                    })?,
            )
        } else {
            None
        };
        let new_http_listener = if !reuse_http {
            Some(
                TcpListener::bind(SocketAddr::new(bind_ip, req_http))
                    .await
                    .map_err(|e| {
                        format!("Failed to bind HTTP CONNECT listener on {next_bind}:{req_http}: {e}")
                    })?,
            )
        } else {
            None
        };
        let new_dns_socket = if !reuse_dns {
            Some(
                UdpSocket::bind(SocketAddr::new(bind_ip, req_dns))
                    .await
                    .map_err(|e| {
                        format!("Failed to bind Split-DNS UDP socket on {next_bind}:{req_dns}: {e}")
                    })?,
            )
        } else {
            None
        };

        let actual_socks_port = new_socks_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(prev_socks);
        let actual_http_port = new_http_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(prev_http);
        let actual_dns_port = new_dns_socket
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(prev_dns);

        // 3. Commit shared configuration and spawn newly bound tasks
        if let Ok(mut dom_guard) = self.allowed_domains.write() {
            *dom_guard = next_domains.clone();
        }
        if let Ok(mut up_guard) = self.upstream_dns_shared.write() {
            *up_guard = next_upstream;
        }

        let new_socks_slot = new_socks_listener.map(|listener| {
            let (tx, rx) = watch::channel(false);
            let handle = tokio::spawn(run_socks5_accept_loop(
                listener,
                Arc::clone(&self.allowed_domains),
                Arc::clone(&self.counters),
                rx,
            ));
            TaskSlot {
                shutdown_tx: tx,
                handle,
            }
        });
        let new_http_slot = new_http_listener.map(|listener| {
            let (tx, rx) = watch::channel(false);
            let handle = tokio::spawn(run_http_connect_accept_loop(
                listener,
                Arc::clone(&self.allowed_domains),
                Arc::clone(&self.counters),
                rx,
            ));
            TaskSlot {
                shutdown_tx: tx,
                handle,
            }
        });
        let new_dns_slot = new_dns_socket.map(|socket| {
            let (tx, rx) = watch::channel(false);
            let handle = tokio::spawn(run_split_dns_loop(
                Arc::new(socket),
                Arc::clone(&self.upstream_dns_shared),
                Arc::clone(&self.allowed_domains),
                Arc::clone(&self.counters),
                rx,
            ));
            TaskSlot {
                shutdown_tx: tx,
                handle,
            }
        });

        let (old_s, old_h, old_d, status_out) = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| "SplitProxy state lock poisoned".to_string())?;
            let old_s = if let Some(slot) = new_socks_slot {
                st.socks_task.replace(slot)
            } else {
                None
            };
            let old_h = if let Some(slot) = new_http_slot {
                st.http_task.replace(slot)
            } else {
                None
            };
            let old_d = if let Some(slot) = new_dns_slot {
                st.dns_task.replace(slot)
            } else {
                None
            };
            st.enabled = true;
            st.bind_addr = next_bind;
            st.socks5_port = actual_socks_port;
            st.http_port = actual_http_port;
            st.split_dns_port = actual_dns_port;
            st.domains = next_domains;
            st.upstream_dns = next_upstream;
            (old_s, old_h, old_d, self.build_status(&st))
        };

        if let Some(s) = old_s {
            s.stop_and_wait().await;
        }
        if let Some(h) = old_h {
            h.stop_and_wait().await;
        }
        if let Some(d) = old_d {
            d.stop_and_wait().await;
        }

        Ok(status_out)
    }

    pub fn shutdown(&self) {
        let (old_s, old_h, old_d) = if let Ok(mut st) = self.state.lock() {
            st.enabled = false;
            st.socks5_port = 0;
            st.http_port = 0;
            st.split_dns_port = 0;
            (
                st.socks_task.take(),
                st.http_task.take(),
                st.dns_task.take(),
            )
        } else {
            (None, None, None)
        };
        if let Some(s) = old_s {
            s.stop_nowait();
        }
        if let Some(h) = old_h {
            h.stop_nowait();
        }
        if let Some(d) = old_d {
            d.stop_nowait();
        }
    }
}

// ============================================================================
// SOCKS5 (RFC 1928) Server Loop
// ============================================================================

async fn run_socks5_accept_loop(
    listener: TcpListener,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    counters: Arc<ProxyCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let doms = Arc::clone(&allowed_domains);
                        let cnt = Arc::clone(&counters);
                        tokio::spawn(async move {
                            handle_socks5_client(stream, doms, cnt).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    counters: Arc<ProxyCounters>,
) {
    counters.total_connections.fetch_add(1, Ordering::Relaxed);
    counters.active_connections.fetch_add(1, Ordering::Relaxed);

    let res = handle_socks5_inner(&mut client, &allowed_domains, &counters).await;
    if res.is_err() {
        let _ = client.shutdown().await;
    }

    counters.active_connections.fetch_sub(1, Ordering::Relaxed);
}

async fn handle_socks5_inner(
    client: &mut TcpStream,
    allowed_domains: &RwLock<Vec<String>>,
    counters: &ProxyCounters,
) -> Result<(), ()> {
    // 1. Greeting: [VER, NMETHODS]
    let mut hdr = [0u8; 2];
    tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut hdr))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if hdr[0] != 0x05 || hdr[1] == 0 {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(());
    }
    client.write_all(&[0x05, 0x00]).await.map_err(|_| ())?;
    client.flush().await.map_err(|_| ())?;

    // 2. Request: [VER, CMD, RSV, ATYP]
    let mut req = [0u8; 4];
    match tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut req)).await {
        Ok(Ok(_)) => {}
        _ => return Ok(()), // client closed cleanly after greeting (e.g., greeting-only probe)
    }
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = send_socks5_reply(client, 0x07).await; // Command not supported
        return Err(());
    }

    let target_addrs: Vec<SocketAddr> = match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut b))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let ip = IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            let port = u16::from_be_bytes([b[4], b[5]]);
            if port == 0 || is_forbidden_ssrf_ip(ip) {
                counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            let ip_str = ip.to_string();
            let allowed = allowed_domains
                .read()
                .map(|g| is_domain_bypass_allowed(&ip_str, &g))
                .unwrap_or(false);
            if !allowed {
                counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            vec![SocketAddr::new(ip, port)]
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut len_b))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            let mut buf = vec![0u8; dlen + 2];
            tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let host = String::from_utf8_lossy(&buf[..dlen]).to_string();
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            if port == 0 {
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                if is_forbidden_ssrf_ip(ip) {
                    counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
                    let _ = send_socks5_reply(client, 0x02).await;
                    return Err(());
                }
                let ip_str = ip.to_string();
                let allowed = allowed_domains
                    .read()
                    .map(|g| is_domain_bypass_allowed(&ip_str, &g))
                    .unwrap_or(false);
                if !allowed {
                    counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
                    let _ = send_socks5_reply(client, 0x02).await;
                    return Err(());
                }
                vec![SocketAddr::new(ip, port)]
            } else {
                let allowed = allowed_domains
                    .read()
                    .map(|g| is_domain_bypass_allowed(&host, &g))
                    .unwrap_or(false);
                if !allowed {
                    counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
                    let _ = send_socks5_reply(client, 0x02).await;
                    return Err(());
                }
                let resolved = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|_| ())?;
                let mut safe = Vec::new();
                for addr in resolved {
                    if is_forbidden_ssrf_ip(addr.ip()) {
                        counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
                        let _ = send_socks5_reply(client, 0x02).await;
                        return Err(());
                    }
                    safe.push(addr);
                }
                if safe.is_empty() {
                    let _ = send_socks5_reply(client, 0x04).await;
                    return Err(());
                }
                safe
            }
        }
        0x04 => {
            let mut b = [0u8; 18];
            tokio::time::timeout(CONNECT_TIMEOUT, client.read_exact(&mut b))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(oct));
            let port = u16::from_be_bytes([b[16], b[17]]);
            if port == 0 || is_forbidden_ssrf_ip(ip) {
                counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            let ip_str = ip.to_string();
            let allowed = allowed_domains
                .read()
                .map(|g| is_domain_bypass_allowed(&ip_str, &g))
                .unwrap_or(false);
            if !allowed {
                counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
                let _ = send_socks5_reply(client, 0x02).await;
                return Err(());
            }
            vec![SocketAddr::new(ip, port)]
        }
        _ => {
            let _ = send_socks5_reply(client, 0x08).await; // Address type not supported
            return Err(());
        }
    };

    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target_addrs[..])).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = send_socks5_reply(client, 0x05).await;
            return Err(());
        }
    };

    send_socks5_reply(client, 0x00).await?;
    if let Ok((a, b)) = tokio::io::copy_bidirectional(client, &mut upstream).await {
        counters.bytes_proxied.fetch_add(a + b, Ordering::Relaxed);
    }
    Ok(())
}

async fn send_socks5_reply(client: &mut TcpStream, rep: u8) -> Result<(), ()> {
    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    client.write_all(&reply).await.map_err(|_| ())?;
    client.flush().await.map_err(|_| ())?;
    Ok(())
}

// ============================================================================
// HTTP CONNECT Server Loop
// ============================================================================

async fn run_http_connect_accept_loop(
    listener: TcpListener,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    counters: Arc<ProxyCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let doms = Arc::clone(&allowed_domains);
                        let cnt = Arc::clone(&counters);
                        tokio::spawn(async move {
                            handle_http_connect_client(stream, doms, cnt).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_http_connect_client(
    mut client: TcpStream,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    counters: Arc<ProxyCounters>,
) {
    counters.total_connections.fetch_add(1, Ordering::Relaxed);
    counters.active_connections.fetch_add(1, Ordering::Relaxed);

    let _ = handle_http_connect_inner(&mut client, &allowed_domains, &counters).await;

    counters.active_connections.fetch_sub(1, Ordering::Relaxed);
}

async fn handle_http_connect_inner(
    client: &mut TcpStream,
    allowed_domains: &RwLock<Vec<String>>,
    counters: &ProxyCounters,
) -> Result<(), ()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
        let n = tokio::time::timeout(CONNECT_TIMEOUT, client.read(&mut tmp))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let req_str = String::from_utf8_lossy(&buf);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await;
        return Err(());
    }

    let Ok((host, port)) = parse_authority(target) else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(());
    };

    let target_addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        if is_forbidden_ssrf_ip(ip) {
            counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
        let ip_str = ip.to_string();
        let allowed = allowed_domains
            .read()
            .map(|g| is_domain_bypass_allowed(&ip_str, &g))
            .unwrap_or(false);
        if !allowed {
            counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let allowed = allowed_domains
            .read()
            .map(|g| is_domain_bypass_allowed(&host, &g))
            .unwrap_or(false);
        if !allowed {
            counters.allowlist_blocked_count.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
        let Ok(resolved) = tokio::net::lookup_host((host.as_str(), port)).await else {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        };
        let mut safe = Vec::new();
        for addr in resolved {
            if is_forbidden_ssrf_ip(addr.ip()) {
                counters.ssrf_blocked_count.fetch_add(1, Ordering::Relaxed);
                let _ = client
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(());
            }
            safe.push(addr);
        }
        if safe.is_empty() {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
        safe
    };

    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target_addrs[..])).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Err(());
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|_| ())?;
    client.flush().await.map_err(|_| ())?;

    if let Ok((a, b)) = tokio::io::copy_bidirectional(client, &mut upstream).await {
        counters.bytes_proxied.fetch_add(a + b, Ordering::Relaxed);
    }
    Ok(())
}

// ============================================================================
// Split-DNS UDP Resolver (RFC 1035)
// ============================================================================

pub fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut idx = 12usize;
    let mut labels = Vec::new();
    while idx < pkt.len() {
        let len = pkt[idx] as usize;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || idx + 1 + len > pkt.len() {
            return None;
        }
        let lbl = String::from_utf8_lossy(&pkt[idx + 1..idx + 1 + len]).to_string();
        labels.push(lbl);
        idx += 1 + len;
    }
    if labels.is_empty() || idx >= pkt.len() || pkt[idx] != 0 || idx + 5 > pkt.len() {
        None
    } else {
        Some(labels.join("."))
    }
}

pub fn build_dns_refused_response(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        resp[2] = (resp[2] & 0x01) | 0x80; // QR = 1, keep RD
        resp[3] = 0x85; // RA = 1, RCODE = 5 (REFUSED)
        resp[6] = 0;
        resp[7] = 0;
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
    }
    resp
}

async fn run_split_dns_loop(
    socket: Arc<UdpSocket>,
    upstream_dns: Arc<RwLock<SocketAddr>>,
    allowed_domains: Arc<RwLock<Vec<String>>>,
    counters: Arc<ProxyCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 1500];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else {
                    break;
                };
                let query = buf[..n].to_vec();
                let sock = Arc::clone(&socket);
                let doms = Arc::clone(&allowed_domains);
                let up_addr = upstream_dns
                    .read()
                    .map(|g| *g)
                    .unwrap_or_else(|_| DEFAULT_UPSTREAM_DNS.parse().expect("valid default dns"));
                let cnt = Arc::clone(&counters);
                tokio::spawn(async move {
                    let allowed = parse_dns_qname(&query)
                        .map(|q| doms.read().map(|g| is_domain_bypass_allowed(&q, &g)).unwrap_or(false))
                        .unwrap_or(false);
                    if !allowed {
                        cnt.dns_queries_refused.fetch_add(1, Ordering::Relaxed);
                        let refused = build_dns_refused_response(&query);
                        let _ = sock.send_to(&refused, peer).await;
                        return;
                    }
                    let bind_target = if up_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                    if let Ok(up) = UdpSocket::bind(bind_target).await {
                        if up.send_to(&query, up_addr).await.is_ok() {
                            let mut rbuf = [0u8; 1500];
                            if let Ok(Ok((rn, _))) = tokio::time::timeout(DNS_TIMEOUT, up.recv_from(&mut rbuf)).await {
                                cnt.dns_queries_resolved.fetch_add(1, Ordering::Relaxed);
                                let _ = sock.send_to(&rbuf[..rn], peer).await;
                                return;
                            }
                        }
                    }
                    let refused = build_dns_refused_response(&query);
                    let _ = sock.send_to(&refused, peer).await;
                });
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

    #[test]
    fn ssrf_and_domain_allowlist_validation() {
        assert!(is_forbidden_ssrf_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("10.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("192.168.1.1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("fc00::1".parse().unwrap()));
        assert!(is_forbidden_ssrf_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ssrf_ip("93.184.216.34".parse().unwrap()));

        assert!(validate_bind_addr("127.0.0.1").is_ok());
        assert!(validate_bind_addr("::1").is_ok());
        assert!(validate_bind_addr("0.0.0.0").is_err());
        assert!(validate_bind_addr("not-an-ip").is_err());

        assert!(validate_domain_pattern("streaming.example.com").is_ok());
        assert!(validate_domain_pattern("*.video.example.org").is_ok());
        assert!(validate_domain_pattern("").is_err());
        assert!(validate_domain_pattern("http://invalid/path").is_err());
        assert!(validate_domain_pattern("localhost").is_err());
        assert!(validate_domain_pattern("169.254.169.254").is_err());
        assert!(validate_domain_pattern("127.0.0.1").is_err());
        assert!(validate_domain_pattern("*.127.0.0.1").is_err());
        assert!(validate_domain_pattern("::1").is_err());

        let allowed = vec!["streaming.example.com".to_string(), "*.video.example.org".to_string()];
        assert!(is_domain_bypass_allowed("streaming.example.com", &allowed));
        assert!(is_domain_bypass_allowed("cdn.video.example.org", &allowed));
        assert!(!is_domain_bypass_allowed("evil.com", &allowed));
        assert!(!is_domain_bypass_allowed("localhost", &allowed));
    }

    #[tokio::test]
    async fn split_proxy_lifecycle_pac_socks5_http_and_split_dns() {
        let mgr = SplitProxyManager::new();

        // Port 0 alone rejected
        assert!(mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                ..Default::default()
            })
            .await
            .is_err());

        // Ephemeral (0, 0) accepted
        let st = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                http_port: Some(0),
                domains: Some(vec!["streaming.example.com".to_string()]),
                ..Default::default()
            })
            .await
            .expect("ephemeral bind succeeds");

        assert!(st.enabled);
        assert!(st.socks5_port > 0 && st.http_port > 0 && st.split_dns_port > 0);
        let pac = mgr.generate_pac_js();
        assert!(pac.contains("FindProxyForURL"));
        assert!(pac.contains("streaming.example.com"));
        assert!(pac.contains("SOCKS5 127.0.0.1:"));

        // Live SOCKS5 greeting + SSRF rejection
        let mut socks = TcpStream::connect(&st.socks5_addr).await.unwrap();
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet_rep = [0u8; 2];
        socks.read_exact(&mut greet_rep).await.unwrap();
        assert_eq!(greet_rep, [0x05, 0x00]);
        socks
            .write_all(&[0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80])
            .await
            .unwrap();
        let mut conn_rep = [0u8; 10];
        socks.read_exact(&mut conn_rep).await.unwrap();
        assert_ne!(conn_rep[1], 0x00);

        // Live HTTP CONNECT SSRF rejection -> 403
        let mut http = TcpStream::connect(&st.http_addr).await.unwrap();
        http.write_all(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
            .await
            .unwrap();
        let mut hbuf = [0u8; 128];
        let hn = http.read(&mut hbuf).await.unwrap();
        let htxt = String::from_utf8_lossy(&hbuf[..hn]);
        assert!(htxt.starts_with("HTTP/1.1 403"));

        // Split-DNS refuses non-bypassed domain
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.extend_from_slice(b"\x04evil\x03com\x00\x00\x01\x00\x01");
        cli_udp.send_to(&q, &st.split_dns_addr).await.unwrap();
        let mut rbuf = [0u8; 128];
        let (rn, _) = cli_udp.recv_from(&mut rbuf).await.unwrap();
        assert!(rn >= 12);
        assert_eq!(rbuf[3] & 0x0F, 5); // RCODE = REFUSED

        // Clean disable -> DIRECT fallback
        let off = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(false),
                ..Default::default()
            })
            .await
            .expect("disable ok");
        assert!(!off.enabled);
        assert!(mgr.generate_pac_js().contains("DIRECT"));
    }

    #[tokio::test]
    async fn apply_update_failed_rebind_preserves_live_listeners_and_rejects_ssrf_upstream_dns() {
        let mgr = SplitProxyManager::new();
        let st1 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                http_port: Some(0),
                domains: Some(vec!["streaming.example.com".to_string()]),
                ..Default::default()
            })
            .await
            .expect("initial bind succeeds");
        assert!(st1.enabled);

        // Hold a busy TCP port on 127.0.0.1
        let busy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = busy_listener.local_addr().unwrap().port();

        // Attempting to rebind onto busy_port must return Err while keeping old listeners & state alive
        let err = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(busy_port),
                http_port: Some(0),
                domains: Some(vec!["other.example.com".to_string()]),
                ..Default::default()
            })
            .await;
        // Mixed 0 + non-zero is caught earlier; test explicit distinct non-zero busy port + free port
        assert!(err.is_err());

        let free_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free_port = free_listener.local_addr().unwrap().port();
        drop(free_listener);

        let err2 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(busy_port),
                http_port: Some(free_port),
                domains: Some(vec!["other.example.com".to_string()]),
                ..Default::default()
            })
            .await;
        assert!(err2.is_err(), "busy port rebind must fail");

        let st_after = mgr.status();
        assert!(st_after.enabled);
        assert_eq!(st_after.socks5_port, st1.socks5_port);
        assert_eq!(st_after.http_port, st1.http_port);
        assert_eq!(st_after.domains, vec!["streaming.example.com".to_string()]);

        // Verify old SOCKS5 listener is STILL live (no ConnectionRefused)
        let mut socks = TcpStream::connect(&st_after.socks5_addr)
            .await
            .expect("old socks5 listener must remain alive after failed rebind");
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        socks.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);

        // Verify SSRF upstream_dns rejection (127.0.0.1 & 169.254.169.254)
        for bad_dns in ["127.0.0.1:53", "169.254.169.254:53", "10.0.0.1:53"] {
            let r = mgr
                .apply_update(&SplitProxyUpdateRequest {
                    upstream_dns: Some(bad_dns.to_string()),
                    ..Default::default()
                })
                .await;
            assert!(r.is_err(), "upstream_dns '{bad_dns}' must be rejected");
        }

        // Verify IPv6 ::1 bracketed formatting in PAC
        let st_v6 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                bind_addr: Some("::1".to_string()),
                socks5_port: Some(0),
                http_port: Some(0),
                split_dns_port: Some(0),
                ..Default::default()
            })
            .await
            .expect("ipv6 loopback bind ok");
        let pac_v6 = mgr.generate_pac_js();
        assert!(
            pac_v6.contains(&format!("SOCKS5 [::1]:{}", st_v6.socks5_port)),
            "PAC must bracket IPv6 bind_addr: {pac_v6}"
        );
        assert!(
            pac_v6.contains(&format!("PROXY [::1]:{}", st_v6.http_port)),
            "PAC must bracket IPv6 http_port: {pac_v6}"
        );

        drop(busy_listener);
        mgr.shutdown();
    }

    #[tokio::test]
    async fn apply_update_valid_port_swap_succeeds_and_serves_on_swapped_ports() {
        let mgr = SplitProxyManager::new();
        let st1 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                http_port: Some(0),
                domains: Some(vec!["streaming.example.com".to_string()]),
                ..Default::default()
            })
            .await
            .expect("initial ephemeral bind succeeds");
        assert!(st1.enabled);
        let orig_socks = st1.socks5_port;
        let orig_http = st1.http_port;
        assert_ne!(orig_socks, orig_http);

        // Swap SOCKS5 <-> HTTP ports directly
        let st2 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(orig_http),
                http_port: Some(orig_socks),
                ..Default::default()
            })
            .await
            .expect("valid port swap must succeed without WSAEADDRINUSE");
        assert!(st2.enabled);
        assert_eq!(st2.socks5_port, orig_http);
        assert_eq!(st2.http_port, orig_socks);

        // Verify live SOCKS5 listener serves on the swapped port
        let mut socks = TcpStream::connect(&st2.socks5_addr)
            .await
            .expect("connect to swapped SOCKS5 port");
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut s_rep = [0u8; 2];
        socks.read_exact(&mut s_rep).await.unwrap();
        assert_eq!(s_rep, [0x05, 0x00]);
        socks
            .write_all(&[0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80])
            .await
            .unwrap();
        let mut conn_rep = [0u8; 10];
        socks.read_exact(&mut conn_rep).await.unwrap();
        assert_ne!(conn_rep[1], 0x00);

        // Verify live HTTP CONNECT listener serves on the swapped port
        let mut http = TcpStream::connect(&st2.http_addr)
            .await
            .expect("connect to swapped HTTP CONNECT port");
        http.write_all(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
            .await
            .unwrap();
        let mut hbuf = [0u8; 128];
        let hn = http.read(&mut hbuf).await.unwrap();
        assert!(String::from_utf8_lossy(&hbuf[..hn]).starts_with("HTTP/1.1 403"));

        // Verify swapping back also succeeds cleanly
        let st3 = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(orig_socks),
                http_port: Some(orig_http),
                ..Default::default()
            })
            .await
            .expect("swap back must succeed");
        assert!(st3.enabled);
        assert_eq!(st3.socks5_port, orig_socks);
        assert_eq!(st3.http_port, orig_http);

        mgr.shutdown();
    }

    #[tokio::test]
    async fn t5_ipv6_transition_ssrf_and_qdcount2_dns_refused() {
        for forbidden in [
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::",
            "::127.0.0.1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
        ] {
            assert!(
                is_forbidden_ssrf_ip(forbidden.parse().unwrap()),
                "IPv6 transition/reserved address '{forbidden}' must be blocked as SSRF"
            );
        }
        assert!(!is_forbidden_ssrf_ip("2606:4700:4700::1111".parse().unwrap()));

        // qdcount=2 DNS query must return None from parse_dns_qname and REFUSED over UDP
        let mut qd2 = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        qd2.extend_from_slice(b"\x06stream\x07example\x03com\x00\x00\x01\x00\x01");
        qd2.extend_from_slice(b"\x06secret\x08internal\x04corp\x00\x00\x01\x00\x01");
        assert!(parse_dns_qname(&qd2).is_none(), "qdcount=2 must be rejected");

        let mgr = SplitProxyManager::new();
        let st = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                http_port: Some(0),
                split_dns_port: Some(0),
                domains: Some(vec!["stream.example.com".to_string()]),
                ..Default::default()
            })
            .await
            .expect("bind split-proxy");

        // HTTP CONNECT rejects raw external IP (allowlist) & NAT64 SSRF
        for target in ["93.184.216.34:443", "[64:ff9b::127.0.0.1]:443", "[2002:7f00:0001::]:443"] {
            let mut http = TcpStream::connect(&st.http_addr).await.unwrap();
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            http.write_all(req.as_bytes()).await.unwrap();
            let mut hbuf = [0u8; 128];
            let hn = http.read(&mut hbuf).await.unwrap();
            let htxt = String::from_utf8_lossy(&hbuf[..hn]);
            assert!(
                htxt.starts_with("HTTP/1.1 403"),
                "HTTP CONNECT '{target}' must be 403 Forbidden, got '{htxt}'"
            );
        }

        // SOCKS5 rejects raw external IP (REP=0x02) & NAT64 IPv6 (REP=0x02)
        let mut socks = TcpStream::connect(&st.socks5_addr).await.unwrap();
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        socks.read_exact(&mut g).await.unwrap();
        socks
            .write_all(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        socks.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x02, "SOCKS5 raw external IP must fail with REP=0x02");

        // Split-DNS refuses qdcount=2 over live UDP socket
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.send_to(&qd2, &st.split_dns_addr).await.unwrap();
        let mut rbuf = [0u8; 256];
        let (rn, _) = cli_udp.recv_from(&mut rbuf).await.unwrap();
        assert!(rn >= 12);
        assert_eq!(rbuf[3] & 0x0F, 5, "qdcount=2 DNS query must return REFUSED");
        assert!(mgr.status().dns_queries_refused >= 1);
        assert!(mgr.status().ssrf_blocked_count >= 2);
        assert!(mgr.status().allowlist_blocked_count >= 2);

        mgr.shutdown();
    }

    #[tokio::test]
    async fn t5_ipv4_translated_ssrf_and_hex_octal_domain_pattern_rejected() {
        for forbidden in [
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:10.0.0.1",
            "::ffff:0:7f00:1",
        ] {
            assert!(
                is_forbidden_ssrf_ip(forbidden.parse().unwrap()),
                "IPv4-translated address '{forbidden}' must be blocked as SSRF"
            );
        }

        for bad_pat in [
            "0x7f.0.0.1",
            "0177.0.0.1",
            "2130706433",
            "0x7f.1",
            "127.0x0.0.1",
            "*.0x7f.0.0.1",
        ] {
            assert!(
                validate_domain_pattern(bad_pat).is_err(),
                "numeric/hex/octal IPv4 literal '{bad_pat}' must be rejected as domain pattern"
            );
        }
        assert!(validate_domain_pattern("stream.example.com").is_ok());
        assert!(validate_domain_pattern("0x1.example.com").is_ok());

        let mgr = SplitProxyManager::new();
        let err = mgr
            .apply_update(&SplitProxyUpdateRequest {
                upstream_dns: Some("[::ffff:0:127.0.0.1]:53".to_string()),
                ..Default::default()
            })
            .await;
        assert!(
            err.is_err(),
            "upstream_dns '[::ffff:0:127.0.0.1]:53' must be rejected"
        );

        let st = mgr
            .apply_update(&SplitProxyUpdateRequest {
                enabled: Some(true),
                socks5_port: Some(0),
                http_port: Some(0),
                split_dns_port: Some(0),
                domains: Some(vec!["stream.example.com".to_string()]),
                ..Default::default()
            })
            .await
            .expect("bind split-proxy");

        // HTTP CONNECT blocks [::ffff:0:127.0.0.1]:443 with 403 Forbidden
        let mut http = TcpStream::connect(&st.http_addr).await.unwrap();
        let req = "CONNECT [::ffff:0:127.0.0.1]:443 HTTP/1.1\r\nHost: [::ffff:0:127.0.0.1]:443\r\n\r\n";
        http.write_all(req.as_bytes()).await.unwrap();
        let mut hbuf = [0u8; 128];
        let hn = http.read(&mut hbuf).await.unwrap();
        let htxt = String::from_utf8_lossy(&hbuf[..hn]);
        assert!(
            htxt.starts_with("HTTP/1.1 403"),
            "HTTP CONNECT [::ffff:0:127.0.0.1]:443 must return 403, got '{htxt}'"
        );

        // SOCKS5 blocks ::ffff:0:127.0.0.1 with REP=0x02
        let mut socks = TcpStream::connect(&st.socks5_addr).await.unwrap();
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        socks.read_exact(&mut g).await.unwrap();
        let v4_trans_loopback: [u8; 16] =
            [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 127, 0, 0, 1];
        let mut sreq = vec![0x05, 0x01, 0x00, 0x04];
        sreq.extend_from_slice(&v4_trans_loopback);
        sreq.extend_from_slice(&443u16.to_be_bytes());
        socks.write_all(&sreq).await.unwrap();
        let mut rep = [0u8; 10];
        socks.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x02, "SOCKS5 ::ffff:0:127.0.0.1 must reply REP=0x02");

        mgr.shutdown();
    }
}
