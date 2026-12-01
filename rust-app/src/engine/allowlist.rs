use crate::engine::types::{utc_now_iso, AllowlistConfig, AllowlistEntry, LiveDetection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Security guardrail: real high-confidence attack categories that MUST NEVER be
/// silently suppressed by domain, process, or IP allowlist rules.
const NEVER_SUPPRESS_CATEGORIES: &[&str] = &[
    "canary_trip",
    "sacl_canary_read",
    "sysmon_canary",
    "infostealer_vault_access",
    "credential_vault_access",
    "profile99_honey_vault",
    "malwarebazaar_hit",
    "yarax_match",
    "ja4_process_mismatch",
    "ja4_mismatch",
    "byovd_vulnerable_driver",
    "crypto_clipper_hijack",
    "cow_module_stomping",
    "hwbp_amsi_etw",
    "unbacked_veh_handler",
    "sleeping_beacon",
    "poolparty_injection",
    "etw_call_stack_spoof",
    "win32k_keylogger",
    "clickfix_lure",
];

/// File extensions that must not be misinterpreted as DNS domains when scanning
/// detection titles/summaries.
const NON_DOMAIN_FILE_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".sys", ".ocx", ".scr", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".py", ".pyc", ".pyw",
    ".rb", ".pl", ".sh", ".json", ".yaml", ".yml", ".toml", ".xml", ".ini", ".cfg", ".conf",
    ".txt", ".csv", ".log", ".md", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".db", ".sqlite", ".sqlite3", ".wal", ".shm", ".dat", ".bin", ".tmp", ".temp", ".bak", ".old",
    ".env", ".key", ".pem", ".crt", ".cer", ".pfx", ".p12", ".pub", ".zip", ".7z", ".rar", ".tar",
    ".gz", ".lnk", ".rs", ".ts", ".tsx", ".jsx", ".css", ".html", ".htm", ".map", ".lock",
];

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowlistInner {
    #[serde(default)]
    domains: Vec<AllowlistEntry>,
    #[serde(default)]
    processes: Vec<AllowlistEntry>,
    #[serde(default)]
    signers: Vec<AllowlistEntry>,
    #[serde(default)]
    ips: Vec<AllowlistEntry>,
    #[serde(default = "default_true")]
    toast_enabled: bool,
}

impl Default for AllowlistInner {
    fn default() -> Self {
        Self::seeded()
    }
}

impl AllowlistInner {
    fn seeded() -> Self {
        let now = utc_now_iso();
        let entry = |value: &str, note: &str| AllowlistEntry {
            value: value.to_string(),
            note: note.to_string(),
            added_at: now.clone(),
        };

        Self {
            domains: vec![
                entry(
                    "*.run.app",
                    "Google Cloud Run auto-generated service hosts",
                ),
                entry("*.ts.net", "Tailscale MagicDNS hosts"),
                entry("*.googleapis.com", "Google APIs and Cloud services"),
                entry("*.cloudfront.net", "Amazon CloudFront CDN"),
                entry("*.amazonaws.com", "Amazon Web Services endpoints"),
                entry("*.azureedge.net", "Microsoft Azure CDN"),
                entry("*.akamaized.net", "Akamai CDN"),
                entry("*.fastly.net", "Fastly CDN"),
                entry("*.gvt1.com", "Google software update and delivery CDN"),
                entry("*.microsoft.com", "Microsoft services and updates"),
                entry("*.youtube.com", "YouTube video streaming & playback APIs"),
                entry("*.googlevideo.com", "YouTube CDN video media chunks"),
                entry("*.ytimg.com", "YouTube thumbnails & static assets"),
                entry("*.ggpht.com", "YouTube channel imagery CDN"),
            ],
            processes: vec![
                entry(
                    "desktop-assistant.exe",
                    "Electron V8 JIT W^X suppression",
                ),
                entry(
                    "tracebox.exe",
                    "tracebox self-exclusion",
                ),
                entry(
                    "ffmpeg.exe",
                    "Local media transcoder/remuxer",
                ),
                entry(
                    "ffprobe.exe",
                    "Local media prober",
                ),
                entry(
                    "mpv.exe",
                    "Local media player",
                ),
            ],
            signers: vec![
                entry("Microsoft Corporation", "Verified Microsoft Authenticode signer"),
                entry("Google LLC", "Verified Google Authenticode signer"),
                entry("Brave Software, Inc.", "Verified Brave Browser signer"),
                entry("Mullvad VPN AB", "Verified Mullvad VPN signer"),
                entry(
                    "tracebox Local Code Signing",
                    "Local tracebox Authenticode signer",
                ),
            ],
            ips: vec![
                entry("127.0.0.1", "IPv4 loopback"),
                entry("::1", "IPv6 loopback"),
            ],
            toast_enabled: true,
        }
    }
}

pub struct AllowlistEngine {
    config_path: PathBuf,
    inner: RwLock<AllowlistInner>,
    suppressed_count: AtomicU64,
}

impl AllowlistEngine {
    /// Load allowlist configuration from `config_path`, or seed proven benign defaults
    /// and persist them if the file does not exist yet.
    pub fn new(config_path: PathBuf) -> Self {
        let (inner, should_persist) = if config_path.exists() {
            match std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<AllowlistInner>(&raw).ok())
            {
                Some(loaded) => (loaded, false),
                None => (AllowlistInner::seeded(), true),
            }
        } else {
            (AllowlistInner::seeded(), true)
        };

        let engine = Self {
            config_path,
            inner: RwLock::new(inner),
            suppressed_count: AtomicU64::new(0),
        };

        if should_persist {
            let _ = engine.persist_current();
        }

        engine
    }

    /// Return the full current allowlist configuration plus runtime suppression count.
    pub fn get_config(&self) -> AllowlistConfig {
        let suppressed_count = self.suppressed_count.load(Ordering::Relaxed);
        match self.inner.read() {
            Ok(guard) => AllowlistConfig {
                domains: guard.domains.clone(),
                processes: guard.processes.clone(),
                signers: guard.signers.clone(),
                ips: guard.ips.clone(),
                toast_enabled: guard.toast_enabled,
                suppressed_count,
            },
            Err(_) => AllowlistConfig {
                toast_enabled: true,
                suppressed_count,
                ..Default::default()
            },
        }
    }

    /// Add (or update note for) an allowlist entry of kind `domain`, `process`, `signer`, or `ip`.
    pub fn add_entry(
        &self,
        kind: &str,
        value: &str,
        note: &str,
    ) -> Result<AllowlistConfig, String> {
        let kind_norm = normalize_kind(kind)?;
        let cleaned = clean_value_for_kind(kind_norm, value)?;
        let note_clean = note.trim().to_string();
        let now = utc_now_iso();

        {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| "Allowlist RwLock poisoned".to_string())?;
            let list = select_list_mut(&mut guard, kind_norm);

            if let Some(existing) = list
                .iter_mut()
                .find(|e| normalized_key(kind_norm, &e.value) == normalized_key(kind_norm, &cleaned))
            {
                existing.value = cleaned;
                if !note_clean.is_empty() {
                    existing.note = note_clean;
                }
                existing.added_at = now;
            } else {
                list.push(AllowlistEntry {
                    value: cleaned,
                    note: note_clean,
                    added_at: now,
                });
            }
        }

        self.persist_current()?;
        Ok(self.get_config())
    }

    /// Remove an allowlist entry of kind `domain`, `process`, `signer`, or `ip`.
    pub fn remove_entry(&self, kind: &str, value: &str) -> Result<AllowlistConfig, String> {
        let kind_norm = normalize_kind(kind)?;
        let cleaned = clean_value_for_kind(kind_norm, value)?;
        let target_key = normalized_key(kind_norm, &cleaned);

        {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| "Allowlist RwLock poisoned".to_string())?;
            let list = select_list_mut(&mut guard, kind_norm);
            list.retain(|e| normalized_key(kind_norm, &e.value) != target_key);
        }

        self.persist_current()?;
        Ok(self.get_config())
    }

    /// Toggle Windows 11 native toast alerting and persist the change.
    pub fn set_toast_enabled(&self, enabled: bool) -> bool {
        if let Ok(mut guard) = self.inner.write() {
            guard.toast_enabled = enabled;
        }
        let _ = self.persist_current();
        enabled
    }

    /// Check whether Windows 11 native toast alerting is currently enabled.
    pub fn is_toast_enabled(&self) -> bool {
        self.inner
            .read()
            .map(|g| g.toast_enabled)
            .unwrap_or(true)
    }

    /// Case-insensitive glob/suffix domain match (`*.run.app` matches both
    /// `foo.us-central1.run.app` and `run.app`, never `evilrun.app`).
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        let dom = normalize_domain(domain);
        if dom.is_empty() {
            return false;
        }
        let Ok(guard) = self.inner.read() else {
            return false;
        };
        guard
            .domains
            .iter()
            .any(|entry| domain_pattern_matches(&entry.value, &dom))
    }

    /// Case-insensitive process match against process name, basename, or full exe path.
    pub fn is_process_allowed(&self, name: &str, exe: &str) -> bool {
        let name_l = name.trim().trim_matches('"').to_ascii_lowercase();
        let name_base = extract_basename_lower(name);
        let exe_l = exe
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        let exe_base = extract_basename_lower(exe);

        if name_l.is_empty() && exe_l.is_empty() {
            return false;
        }

        let Ok(guard) = self.inner.read() else {
            return false;
        };

        guard.processes.iter().any(|entry| {
            let pat = entry
                .value
                .trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if pat.contains('*') {
                (!name_l.is_empty() && wildcard_match(&pat, &name_l))
                    || (!name_base.is_empty() && wildcard_match(&pat, &name_base))
                    || (!exe_l.is_empty() && wildcard_match(&pat, &exe_l))
                    || (!exe_base.is_empty() && wildcard_match(&pat, &exe_base))
            } else if pat.contains('\\') {
                (!exe_l.is_empty() && (exe_l == pat || exe_l.ends_with(&format!("\\{pat}"))))
                    || (!name_l.is_empty() && name_l == pat)
            } else {
                (!name_l.is_empty() && name_l == pat)
                    || (!name_base.is_empty() && name_base == pat)
                    || (!exe_base.is_empty() && exe_base == pat)
            }
        })
    }

    /// Case-insensitive Authenticode signer match (supports exact, wildcard `*`, or X.509 DN substring).
    pub fn is_signer_allowed(&self, signer: &str) -> bool {
        let sig_l = signer.trim().to_ascii_lowercase();
        if sig_l.is_empty() {
            return false;
        }
        let Ok(guard) = self.inner.read() else {
            return false;
        };
        guard.signers.iter().any(|entry| {
            let pat = entry.value.trim().to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if pat.contains('*') {
                wildcard_match(&pat, &sig_l)
            } else {
                sig_l == pat || sig_l.contains(&pat)
            }
        })
    }

    /// Case-insensitive IP match with canonical `IpAddr` equality and optional `*` wildcard support.
    pub fn is_ip_allowed(&self, ip: &str) -> bool {
        let ip_clean = ip.trim().trim_matches(|c| c == '[' || c == ']');
        if ip_clean.is_empty() {
            return false;
        }
        let ip_l = ip_clean.to_ascii_lowercase();
        let parsed_ip = ip_clean.parse::<IpAddr>().ok();

        let Ok(guard) = self.inner.read() else {
            return false;
        };
        guard.ips.iter().any(|entry| {
            let pat = entry
                .value
                .trim()
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if pat.contains('*') {
                wildcard_match(&pat, &ip_l)
            } else if let (Some(a), Ok(b)) = (parsed_ip, pat.parse::<IpAddr>()) {
                a == b
            } else {
                ip_l == pat
            }
        })
    }

    /// Read-only check deciding whether a `LiveDetection` matches the allowlist without
    /// mutating `suppressed_count`. Used by polling/read loops (e.g., Mullvad threat guard).
    pub fn matches_detection_readonly(&self, det: &LiveDetection) -> bool {
        let cat_l = det.category.trim().to_ascii_lowercase();
        let typ_l = det.det_type.trim().to_ascii_lowercase();
        if NEVER_SUPPRESS_CATEGORIES.contains(&cat_l.as_str())
            || NEVER_SUPPRESS_CATEGORIES.contains(&typ_l.as_str())
        {
            return false;
        }

        // 1. Process allowlist check
        let proc_name = det.process_name.as_deref().unwrap_or("");
        let detail_exe = extract_detail_str(&det.details, &["exe", "image", "exe_path"]);
        let exe = det
            .file_path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .or(detail_exe.as_deref())
            .unwrap_or("");
        if (!proc_name.is_empty() || !exe.is_empty()) && self.is_process_allowed(proc_name, exe) {
            return true;
        }

        // 1b. Authenticode signer allowlist check
        if let Some(signer) = extract_detail_str(&det.details, &["signer", "publisher", "company"])
        {
            if self.is_signer_allowed(&signer) {
                return true;
            }
        }

        // 2. Remote / subject IP allowlist check
        let ip_candidates = [
            det.remote_ip.as_deref(),
            det.ip.as_deref(),
            if det.subject_type.eq_ignore_ascii_case("ip") {
                Some(det.subject_id.as_str())
            } else {
                None
            },
        ];
        for cand in ip_candidates.into_iter().flatten() {
            if self.is_ip_allowed(cand) {
                return true;
            }
        }
        if let Some(detail_ip) =
            extract_detail_str(&det.details, &["remote_ip", "ip", "destination_ip"])
        {
            if self.is_ip_allowed(&detail_ip) {
                return true;
            }
        }

        // 3. DNS domain check across structured fields, subject_id, details, title, and summary
        if self.is_domain_allowed(&det.subject_id) {
            return true;
        }

        let mut detail_domains = Vec::new();
        collect_detail_domains(&det.details, &mut detail_domains, 0);
        for dom in detail_domains {
            if self.is_domain_allowed(&dom) {
                return true;
            }
        }

        for text in [&det.subject_id, &det.title, &det.summary] {
            for candidate in extract_candidate_domains(text) {
                if self.is_domain_allowed(&candidate) {
                    return true;
                }
            }
        }

        false
    }

    /// Decide whether a `LiveDetection` should be suppressed by the allowlist.
    ///
    /// Security guardrail: NEVER suppresses `canary_trip`, `sacl_canary_read`,
    /// `infostealer_vault_access`, `malwarebazaar_hit`, or `yarax_match` so real attacks
    /// can never be silenced by a domain/process rule.
    /// Increments the atomic `suppressed_count` whenever a detection is suppressed.
    pub fn is_detection_suppressed(&self, det: &LiveDetection) -> bool {
        if self.matches_detection_readonly(det) {
            self.suppressed_count.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    fn persist_current(&self) -> Result<(), String> {
        let snapshot = self
            .inner
            .read()
            .map_err(|_| "Allowlist RwLock poisoned".to_string())?
            .clone();

        if let Some(parent) = self.config_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create allowlist directory: {e}"))?;
            }
        }

        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize allowlist config: {e}"))?;

        let tmp_path = self.config_path.with_extension("json.tmp");
        if std::fs::write(&tmp_path, json.as_bytes()).is_ok() {
            if std::fs::rename(&tmp_path, &self.config_path).is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&tmp_path);
        }

        std::fs::write(&self.config_path, json.as_bytes())
            .map_err(|e| format!("Failed to write allowlist config: {e}"))
    }
}

// ============================================================================
// Pure Matching & Extraction Helpers
// ============================================================================

fn normalize_kind(kind: &str) -> Result<&'static str, String> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "domain" | "domains" => Ok("domain"),
        "process" | "processes" => Ok("process"),
        "signer" | "signers" => Ok("signer"),
        "ip" | "ips" => Ok("ip"),
        other => Err(format!(
            "Unsupported allowlist kind '{other}'. Expected domain, process, signer, or ip."
        )),
    }
}

fn clean_value_for_kind(kind: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("Allowlist value cannot be empty.".to_string());
    }
    match kind {
        "domain" => {
            let cleaned = trimmed.trim_end_matches('.').to_ascii_lowercase();
            if cleaned.is_empty() {
                return Err("Allowlist domain value cannot be empty.".to_string());
            }
            Ok(cleaned)
        }
        "ip" => {
            let cleaned = trimmed.trim_matches(|c| c == '[' || c == ']').to_string();
            if cleaned.is_empty() {
                return Err("Allowlist IP value cannot be empty.".to_string());
            }
            if !cleaned.contains('*') && cleaned.parse::<IpAddr>().is_err() {
                return Err(format!("Invalid IP address or wildcard pattern: '{cleaned}'"));
            }
            Ok(cleaned)
        }
        _ => Ok(trimmed.to_string()),
    }
}

fn normalized_key(kind: &str, value: &str) -> String {
    match kind {
        "domain" => normalize_domain(value),
        "ip" => {
            let cleaned = value.trim().trim_matches(|c| c == '[' || c == ']');
            cleaned
                .parse::<IpAddr>()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|_| cleaned.to_ascii_lowercase())
        }
        _ => value.trim().to_ascii_lowercase(),
    }
}

fn select_list_mut<'a>(
    inner: &'a mut AllowlistInner,
    kind: &str,
) -> &'a mut Vec<AllowlistEntry> {
    match kind {
        "domain" => &mut inner.domains,
        "process" => &mut inner.processes,
        "signer" => &mut inner.signers,
        "ip" => &mut inner.ips,
        _ => &mut inner.domains,
    }
}

fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';'
        )
    });
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_only = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .split(':')
        .next()
        .unwrap_or(without_scheme);
    host_only.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn extract_basename_lower(path_or_name: &str) -> String {
    let trimmed = path_or_name.trim().trim_matches('"');
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    base.to_ascii_lowercase()
}

/// Match a domain pattern against a normalized lowercase domain.
/// `*.run.app` matches both `foo.us-central1.run.app` and `run.app`,
/// while rejecting `evilrun.app`.
fn domain_pattern_matches(raw_pattern: &str, domain_lower: &str) -> bool {
    let pat = raw_pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || domain_lower.is_empty() {
        return false;
    }

    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        if !suffix.contains('*') {
            return domain_lower == suffix || domain_lower.ends_with(&format!(".{suffix}"));
        }
        return wildcard_match(&pat, domain_lower) || wildcard_match(suffix, domain_lower);
    }

    if pat.contains('*') {
        wildcard_match(&pat, domain_lower)
    } else {
        domain_lower == pat
    }
}

/// Non-backtracking linear-time glob matcher supporting `*` (0 or more chars), case-insensitive
/// (expects pre-lowercased slices).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn extract_detail_str(details: &Value, keys: &[&str]) -> Option<String> {
    let obj = details.as_object()?;
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn collect_detail_domains(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 2 {
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };
    const DOMAIN_KEYS: &[&str] = &[
        "domain",
        "query_name",
        "sni",
        "hostname",
        "host",
        "fqdn",
        "entry",
    ];
    for (k, v) in obj {
        let kl = k.to_ascii_lowercase();
        if let Some(s) = v.as_str() {
            if DOMAIN_KEYS.contains(&kl.as_str()) {
                let norm = normalize_domain(s);
                if looks_like_domain(&norm) {
                    out.push(norm);
                }
            }
        } else if v.is_object() {
            collect_detail_domains(v, out, depth + 1);
        }
    }
}

fn looks_like_domain(candidate: &str) -> bool {
    if candidate.len() < 4 || candidate.len() > 253 || !candidate.contains('.') {
        return false;
    }
    if candidate.contains('\\') || candidate.contains('/') || candidate.contains(' ') {
        return false;
    }
    if candidate.parse::<IpAddr>().is_ok() {
        return false;
    }
    if NON_DOMAIN_FILE_EXTENSIONS
        .iter()
        .any(|ext| candidate.ends_with(ext))
    {
        return false;
    }
    let labels: Vec<&str> = candidate.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn extract_candidate_domains(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_tok in text.split_whitespace() {
        // Ignore Windows paths like C:\Users\Analyst\...
        if raw_tok.contains('\\') {
            continue;
        }
        let cleaned = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | ':' | '`'
            )
        });
        let norm = normalize_domain(cleaned);
        if looks_like_domain(&norm) {
            out.push(norm);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_config_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "tracebox_allowlist_test_{tag}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn wildcard_domain_matching_and_boundary_safety() {
        let path = temp_config_path("wildcard");
        let engine = AllowlistEngine::new(path.clone());

        assert!(engine.is_domain_allowed(
            "demo-cloud-service-123456789012.us-central1.run.app"
        ));
        assert!(engine.is_domain_allowed("RUN.APP"));
        assert!(engine.is_domain_allowed("my-node.tail12345.ts.net."));
        assert!(engine.is_domain_allowed("storage.googleapis.com"));
        assert!(!engine.is_domain_allowed("evilrun.app"));
        assert!(!engine.is_domain_allowed("c2-beacon.evil-domain.xyz"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn process_signer_and_ip_allowlist_matching() {
        let path = temp_config_path("proc_signer_ip");
        let engine = AllowlistEngine::new(path.clone());

        assert!(engine.is_process_allowed(
            "Desktop-Assistant.exe",
            r"C:\Users\Analyst\AppData\Local\Programs\DesktopAssistant\desktop-assistant.exe"
        ));
        assert!(engine.is_process_allowed("TRACEBOX.EXE", ""));
        assert!(!engine.is_process_allowed("stealer.exe", r"C:\Temp\stealer.exe"));

        assert!(engine.is_signer_allowed("Microsoft Corporation"));
        assert!(engine.is_signer_allowed("CN=Google LLC, O=Google LLC, C=US"));
        assert!(!engine.is_signer_allowed("Untrusted Self-Signed"));

        assert!(engine.is_ip_allowed("127.0.0.1"));
        assert!(engine.is_ip_allowed("::1"));
        assert!(engine.is_ip_allowed("0:0:0:0:0:0:0:1"));
        assert!(!engine.is_ip_allowed("185.220.101.1"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn json_persistence_roundtrip() {
        let path = temp_config_path("persist");
        {
            let engine = AllowlistEngine::new(path.clone());
            assert!(engine.is_toast_enabled());

            let cfg = engine
                .add_entry("domain", "*.example-corp.internal", "Internal build host")
                .expect("add domain should succeed");
            assert!(cfg
                .domains
                .iter()
                .any(|d| d.value == "*.example-corp.internal"));

            engine
                .add_entry("process", "custom-tool.exe", "Dev tool")
                .expect("add process should succeed");
            engine.set_toast_enabled(false);
            assert!(!engine.is_toast_enabled());
        }

        // Reload from disk and verify persistence
        let reloaded = AllowlistEngine::new(path.clone());
        assert!(!reloaded.is_toast_enabled());
        assert!(reloaded.is_domain_allowed("ci.example-corp.internal"));
        assert!(reloaded.is_process_allowed("custom-tool.exe", ""));

        reloaded
            .remove_entry("domain", "*.example-corp.internal")
            .expect("remove domain should succeed");
        assert!(!reloaded.is_domain_allowed("ci.example-corp.internal"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn suppression_and_critical_security_guardrail() {
        let path = temp_config_path("guardrail");
        let engine = AllowlistEngine::new(path.clone());

        // Benign Cloud Run DNS entropy detection SHOULD be suppressed
        let dns_det = LiveDetection {
            det_type: "dns_entropy".into(),
            category: "dns_entropy".into(),
            title: "High-Entropy DNS Cache: demo-cloud-service-123456789012".into(),
            summary: "High entropy label detected".into(),
            subject_id: "demo-cloud-service-123456789012.us-central1.run.app".into(),
            details: json!({
                "domain": "demo-cloud-service-123456789012.us-central1.run.app"
            }),
            ..Default::default()
        };
        assert!(engine.is_detection_suppressed(&dns_det));
        assert_eq!(engine.get_config().suppressed_count, 1);

        // Desktop-Assistant V8 JIT W^X memory alert SHOULD be suppressed by process allowlist
        let jit_det = LiveDetection {
            det_type: "memory_injection".into(),
            category: "memory_injection".into(),
            title: "Unbacked Non-JIT RWX Violation: Desktop-Assistant.exe (PID 999)".into(),
            process_name: Some("Desktop-Assistant.exe".into()),
            ..Default::default()
        };
        assert!(engine.is_detection_suppressed(&jit_det));
        assert_eq!(engine.get_config().suppressed_count, 2);

        // Security guardrail: NEVER suppress canary_trip, sacl_canary_read,
        // infostealer_vault_access, profile99_honey_vault, malwarebazaar_hit, or yarax_match even if
        // they mention an allowlisted domain, IP, or process!
        for protected_cat in [
            "canary_trip",
            "sacl_canary_read",
            "infostealer_vault_access",
            "profile99_honey_vault",
            "malwarebazaar_hit",
            "yarax_match",
        ] {
            let critical_det = LiveDetection {
                det_type: protected_cat.into(),
                category: protected_cat.into(),
                title: format!(
                    "CRITICAL {protected_cat} referencing foo.us-central1.run.app"
                ),
                summary: "Access touching foo.us-central1.run.app from 127.0.0.1".into(),
                subject_id: "foo.us-central1.run.app".into(),
                process_name: Some("desktop-assistant.exe".into()),
                remote_ip: Some("127.0.0.1".into()),
                details: json!({ "domain": "foo.us-central1.run.app" }),
                ..Default::default()
            };
            assert!(
                !engine.is_detection_suppressed(&critical_det),
                "category {protected_cat} must NEVER be suppressed"
            );
        }

        // Suppressed counter must not have incremented for protected categories
        assert_eq!(engine.get_config().suppressed_count, 2);

        let _ = std::fs::remove_file(&path);
    }
}
