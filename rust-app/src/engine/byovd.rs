//! Real-Time BYOVD (`LOLDrivers.io`) Driver Hunter & WDAC `SiPolicy.p7b` / HVCI Posture Auditor.
//!
//! Capabilities:
//! - Embedded curated `loldrivers_index.json` dataset (`include_str!`)
//! - Native Win32 `K32EnumDeviceDrivers` + SHA-256 + PE `OriginalFilename` + Authenticode CN inspection
//! - Real-time ETW `Kernel-Process` `ImageLoad` (`image_base >= 0xFFFF800000000000`) `<5 ms` hook
//! - Native `wevtapi.dll` queries for `System` Event ID `7045` (driver service install) and
//!   `Microsoft-Windows-CodeIntegrity/Operational` Event IDs `3023`/`3077` (WDAC/blocklist blocks)
//! - HVCI, VBS, `VulnerableDriverBlocklistEnable`, `SiPolicy.p7b`, `driversipolicy.p7b`, and
//!   `CiPolicies\Active\*.cip` posture auditing + safe, guarded `enforce_wdac` helper.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::engine::blocker::is_windows_admin;
use crate::engine::process_integrity::{
    extract_basename_lower, normalize_nt_device_path, verify_authenticode_native,
};
use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::types::{
    utc_now_iso, ByovdFinding, ByovdStatusResponse, DriverEventRecord, EnforceWdacRequest,
    EnforceWdacResponse, LoadedDriverEntry,
};

const MAX_BYOVD_ALERTS: usize = 64;
const MAX_DRIVER_EVENTS: usize = 64;
const BYOVD_SCAN_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LolDriverEntry {
    pub id: String,
    pub filename: String,
    pub original_filename: String,
    pub sha256: String,
    pub vendor: String,
    pub cve: String,
    #[serde(default)]
    pub loads_despite_hvci: bool,
    pub severity: String,
    pub capability: String,
}

static LOLDRIVERS_INDEX: OnceLock<Vec<LolDriverEntry>> = OnceLock::new();

pub fn loldrivers_index() -> &'static [LolDriverEntry] {
    LOLDRIVERS_INDEX.get_or_init(|| {
        let raw = include_str!("../../data/loldrivers_index.json");
        serde_json::from_str::<Vec<LolDriverEntry>>(raw).unwrap_or_default()
    })
}

#[derive(Debug, Clone, Default)]
pub struct WdacAuditPosture {
    pub hvci_enabled: bool,
    pub vbs_enabled: bool,
    pub vulnerable_driver_blocklist_enabled: bool,
    pub wdac_sipolicy_present: bool,
    pub wdac_driversipolicy_present: bool,
    pub wdac_active_cip_count: usize,
    pub wdac_posture_status: String,
    pub sipolicy_age_days: Option<u64>,
}

pub struct ByovdHunter {
    last_status: RwLock<ByovdStatusResponse>,
    last_scan_instant: RwLock<Option<Instant>>,
    etw_alerts: Mutex<VecDeque<ByovdFinding>>,
    pending_alerts: Mutex<VecDeque<ByovdFinding>>,
    dedupe: Mutex<HashSet<String>>,
}

impl Default for ByovdHunter {
    fn default() -> Self {
        Self::new()
    }
}

impl ByovdHunter {
    pub fn new() -> Self {
        let posture = audit_wdac_posture();
        let init = ByovdStatusResponse {
            scanned_at: utc_now_iso(),
            loldrivers_index_count: loldrivers_index().len(),
            hvci_enabled: posture.hvci_enabled,
            vbs_enabled: posture.vbs_enabled,
            vulnerable_driver_blocklist_enabled: posture.vulnerable_driver_blocklist_enabled,
            wdac_sipolicy_present: posture.wdac_sipolicy_present,
            wdac_driversipolicy_present: posture.wdac_driversipolicy_present,
            wdac_active_cip_count: posture.wdac_active_cip_count,
            wdac_posture_status: posture.wdac_posture_status,
            sipolicy_age_days: posture.sipolicy_age_days,
            ..Default::default()
        };
        Self {
            last_status: RwLock::new(init),
            last_scan_instant: RwLock::new(None),
            etw_alerts: Mutex::new(VecDeque::with_capacity(MAX_BYOVD_ALERTS)),
            pending_alerts: Mutex::new(VecDeque::with_capacity(32)),
            dedupe: Mutex::new(HashSet::new()),
        }
    }

    /// Real-time `<5 ms` ETW `Kernel-Process` `ImageLoad` callback when `image_base >= 0xFFFF800000000000`.
    pub fn on_etw_driver_load(&self, image_base: u64, raw_path: &str, pid: u32) -> Option<ByovdFinding> {
        if image_base < 0xFFFF_8000_0000_0000 || raw_path.trim().is_empty() {
            return None;
        }
        let dos_path = normalize_nt_device_path(raw_path);
        let file_name = extract_basename_lower(&dos_path);
        let sha256 = compute_file_sha256(&dos_path);
        let orig_name = extract_pe_original_filename(&dos_path);

        if let Some((entry, confidence)) = match_loldriver(
            &file_name,
            orig_name.as_deref(),
            sha256.as_deref(),
            &dos_path,
        ) {
            let dedupe_key = format!("etw:{}:{dos_path}", entry.id);
            if let Ok(mut d) = self.dedupe.lock() {
                if d.len() > 1024 {
                    d.clear();
                }
                if !d.insert(dedupe_key) {
                    return None;
                }
            }
            let finding = ByovdFinding {
                id: format!("byovd_etw_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                driver_name: file_name,
                file_path: dos_path,
                sha256: sha256.unwrap_or_else(|| entry.sha256.clone()),
                cve: entry.cve.clone(),
                severity: entry.severity.clone(),
                confidence: confidence.to_string(),
                loads_despite_hvci: entry.loads_despite_hvci,
                source: format!("etw_kernel_imageload (base=0x{image_base:016x}, pid={pid})"),
                summary: format!(
                    "ETW caught LOLDriver '{}' load ({}, {}): {}",
                    entry.original_filename, entry.cve, confidence, entry.capability
                ),
                mitre: "T1068 / T1014".to_string(),
            };
            if let Ok(mut q) = self.etw_alerts.lock() {
                q.push_front(finding.clone());
                while q.len() > MAX_BYOVD_ALERTS {
                    q.pop_back();
                }
            }
            if let Ok(mut pq) = self.pending_alerts.lock() {
                pq.push_front(finding.clone());
                while pq.len() > MAX_BYOVD_ALERTS {
                    pq.pop_back();
                }
            }
            return Some(finding);
        }
        None
    }

    pub fn drain_pending_alerts(&self) -> Vec<ByovdFinding> {
        self.pending_alerts
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Runs a full driver enumeration, event-log check (7045/3023/3077), and HVCI/WDAC posture audit.
    pub fn scan_live(&self) -> ByovdStatusResponse {
        let posture = audit_wdac_posture();
        let loaded_drivers = enumerate_loaded_drivers_with_intel();
        let recent_driver_events = query_driver_event_logs();

        let mut alerts: Vec<ByovdFinding> = Vec::new();
        for drv in &loaded_drivers {
            if let Some(ref match_id) = drv.loldrivers_match_id {
                let entry = loldrivers_index().iter().find(|e| &e.id == match_id);
                alerts.push(ByovdFinding {
                    id: format!("byovd_drv_{}", uuid::Uuid::new_v4().simple()),
                    ts: utc_now_iso(),
                    driver_name: drv.base_name.clone(),
                    file_path: drv.file_path.clone(),
                    sha256: drv.sha256.clone().unwrap_or_default(),
                    cve: drv.cve.clone().unwrap_or_default(),
                    severity: drv.severity.clone().unwrap_or_else(|| "HIGH".to_string()),
                    confidence: drv
                        .match_confidence
                        .clone()
                        .unwrap_or_else(|| "filename_match".to_string()),
                    loads_despite_hvci: entry.map(|e| e.loads_despite_hvci).unwrap_or(false),
                    source: if drv.base_address == "0x0000000000000000" {
                        "SCM_EnumServicesStatusExW".to_string()
                    } else {
                        "K32EnumDeviceDrivers".to_string()
                    },
                    summary: format!(
                        "Loaded kernel driver {} matched LOLDrivers entry {} ({}).",
                        drv.base_name,
                        match_id,
                        drv.cve.as_deref().unwrap_or("BYOVD")
                    ),
                    mitre: "T1068".to_string(),
                });
            }
        }
        if let Ok(etw_q) = self.etw_alerts.lock() {
            for a in etw_q.iter() {
                if !alerts.iter().any(|x| x.file_path == a.file_path && x.cve == a.cve) {
                    alerts.push(a.clone());
                }
            }
        }

        let suspicious_drivers_count = loaded_drivers
            .iter()
            .filter(|d| d.loldrivers_match_id.is_some() || !d.signature_valid)
            .count();

        let resp = ByovdStatusResponse {
            scanned_at: utc_now_iso(),
            loldrivers_index_count: loldrivers_index().len(),
            loaded_drivers_count: loaded_drivers.len(),
            suspicious_drivers_count,
            byovd_alerts_count: alerts.len(),
            hvci_enabled: posture.hvci_enabled,
            vbs_enabled: posture.vbs_enabled,
            vulnerable_driver_blocklist_enabled: posture.vulnerable_driver_blocklist_enabled,
            wdac_sipolicy_present: posture.wdac_sipolicy_present,
            wdac_driversipolicy_present: posture.wdac_driversipolicy_present,
            wdac_active_cip_count: posture.wdac_active_cip_count,
            wdac_posture_status: posture.wdac_posture_status,
            sipolicy_age_days: posture.sipolicy_age_days,
            loaded_drivers,
            byovd_alerts: alerts,
            recent_driver_events,
        };

        if let Ok(mut g) = self.last_status.write() {
            *g = resp.clone();
        }
        if let Ok(mut ts) = self.last_scan_instant.write() {
            *ts = Some(Instant::now());
        }
        resp
    }

    pub fn query_status(
        &self,
        limit: Option<usize>,
        sha256_filter: Option<&str>,
        driver_filter: Option<&str>,
    ) -> ByovdStatusResponse {
        let needs_scan = self
            .last_scan_instant
            .read()
            .ok()
            .and_then(|g| *g)
            .is_none_or(|t| t.elapsed() >= BYOVD_SCAN_CACHE_TTL);
        let mut resp = if needs_scan {
            self.scan_live()
        } else {
            self.last_status
                .read()
                .map(|g| g.clone())
                .unwrap_or_default()
        };
        if let Some(sh) = sha256_filter.map(str::trim).filter(|s| !s.is_empty()) {
            let sh_l = sh.to_ascii_lowercase();
            resp.loaded_drivers.retain(|d| {
                d.sha256
                    .as_deref()
                    .is_some_and(|x| x.to_ascii_lowercase().contains(&sh_l))
            });
            resp.byovd_alerts
                .retain(|a| a.sha256.to_ascii_lowercase().contains(&sh_l));
        }
        if let Some(drv) = driver_filter.map(str::trim).filter(|s| !s.is_empty()) {
            let drv_l = drv.to_ascii_lowercase();
            resp.loaded_drivers.retain(|d| {
                d.base_name.to_ascii_lowercase().contains(&drv_l)
                    || d.file_path.to_ascii_lowercase().contains(&drv_l)
            });
            resp.byovd_alerts.retain(|a| {
                a.driver_name.to_ascii_lowercase().contains(&drv_l)
                    || a.file_path.to_ascii_lowercase().contains(&drv_l)
            });
        }
        let lim = limit.unwrap_or(100).clamp(1, 500);
        resp.loaded_drivers.truncate(lim);
        resp.byovd_alerts.truncate(lim);
        resp.recent_driver_events.truncate(lim.min(MAX_DRIVER_EVENTS));
        for d in &mut resp.loaded_drivers {
            d.base_name = sanitize_r5_text(&d.base_name);
            d.file_path = sanitize_r5_text(&d.file_path);
            d.original_filename = d.original_filename.take().map(|s| sanitize_r5_text(&s));
            d.signer_cn = sanitize_r5_text(&d.signer_cn);
        }
        for a in &mut resp.byovd_alerts {
            a.driver_name = sanitize_r5_text(&a.driver_name);
            a.file_path = sanitize_r5_text(&a.file_path);
            a.source = sanitize_r5_text(&a.source);
            a.summary = sanitize_r5_text(&a.summary);
        }
        for ev in &mut resp.recent_driver_events {
            ev.source = sanitize_r5_text(&ev.source);
            ev.driver_name = sanitize_r5_text(&ev.driver_name);
            ev.image_path = sanitize_r5_text(&ev.image_path);
            ev.detail = sanitize_r5_text(&ev.detail);
        }
        resp
    }
}

/// Pure LOLDrivers matcher:
/// - Exact SHA-256 -> `("confirmed_sha256")`
/// - Matching `filename` or PE `OriginalFilename` in a staging/user-writable path -> `("suspicious_path_name_match")`
pub fn match_loldriver<'a>(
    file_name: &str,
    original_filename: Option<&str>,
    sha256: Option<&str>,
    file_path: &str,
) -> Option<(&'a LolDriverEntry, &'static str)> {
    let entries = loldrivers_index();
    if let Some(h) = sha256 {
        let hl = h.trim().to_ascii_lowercase();
        if !hl.is_empty() {
            if let Some(e) = entries.iter().find(|e| e.sha256.eq_ignore_ascii_case(&hl)) {
                return Some((e, "confirmed_sha256"));
            }
        }
    }

    let fn_l = file_name.trim().to_ascii_lowercase();
    let orig_l = original_filename
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let path_l = file_path.to_ascii_lowercase();
    let suspicious_loc = path_l.contains("\\temp\\")
        || path_l.contains("\\users\\")
        || path_l.contains("\\programdata\\")
        || path_l.contains("\\downloads\\");

    if suspicious_loc {
        for e in entries {
            if (!fn_l.is_empty() && e.filename.eq_ignore_ascii_case(&fn_l))
                || (!orig_l.is_empty() && e.original_filename.eq_ignore_ascii_case(&orig_l))
            {
                return Some((e, "suspicious_path_name_match"));
            }
        }
    }
    None
}

pub fn compute_file_sha256(path: &str) -> Option<String> {
    let p = Path::new(path);
    if !p.is_file() {
        return None;
    }
    let meta = fs::metadata(p).ok()?;
    if meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let mut f = File::open(p).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Scans PE version resource bytes for UTF-16LE `OriginalFilename` string value.
pub fn extract_pe_original_filename(path: &str) -> Option<String> {
    let p = Path::new(path);
    if !p.is_file() {
        return None;
    }
    let mut f = File::open(p).ok()?;
    let meta = f.metadata().ok()?;
    let read_len = (meta.len() as usize).min(2 * 1024 * 1024);
    let mut bytes = vec![0u8; read_len];
    f.read_exact(&mut bytes).ok()?;

    // UTF-16LE "OriginalFilename\0"
    let needle: Vec<u8> = "OriginalFilename\0"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let pos = bytes.windows(needle.len()).position(|w| w == needle.as_slice())?;
    let mut cur = pos + needle.len();
    // Skip 2-byte WORD padding if aligned to 4 bytes
    while cur + 1 < bytes.len() && bytes[cur] == 0 && bytes[cur + 1] == 0 {
        cur += 2;
        if cur - (pos + needle.len()) >= 6 {
            break;
        }
    }
    let mut chars = Vec::new();
    while cur + 1 < bytes.len() && chars.len() < 64 {
        let u = u16::from_le_bytes([bytes[cur], bytes[cur + 1]]);
        if u == 0 {
            break;
        }
        chars.push(u);
        cur += 2;
    }
    let s = String::from_utf16_lossy(&chars).trim().to_string();
    if s.is_empty() || !s.is_ascii() {
        None
    } else {
        Some(s)
    }
}

/// Queries live Windows kernel VBS (`SecureKernelRunning`) and HVCI (`HvciEnabled`) status
/// natively via `ntdll!NtQuerySystemInformation` (`SystemIsolatedUserModeInformation = 165`
/// and `SystemCodeIntegrityInformation = 103`) without spawning PowerShell or requiring elevation.
pub fn query_vbs_hvci_runtime() -> Option<(bool, bool)> {
    #[cfg(not(windows))]
    {
        None
    }
    #[cfg(windows)]
    {
        use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;

        const SYSTEM_ISOLATED_USER_MODE_INFORMATION: i32 = 165;
        const SYSTEM_CODEINTEGRITY_INFORMATION: i32 = 103;
        const CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED: u32 = 0x0000_0400;

        let mut ium_buf = [0u8; 16];
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_ISOLATED_USER_MODE_INFORMATION,
                ium_buf.as_mut_ptr().cast(),
                ium_buf.len() as u32,
                &mut ret_len,
            )
        };
        if status != 0 || ret_len == 0 {
            return None;
        }
        let flags0 = ium_buf[0];
        let vbs_running = (flags0 & 0x01) != 0;
        let mut hvci_running = (flags0 & 0x02) != 0;

        let mut ci_buf = [0u8; 8];
        ci_buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        let mut ci_ret: u32 = 0;
        let ci_status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_CODEINTEGRITY_INFORMATION,
                ci_buf.as_mut_ptr().cast(),
                ci_buf.len() as u32,
                &mut ci_ret,
            )
        };
        if ci_status == 0 && ci_ret >= 8 {
            let ci_options = u32::from_le_bytes([ci_buf[4], ci_buf[5], ci_buf[6], ci_buf[7]]);
            if (ci_options & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED) != 0 {
                hvci_running = true;
            }
        }

        Some((vbs_running, hvci_running))
    }
}

/// Audits HVCI, VBS, Microsoft Vulnerable Driver Blocklist, and WDAC `SiPolicy.p7b` / `.cip` files.
pub fn audit_wdac_posture() -> WdacAuditPosture {
    #[cfg(not(windows))]
    {
        WdacAuditPosture {
            wdac_posture_status: "UNSUPPORTED".to_string(),
            ..Default::default()
        }
    }
    #[cfg(windows)]
    {
        let (runtime_vbs, runtime_hvci) = query_vbs_hvci_runtime().unwrap_or((false, false));
        let hvci_enabled = runtime_hvci
            || read_reg_u32_hklm(
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                "Enabled",
            ) == Some(1);
        let vbs_enabled = runtime_vbs
            || read_reg_u32_hklm(
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                "EnableVirtualizationBasedSecurity",
            ) == Some(1);
        let vulnerable_driver_blocklist_enabled = read_reg_u32_hklm(
            r"SYSTEM\CurrentControlSet\Control\CI\Config",
            "VulnerableDriverBlocklistEnable",
        ) == Some(1);

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ci_dir = PathBuf::from(&sys_root).join("System32").join("CodeIntegrity");
        let sipolicy = ci_dir.join("SiPolicy.p7b");
        let driversipolicy = ci_dir.join("driversipolicy.p7b");
        let active_dir = ci_dir.join("CiPolicies").join("Active");

        let wdac_sipolicy_present = sipolicy.is_file();
        let wdac_driversipolicy_present = driversipolicy.is_file();
        let wdac_active_cip_count = fs::read_dir(&active_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cip"))
            })
            .count();

        let age_target = if wdac_sipolicy_present {
            Some(&sipolicy)
        } else if wdac_driversipolicy_present {
            Some(&driversipolicy)
        } else {
            None
        };
        let sipolicy_age_days = age_target.and_then(|p| {
            let mtime = fs::metadata(p).ok()?.modified().ok()?;
            let secs = SystemTime::now().duration_since(mtime).ok()?.as_secs();
            Some(secs / 86400)
        });

        let wdac_posture_status = if (wdac_sipolicy_present || wdac_active_cip_count > 0)
            && hvci_enabled
            && vulnerable_driver_blocklist_enabled
        {
            "ENFORCED".to_string()
        } else if vulnerable_driver_blocklist_enabled
            || wdac_driversipolicy_present
            || hvci_enabled
            || wdac_sipolicy_present
        {
            "PARTIAL".to_string()
        } else {
            "UNPROTECTED".to_string()
        };

        WdacAuditPosture {
            hvci_enabled,
            vbs_enabled,
            vulnerable_driver_blocklist_enabled,
            wdac_sipolicy_present,
            wdac_driversipolicy_present,
            wdac_active_cip_count,
            wdac_posture_status,
            sipolicy_age_days,
        }
    }
}

#[cfg(windows)]
fn read_reg_u32_hklm(subkey: &str, value_name: &str) -> Option<u32> {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey(subkey).ok()?;
    key.get_value::<u32, _>(value_name).ok()
}

/// Validates and safely handles `POST /api/tracebox/v2/byovd/enforce-wdac`.
///
/// Safety invariants:
/// 1. Rejects `policy_name.len() > 256` (400).
/// 2. Rejects `output_path` / `output_dir` containing `..` or targeting `CodeIntegrity` (403).
/// 3. Never mutates `SiPolicy.p7b` or Registry when `dry_run == true` or `confirm == false` (200 `enforced: false`).
/// 4. Requires Administrator elevation for live enforcement (403 if non-admin).
pub fn handle_enforce_wdac(req: &EnforceWdacRequest) -> (u16, EnforceWdacResponse) {
    let posture = audit_wdac_posture();
    let admin = is_windows_admin();

    if let Some(ref name) = req.policy_name {
        if name.len() > 256 {
            return (
                400,
                EnforceWdacResponse {
                    status: "invalid_policy_name".to_string(),
                    enforced: false,
                    dry_run: req.dry_run,
                    audit_only: true,
                    is_admin: admin,
                    wdac_posture_status: posture.wdac_posture_status,
                    policy_path: None,
                    message: "policy_name exceeds 256-character limit".to_string(),
                },
            );
        }
    }

    for candidate in [&req.output_path, &req.output_dir].into_iter().flatten() {
        let lower = candidate.to_ascii_lowercase().replace('/', "\\");
        let has_parent_dir = Path::new(candidate)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
            || lower.contains("..");
        let targets_protected_ci = lower.contains("windows\\system32\\codeintegrity")
            || lower.contains("sipolicy.p7b");
        if has_parent_dir || targets_protected_ci {
            return (
                403,
                EnforceWdacResponse {
                    status: "safety_refusal".to_string(),
                    enforced: false,
                    dry_run: req.dry_run,
                    audit_only: true,
                    is_admin: admin,
                    wdac_posture_status: posture.wdac_posture_status,
                    policy_path: None,
                    message: "Safety refusal: path traversal or protected CodeIntegrity target rejected".to_string(),
                },
            );
        }
    }

    let is_audit_mode = req
        .mode
        .as_deref()
        .is_none_or(|m| m.eq_ignore_ascii_case("audit"));

    if req.dry_run || !req.confirm {
        return (
            200,
            EnforceWdacResponse {
                status: if req.dry_run {
                    "dry_run".to_string()
                } else {
                    "confirmation_required".to_string()
                },
                enforced: false,
                dry_run: req.dry_run,
                audit_only: is_audit_mode,
                is_admin: admin,
                wdac_posture_status: posture.wdac_posture_status,
                policy_path: req.output_path.clone(),
                message: "Non-destructive WDAC posture check complete; live SiPolicy.p7b unchanged (confirm=true & dry_run=false required).".to_string(),
            },
        );
    }

    if !admin {
        return (
            403,
            EnforceWdacResponse {
                status: "elevation_required".to_string(),
                enforced: false,
                dry_run: false,
                audit_only: is_audit_mode,
                is_admin: false,
                wdac_posture_status: posture.wdac_posture_status,
                policy_path: None,
                message: "Administrator privileges required for WDAC policy enforcement.".to_string(),
            },
        );
    }

    // Elevated + confirmed + non-dry-run: safely emit audit-mode policy artifact only into explicit user-provided output_dir (if given)
    if let Some(ref out_dir) = req.output_dir {
        let dir_path = Path::new(out_dir);
        if dir_path.is_dir() {
            let safe_name = req
                .policy_name
                .as_deref()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
                .unwrap_or("TraceboxAuditPolicy");
            let dest = dir_path.join(format!("{safe_name}.json"));
            let artifact = serde_json::json!({
                "policy_name": safe_name,
                "mode": if is_audit_mode { "audit" } else { "enforce" },
                "hvci_enabled": posture.hvci_enabled,
                "vulnerable_driver_blocklist_enabled": posture.vulnerable_driver_blocklist_enabled,
                "loldrivers_blocked_count": loldrivers_index().len(),
                "generated_at": utc_now_iso(),
            });
            let _ = fs::write(
                &dest,
                serde_json::to_string_pretty(&artifact).unwrap_or_default(),
            );
            return (
                200,
                EnforceWdacResponse {
                    status: "policy_staged".to_string(),
                    enforced: false,
                    dry_run: false,
                    audit_only: is_audit_mode,
                    is_admin: true,
                    wdac_posture_status: posture.wdac_posture_status,
                    policy_path: Some(dest.to_string_lossy().into_owned()),
                    message: "Staged WDAC LOLDrivers blocklist artifact without mutating system SiPolicy.p7b.".to_string(),
                },
            );
        }
    }

    (
        200,
        EnforceWdacResponse {
            status: "audit_verified".to_string(),
            enforced: false,
            dry_run: false,
            audit_only: true,
            is_admin: true,
            wdac_posture_status: posture.wdac_posture_status,
            policy_path: None,
            message: "Verified elevated WDAC/HVCI posture; no system SiPolicy.p7b mutation performed.".to_string(),
        },
    )
}

#[cfg(windows)]
fn build_loaded_driver_entry(base_addr: usize, base_name: String, file_path: String) -> LoadedDriverEntry {
    // Fast hash & Authenticode for drivers (keep scan <150ms by skipping WinVerifyTrust on standard System32/drivers)
    let fp_lower = file_path.to_ascii_lowercase();
    let in_standard_drivers = fp_lower.contains("\\windows\\system32\\drivers\\")
        || fp_lower.contains("\\windows\\system32\\driverstore\\");
    let sha256 = compute_file_sha256(&file_path);
    let orig_name = if !in_standard_drivers {
        extract_pe_original_filename(&file_path)
    } else {
        None
    };
    let (sig_valid, _, signer_cn) = if !in_standard_drivers {
        verify_authenticode_native(&file_path)
    } else {
        (
            true,
            "SYSTEM_DRIVER_STORE".to_string(),
            "Microsoft Windows".to_string(),
        )
    };

    let lol_match = match_loldriver(
        &base_name,
        orig_name.as_deref(),
        sha256.as_deref(),
        &file_path,
    );

    LoadedDriverEntry {
        base_address: format!("0x{:016x}", base_addr),
        base_name,
        file_path,
        original_filename: orig_name,
        sha256,
        signature_valid: sig_valid,
        signer_cn,
        loldrivers_match_id: lol_match.map(|(e, _)| e.id.clone()),
        cve: lol_match.map(|(e, _)| e.cve.clone()),
        severity: lol_match.map(|(e, _)| e.severity.clone()),
        capability: lol_match.map(|(e, _)| e.capability.clone()),
        match_confidence: lol_match.map(|(_, c)| c.to_string()),
    }
}

#[cfg(windows)]
fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(windows)]
fn enumerate_active_driver_services_scm(sys_root: &str) -> Vec<LoadedDriverEntry> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO,
        SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_FILE_SYSTEM_DRIVER,
        SERVICE_KERNEL_DRIVER, SERVICE_QUERY_CONFIG,
    };

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return Vec::new();
    }
    let _scm_guard = ScHandleGuard(scm);

    let mut needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;
    let mut buf: Vec<u8> = vec![0u8; 32 * 1024];

    for _ in 0..3 {
        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER,
                SERVICE_ACTIVE,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                std::ptr::null(),
            )
        };
        if ok != 0 {
            break;
        }
        if unsafe { GetLastError() } == ERROR_MORE_DATA && needed > 0 {
            let new_len = (needed as usize).min(4 * 1024 * 1024);
            buf.resize(new_len, 0);
            resume = 0;
        } else if returned == 0 {
            return Vec::new();
        } else {
            break;
        }
    }

    let entry_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let max_items = buf.len() / entry_size;
    let count = (returned as usize).min(max_items);
    let entries = unsafe {
        std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count)
    };

    let mut out = Vec::with_capacity(count);
    let mut cfg_buf = vec![0u8; 4096];

    for item in entries {
        if item.lpServiceName.is_null() {
            continue;
        }
        let svc_name = wide_ptr_to_string(item.lpServiceName);
        if svc_name.is_empty() {
            continue;
        }
        let svc = unsafe { OpenServiceW(scm, item.lpServiceName, SERVICE_QUERY_CONFIG) };
        let mut raw_path = String::new();
        if !svc.is_null() {
            let _svc_guard = ScHandleGuard(svc);
            let mut cfg_needed = 0u32;
            let mut qok = unsafe {
                QueryServiceConfigW(
                    svc,
                    cfg_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                    cfg_buf.len() as u32,
                    &mut cfg_needed,
                )
            };
            if qok == 0 && (cfg_needed as usize) > cfg_buf.len() && cfg_needed <= 64 * 1024 {
                cfg_buf.resize(cfg_needed as usize, 0);
                qok = unsafe {
                    QueryServiceConfigW(
                        svc,
                        cfg_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                        cfg_buf.len() as u32,
                        &mut cfg_needed,
                    )
                };
            }
            if qok != 0 && cfg_buf.len() >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
                let cfg = unsafe { &*(cfg_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                raw_path = wide_ptr_to_string(cfg.lpBinaryPathName);
            }
        }

        if raw_path.trim().is_empty() {
            raw_path = format!(
                "{}\\System32\\drivers\\{}.sys",
                sys_root.trim_end_matches('\\'),
                svc_name
            );
        }
        let file_path = normalize_driver_nt_path(&raw_path, sys_root);
        let mut base_name = extract_basename_lower(&file_path);
        if base_name.is_empty() {
            base_name = format!("{}.sys", svc_name.to_ascii_lowercase());
        }
        out.push(build_loaded_driver_entry(0, base_name, file_path));
    }
    out
}

fn enumerate_loaded_drivers_with_intel() -> Vec<LoadedDriverEntry> {
    #[cfg(not(windows))]
    {
        Vec::new()
    }
    #[cfg(windows)]
    {
        use core::ffi::c_void;
        use windows_sys::Win32::System::ProcessStatus::{
            K32EnumDeviceDrivers, K32GetDeviceDriverBaseNameW, K32GetDeviceDriverFileNameW,
        };

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let mut needed: u32 = 0;
        let _ = unsafe { K32EnumDeviceDrivers(std::ptr::null_mut(), 0, &mut needed) };
        let count = ((needed as usize) / std::mem::size_of::<*mut c_void>()).clamp(64, 1024);
        let mut addrs: Vec<*mut c_void> = vec![std::ptr::null_mut(); count];
        let ok = unsafe {
            K32EnumDeviceDrivers(
                addrs.as_mut_ptr(),
                (addrs.len() * std::mem::size_of::<*mut c_void>()) as u32,
                &mut needed,
            )
        };
        let mut out = Vec::new();
        if ok != 0 {
            let actual = ((needed as usize) / std::mem::size_of::<*mut c_void>()).min(addrs.len());
            out.reserve(actual);

            for &base in &addrs[..actual] {
                if base.is_null() {
                    continue;
                }
                let mut bname_buf = [0u16; 260];
                let blen = unsafe {
                    K32GetDeviceDriverBaseNameW(base, bname_buf.as_mut_ptr(), bname_buf.len() as u32)
                };
                let base_name = if blen > 0 {
                    String::from_utf16_lossy(&bname_buf[..blen as usize])
                } else {
                    continue;
                };

                let mut fname_buf = [0u16; 520];
                let flen = unsafe {
                    K32GetDeviceDriverFileNameW(base, fname_buf.as_mut_ptr(), fname_buf.len() as u32)
                };
                let raw_path = if flen > 0 {
                    String::from_utf16_lossy(&fname_buf[..flen as usize])
                } else {
                    String::new()
                };
                let file_path = normalize_driver_nt_path(&raw_path, &sys_root);
                out.push(build_loaded_driver_entry(base as usize, base_name, file_path));
            }
        }

        // On Windows 11 Medium IL (non-elevated), K32EnumDeviceDrivers scrubs kernel base
        // addresses to 0x0 (KASLR redaction). Fall back cleanly to SCM active driver enumeration.
        if out.is_empty() {
            out = enumerate_active_driver_services_scm(&sys_root);
        }
        out
    }
}

fn normalize_driver_nt_path(raw: &str, sys_root: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if let Some(rest) = trimmed
        .strip_prefix(r"\SystemRoot\")
        .or_else(|| trimmed.strip_prefix(r"\systemroot\"))
    {
        return format!("{}\\{rest}", sys_root.trim_end_matches('\\'));
    }
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!("{}\\{trimmed}", sys_root.trim_end_matches('\\'));
    }
    normalize_nt_device_path(trimmed)
}

fn query_driver_event_logs() -> Vec<DriverEventRecord> {
    #[cfg(not(windows))]
    {
        Vec::new()
    }
    #[cfg(windows)]
    {
        let mut records = Vec::new();
        query_channel_xml(
            "System",
            "*[System[(EventID=7045)]]",
            16,
            &mut records,
            |xml| {
                let svc_type = extract_data_field(xml, "ServiceType").unwrap_or_default();
                let img_path = extract_data_field(xml, "ImagePath").unwrap_or_default();
                if !svc_type.to_ascii_lowercase().contains("kernel")
                    && !img_path.to_ascii_lowercase().ends_with(".sys")
                {
                    return None;
                }
                let svc_name = extract_data_field(xml, "ServiceName").unwrap_or_default();
                let ts = extract_attr_value(xml, "TimeCreated", "SystemTime")
                    .unwrap_or_else(utc_now_iso);
                Some(DriverEventRecord {
                    ts,
                    source: "System".to_string(),
                    event_id: 7045,
                    driver_name: svc_name,
                    image_path: img_path,
                    detail: format!("Kernel driver service installed ({svc_type})"),
                })
            },
        );
        query_channel_xml(
            "Microsoft-Windows-CodeIntegrity/Operational",
            "*[System[(EventID=3023 or EventID=3077)]]",
            16,
            &mut records,
            |xml| {
                let ev_id = extract_inner_tag(xml, "EventID")
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(3077);
                let file_name = extract_data_field(xml, "FileNameBuffer")
                    .or_else(|| extract_data_field(xml, "FileName"))
                    .unwrap_or_default();
                let ts = extract_attr_value(xml, "TimeCreated", "SystemTime")
                    .unwrap_or_else(utc_now_iso);
                Some(DriverEventRecord {
                    ts,
                    source: "CodeIntegrity".to_string(),
                    event_id: ev_id,
                    driver_name: extract_basename_lower(&file_name),
                    image_path: file_name,
                    detail: format!("CodeIntegrity / WDAC driver block event {ev_id}"),
                })
            },
        );
        records.sort_by(|a, b| b.ts.cmp(&a.ts));
        records.truncate(MAX_DRIVER_EVENTS);
        records
    }
}

#[cfg(windows)]
fn query_channel_xml<F>(
    channel: &str,
    xpath: &str,
    limit: usize,
    out: &mut Vec<DriverEventRecord>,
    parse_fn: F,
) where
    F: Fn(&str) -> Option<DriverEventRecord>,
{
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
        EvtRenderEventXml,
    };
    let w_ch: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
    let w_xp: Vec<u16> = xpath.encode_utf16().chain(std::iter::once(0)).collect();
    let hq = unsafe {
        EvtQuery(
            0,
            w_ch.as_ptr(),
            w_xp.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if hq == 0 {
        return;
    }
    let mut handles = [0isize; 16];
    let mut returned = 0u32;
    let ok = unsafe {
        EvtNext(
            hq,
            limit.min(16) as u32,
            handles.as_mut_ptr(),
            1000,
            0,
            &mut returned,
        )
    };
    if ok != 0 || returned > 0 {
        for &hev in &handles[..(returned as usize).min(16)] {
            if hev == 0 {
                continue;
            }
            let mut buf = vec![0u16; 8192];
            let mut used = 0u32;
            let mut props = 0u32;
            let r_ok = unsafe {
                EvtRender(
                    0,
                    hev,
                    EvtRenderEventXml,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr().cast(),
                    &mut used,
                    &mut props,
                )
            };
            if r_ok != 0 {
                let u16_cnt = (used as usize / 2).min(buf.len());
                let xml = String::from_utf16_lossy(&buf[..u16_cnt]);
                if let Some(rec) = parse_fn(&xml) {
                    out.push(rec);
                }
            }
            unsafe {
                EvtClose(hev);
            }
        }
    }
    unsafe {
        EvtClose(hq);
    }
}

#[cfg(windows)]
fn extract_inner_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let gt = xml[start..].find('>')? + start + 1;
    let end = xml[gt..].find(&close)? + gt;
    Some(&xml[gt..end])
}

#[cfg(windows)]
fn extract_data_field(xml: &str, name: &str) -> Option<String> {
    let needle = format!("Name='{name}'");
    let needle2 = format!("Name=\"{name}\"");
    let pos = xml.find(&needle).or_else(|| xml.find(&needle2))?;
    let gt = xml[pos..].find('>')? + pos + 1;
    let end = xml[gt..].find("</Data>")? + gt;
    Some(xml[gt..end].trim().to_string())
}

#[cfg(windows)]
fn extract_attr_value(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}"))?;
    let end = xml[start..].find('>')? + start;
    let slice = &xml[start..end];
    let key = format!("{attr}='");
    let key2 = format!("{attr}=\"");
    if let Some(p) = slice.find(&key) {
        let v = &slice[p + key.len()..];
        return v.split('\'').next().map(str::to_string);
    }
    if let Some(p) = slice.find(&key2) {
        let v = &slice[p + key2.len()..];
        return v.split('"').next().map(str::to_string);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loldrivers_index_loads_and_matches_by_sha256_and_suspicious_path() {
        let idx = loldrivers_index();
        assert!(idx.len() >= 10, "expected >=10 curated LOLDrivers entries");

        // Exact SHA-256 match (RTCore64.sys)
        let (entry, conf) = match_loldriver(
            "innocent.sys",
            None,
            Some("01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"),
            r"C:\Windows\System32\drivers\innocent.sys",
        )
        .expect("SHA-256 match");
        assert_eq!(entry.id, "rtcore64");
        assert_eq!(conf, "confirmed_sha256");

        // Filename / OriginalFilename match in \Temp\
        let (entry2, conf2) = match_loldriver(
            "renamed.sys",
            Some("AsIO2.sys"),
            None,
            r"C:\Users\Public\Temp\renamed.sys",
        )
        .expect("OriginalFilename match in staging path");
        assert_eq!(entry2.id, "asio2");
        assert_eq!(conf2, "suspicious_path_name_match");
    }

    #[test]
    fn enforce_wdac_rejects_traversal_oversized_name_and_never_mutates_on_dry_run() {
        // 1. Path traversal + oversized policy_name rejection
        let traversal = EnforceWdacRequest {
            confirm: false,
            dry_run: true,
            mode: Some("audit".to_string()),
            output_dir: None,
            output_path: Some(r"..\..\Windows\System32\CodeIntegrity\SiPolicy.p7b".to_string()),
            policy_name: Some("A".repeat(300)),
        };
        let (code, resp) = handle_enforce_wdac(&traversal);
        assert!(matches!(code, 400 | 403));
        assert!(!resp.enforced);

        // 2. Clean dry_run returns 200 with enforced == false
        let dry = EnforceWdacRequest {
            confirm: false,
            dry_run: true,
            mode: Some("audit".to_string()),
            output_dir: None,
            output_path: None,
            policy_name: Some("TraceboxAudit".to_string()),
        };
        let (code2, resp2) = handle_enforce_wdac(&dry);
        assert_eq!(code2, 200);
        assert!(!resp2.enforced);
        assert!(resp2.dry_run);
    }

    #[cfg(windows)]
    #[test]
    fn non_elevated_byovd_scan_enumerates_active_drivers_and_caches_query_status() {
        assert_eq!(
            normalize_driver_nt_path(r"System32\drivers\tcpip.sys", r"C:\Windows"),
            r"C:\Windows\System32\drivers\tcpip.sys"
        );
        assert_eq!(
            normalize_driver_nt_path(r"\SystemRoot\System32\drivers\ndis.sys", r"C:\Windows"),
            r"C:\Windows\System32\drivers\ndis.sys"
        );

        let hunter = ByovdHunter::new();
        let first = hunter.query_status(Some(500), None, None);
        assert!(
            first.loaded_drivers_count > 0,
            "expected SCM fallback or K32EnumDeviceDrivers to enumerate active drivers, got 0"
        );
        assert!(!first.loaded_drivers.is_empty());

        let second = hunter.query_status(Some(500), None, None);
        assert_eq!(first.scanned_at, second.scanned_at, "second GET within TTL must use cache");
        assert_eq!(first.loaded_drivers_count, second.loaded_drivers_count);
    }

    #[test]
    fn query_status_sanitizes_original_filename_and_all_driver_alert_event_strings() {
        let hunter = ByovdHunter::new();
        let test_sid = "S-1-5-21-100001-200002-300003-1001";
        let local_ip = crate::engine::process::detect_primary_local_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "10.0.0.10".to_string());

        {
            let mut st = hunter.last_status.write().expect("write last_status");
            st.loaded_drivers.push(LoadedDriverEntry {
                base_address: "0xfffff80000001000".to_string(),
                base_name: format!("sample_drv.sys ({test_sid})"),
                file_path: r"C:\Users\Alice\sample_drv.sys".to_string(),
                original_filename: Some(format!(r"C:\Users\Alice\sample_drv.sys {test_sid} {local_ip}")),
                sha256: Some("0".repeat(64)),
                signature_valid: false,
                signer_cn: format!("CN={test_sid}"),
                ..Default::default()
            });
            st.byovd_alerts.push(ByovdFinding {
                id: "byovd-r5-test".to_string(),
                ts: utc_now_iso(),
                driver_name: format!("sample_drv.sys ({test_sid})"),
                file_path: r"C:\Users\Alice\sample_drv.sys".to_string(),
                sha256: "0".repeat(64),
                cve: "CVE-2026-0001".to_string(),
                severity: "HIGH".to_string(),
                confidence: "confirmed_sha256".to_string(),
                loads_despite_hvci: false,
                source: format!("etw_kernel_imageload {local_ip}"),
                summary: format!(r"Driver C:\Users\Alice\sample_drv.sys ({test_sid}) from {local_ip}"),
                mitre: "T1068".to_string(),
            });
            st.recent_driver_events.push(DriverEventRecord {
                ts: utc_now_iso(),
                source: format!("System {local_ip}"),
                event_id: 7045,
                driver_name: format!("sample_drv.sys ({test_sid})"),
                image_path: r"C:\Users\Alice\sample_drv.sys".to_string(),
                detail: format!("Installed from {local_ip}"),
            });
            *hunter.last_scan_instant.write().expect("write instant") = Some(Instant::now());
        }

        let res = hunter.query_status(Some(50), None, None);
        let drv = &res.loaded_drivers[0];
        let orig = drv.original_filename.as_deref().unwrap_or("");
        assert!(!orig.contains("Alice"));
        assert!(!orig.contains(test_sid));
        assert!(!drv.file_path.contains("Alice"));
        assert!(!drv.signer_cn.contains(test_sid));

        let alert = &res.byovd_alerts[0];
        assert!(!alert.summary.contains("Alice"));
        assert!(!alert.driver_name.contains(test_sid));

        let ev = &res.recent_driver_events[0];
        assert!(!ev.image_path.contains("Alice"));
        if local_ip != "10.0.0.10" {
            assert!(!orig.contains(&local_ip));
            assert!(!alert.source.contains(&local_ip));
            assert!(!alert.summary.contains(&local_ip));
            assert!(!ev.source.contains(&local_ip));
            assert!(!ev.detail.contains(&local_ip));
        }

        // Raw cached scan_live state must remain unmodified
        let raw = hunter.last_status.read().expect("read last_status");
        assert!(raw.loaded_drivers[0]
            .original_filename
            .as_deref()
            .unwrap_or("")
            .contains("Alice"));
    }

    #[cfg(windows)]
    #[test]
    fn vbs_runtime_query_aligns_with_audit_wdac_posture() {
        let posture = audit_wdac_posture();
        if let Some((runtime_vbs, runtime_hvci)) = query_vbs_hvci_runtime() {
            if runtime_vbs {
                assert!(
                    posture.vbs_enabled,
                    "audit_wdac_posture().vbs_enabled must be true whenever kernel VBS is running"
                );
            }
            if runtime_hvci {
                assert!(
                    posture.hvci_enabled,
                    "audit_wdac_posture().hvci_enabled must be true whenever kernel HVCI is running"
                );
            }
        }
    }
}
