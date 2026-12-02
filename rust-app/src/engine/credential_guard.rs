use crate::engine::allowlist::AllowlistEngine;
use crate::engine::blocker::{is_protected_pid, suspend_pid};
use crate::engine::process_integrity::ProcessIntegrityGate;
use crate::engine::types::{
    utc_now_iso, CredentialVaultAlert, CredentialVaultConfigUpdate, CredentialVaultStatus,
    Profile99Status, SecuritySaclEvent, VaultTarget,
};
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::warn;

const NOTIFY_DEBOUNCE_WINDOW: Duration = Duration::from_secs(5);
const MAX_STORED_ALERTS: usize = 200;

/// Standard Windows OS / Defender / Indexing background processes that legitimately scan
/// filesystem paths and must not cause false-positive credential-theft alerts.
const IGNORED_OS_PROCESSES: &[&str] = &[
    "msmpeng.exe",
    "system",
    "svchost.exe",
    "searchindexer.exe",
];

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedGuardConfig {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    auto_suspend_unauthorized: bool,
}

impl Default for PersistedGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_suspend_unauthorized: true,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InternalVault {
    target: VaultTarget,
    /// Lowercase normalized Windows path (backslashes, no `\\?\` prefix, no trailing `\`).
    norm_path: String,
    /// True for directory vaults (`.ssh`, `.aws`, `.kube`, `.gnupg`, crypto wallets) where
    /// any file inside the directory is protected; false for exact target files (`Login Data`, etc.).
    is_dir_vault: bool,
}

struct GuardSharedState {
    enabled: bool,
    auto_suspend_unauthorized: bool,
    vaults: Vec<InternalVault>,
    recent_alerts: VecDeque<CredentialVaultAlert>,
    total_alerts: u64,
    total_auto_suspended: u64,
    alert_seq: u64,
    last_notify_ts: HashMap<String, Instant>,
    profile99_armed: bool,
    profile99_browser: String,
    profile99_dir: String,
    profile99_files: Vec<String>,
    profile99_last_trip_ts: Option<String>,
}

pub struct CredentialVaultGuard {
    config_path: PathBuf,
    state: Arc<Mutex<GuardSharedState>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl CredentialVaultGuard {
    /// Discover sensitive host credential vaults (metadata / `Path::exists()` ONLY —
    /// NEVER opens or reads secret file contents!) and load persisted guard policy.
    pub fn new(config_path: PathBuf) -> Self {
        let (user_profile, local_app_data, roaming_app_data) = default_user_roots();
        Self::new_with_roots(config_path, &user_profile, &local_app_data, &roaming_app_data)
    }

    pub fn new_with_roots(
        config_path: PathBuf,
        user_profile: &Path,
        local_app_data: &Path,
        roaming_app_data: &Path,
    ) -> Self {
        let (cfg, should_persist) = if config_path.exists() {
            match std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<PersistedGuardConfig>(&raw).ok())
            {
                Some(loaded) => (loaded, false),
                None => (PersistedGuardConfig::default(), true),
            }
        } else {
            (PersistedGuardConfig::default(), true)
        };

        let vaults = discover_vaults_with_roots(user_profile, local_app_data, roaming_app_data);

        let guard = Self {
            config_path,
            state: Arc::new(Mutex::new(GuardSharedState {
                enabled: cfg.enabled,
                auto_suspend_unauthorized: cfg.auto_suspend_unauthorized,
                vaults,
                recent_alerts: VecDeque::with_capacity(MAX_STORED_ALERTS),
                total_alerts: 0,
                total_auto_suspended: 0,
                alert_seq: 0,
                last_notify_ts: HashMap::new(),
                profile99_armed: false,
                profile99_browser: String::new(),
                profile99_dir: String::new(),
                profile99_files: Vec::new(),
                profile99_last_trip_ts: None,
            })),
            watcher: Mutex::new(None),
        };

        if should_persist {
            let _ = guard.persist_config();
        }

        guard
    }

    /// Start native `notify` (`ReadDirectoryChangesW`) filesystem watchers on parent directories
    /// of existing vaults, strictly filtering to exact target vault files or files inside
    /// directory vaults (`.ssh`, `.aws`, `.kube`, etc.) with a 5s per-path debounce.
    ///
    /// For `browser` vaults (`Local State`, `Login Data`, `Cookies`), `owner_is_running` checks
    /// whether one of the vault's trusted browser executables is currently active so routine
    /// in-browser cookie/state saves don't produce noise (while Kernel SACL `4663` still enforces
    /// strict per-PID detection & auto-suspension even while the browser is running).
    pub fn start(
        &self,
        on_alert: Arc<dyn Fn(CredentialVaultAlert) + Send + Sync>,
        owner_is_running: OwnerRunningFn,
    ) -> Result<(), String> {
        let mut watcher_slot = self
            .watcher
            .lock()
            .map_err(|_| "CredentialVaultGuard watcher mutex poisoned".to_string())?;
        if watcher_slot.is_some() {
            return Ok(());
        }

        let shared = Arc::clone(&self.state);
        let mut rec_watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            handle_notify_event(&shared, &on_alert, &owner_is_running, event);
        })
        .map_err(|e| format!("Failed to initialize CredentialVaultGuard watcher: {e}"))?;

        // Collect unique watch roots from existing vaults.
        // Directory vaults watch themselves recursively; exact-file vaults watch their parent
        // directory NON-recursively so browser Cache/IndexedDB subdirectories cause zero noise!
        let watch_plan: Vec<(PathBuf, RecursiveMode, Vec<usize>)> = {
            let guard = self
                .state
                .lock()
                .map_err(|_| "CredentialVaultGuard state mutex poisoned".to_string())?;
            let mut by_dir: HashMap<String, (PathBuf, RecursiveMode, Vec<usize>)> = HashMap::new();

            for (idx, v) in guard.vaults.iter().enumerate() {
                if !v.target.exists {
                    continue;
                }
                let p = PathBuf::from(&v.target.path);
                let (watch_dir, mode) = if v.is_dir_vault {
                    if p.is_dir() {
                        (p, RecursiveMode::Recursive)
                    } else if let Some(parent) = p.parent() {
                        (parent.to_path_buf(), RecursiveMode::NonRecursive)
                    } else {
                        continue;
                    }
                } else {
                    match p.parent() {
                        Some(parent) if parent.is_dir() => {
                            (parent.to_path_buf(), RecursiveMode::NonRecursive)
                        }
                        _ => continue,
                    }
                };

                let key = normalize_win_path(&watch_dir.to_string_lossy());
                by_dir
                    .entry(key)
                    .and_modify(|entry| {
                        if matches!(mode, RecursiveMode::Recursive) {
                            entry.1 = RecursiveMode::Recursive;
                        }
                        entry.2.push(idx);
                    })
                    .or_insert_with(|| (watch_dir, mode, vec![idx]));
            }

            by_dir.into_values().collect()
        };

        let mut watched_indices = Vec::new();
        for (dir, mode, indices) in watch_plan {
            match rec_watcher.watch(&dir, mode) {
                Ok(()) => watched_indices.extend(indices),
                Err(err) => {
                    warn!(
                        "CredentialVaultGuard: skipping watch on '{}' ({err})",
                        dir.display()
                    );
                }
            }
        }

        if let Ok(mut guard) = self.state.lock() {
            for idx in watched_indices {
                if let Some(v) = guard.vaults.get_mut(idx) {
                    v.target.watched = true;
                }
            }
        }

        *watcher_slot = Some(rec_watcher);
        Ok(())
    }

    /// Evaluate a Windows Security `Event ID 4663` (Object Access SACL) event against
    /// discovered credential vaults.
    ///
    /// - Allows legitimate vault owner processes (e.g., `brave.exe` -> Brave `Login Data`).
    /// - Ignores `own_pid` and standard OS/Defender background processes.
    /// - Raises a `CRITICAL` (`risk_score: 99.0`) alert (`T1555` browser/crypto, `T1552` ssh/cloud/docker)
    ///   for any unauthorized accessor.
    /// - When `auto_suspend_unauthorized` is enabled and the PID is neither OS-protected nor
    ///   allowlisted, immediately suspends the offending PID via `blocker::suspend_pid`.
    pub fn evaluate_sacl_event(
        &self,
        ev: &SecuritySaclEvent,
        own_pid: u32,
        allowlist: &AllowlistEngine,
        proc_sig_lookup: &dyn Fn(u32) -> (String, String),
    ) -> Option<CredentialVaultAlert> {
        self.evaluate_sacl_event_with_gate(ev, own_pid, allowlist, proc_sig_lookup, None)
    }

    pub fn evaluate_sacl_event_with_gate(
        &self,
        ev: &SecuritySaclEvent,
        own_pid: u32,
        allowlist: &AllowlistEngine,
        proc_sig_lookup: &dyn Fn(u32) -> (String, String),
        integrity_gate: Option<&ProcessIntegrityGate>,
    ) -> Option<CredentialVaultAlert> {
        if ev.event_id != 4663 {
            return None;
        }
        self.evaluate_process_file_access(
            ev.pid,
            &ev.process_name,
            &ev.object_name,
            "sacl_4663",
            &ev.timestamp,
            own_pid,
            allowlist,
            proc_sig_lookup,
            integrity_gate,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_etw_file_event(
        &self,
        pid: u32,
        process_exe: &str,
        file_path: &str,
        op: &str,
        own_pid: u32,
        allowlist: &AllowlistEngine,
        integrity_gate: &ProcessIntegrityGate,
    ) -> Option<CredentialVaultAlert> {
        let source = format!("etw_file_{op}");
        self.evaluate_process_file_access(
            Some(pid),
            process_exe,
            file_path,
            &source,
            &utc_now_iso(),
            own_pid,
            allowlist,
            &|_| (String::new(), String::new()),
            Some(integrity_gate),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_process_file_access(
        &self,
        pid_opt: Option<u32>,
        process_name: &str,
        object_name: &str,
        source: &str,
        event_ts: &str,
        own_pid: u32,
        allowlist: &AllowlistEngine,
        proc_sig_lookup: &dyn Fn(u32) -> (String, String),
        integrity_gate: Option<&ProcessIntegrityGate>,
    ) -> Option<CredentialVaultAlert> {
        if pid_opt == Some(own_pid) {
            return None;
        }
        if object_name.trim().is_empty() {
            return None;
        }

        let resolved_proc_buf: Option<String> = if process_name.trim().is_empty() {
            pid_opt.and_then(crate::engine::process_integrity::query_process_image_path)
        } else {
            None
        };
        let effective_process_name = resolved_proc_buf.as_deref().unwrap_or(process_name);

        let proc_base = extract_basename(effective_process_name);
        let proc_base_l = proc_base.to_ascii_lowercase();
        if IGNORED_OS_PROCESSES.contains(&proc_base_l.as_str()) {
            return None;
        }

        let norm_obj = normalize_win_path(object_name);
        if norm_obj.is_empty() {
            return None;
        }

        // Lookup vault match & policy under short lock (never hold lock across suspend_pid or WinVerifyTrust!)
        let (vault_idx, vault_name, vault_category, trusted_owners, auto_suspend_enabled, seq) = {
            let mut guard = self.state.lock().ok()?;
            if !guard.enabled {
                return None;
            }
            let (idx, vault_name, vault_category, trusted_owners) = {
                let (idx, vault) = guard
                    .vaults
                    .iter()
                    .enumerate()
                    .find(|(_, v)| vault_matches_path(v, &norm_obj))?;

                (
                    idx,
                    vault.target.name.clone(),
                    vault.target.category.clone(),
                    vault.target.trusted_owners.clone(),
                )
            };

            guard.alert_seq = guard.alert_seq.saturating_add(1);
            (
                idx,
                vault_name,
                vault_category,
                trusted_owners,
                guard.auto_suspend_unauthorized,
                guard.alert_seq,
            )
        };

        let is_profile99 = vault_category == "profile99_honey_vault";
        let owner_matches_name = !is_profile99
            && trusted_owners
                .iter()
                .any(|owner| owner.eq_ignore_ascii_case(&proc_base_l));

        let mut gate_failure_note = String::new();
        let mut gate_sig_override: Option<(String, String)> = None;

        if owner_matches_name {
            match (integrity_gate, pid_opt) {
                (Some(gate), Some(pid)) => {
                    let verdict = gate.verify_pid(pid, &trusted_owners);
                    if verdict.trusted {
                        return None;
                    }
                    let sig_lbl = if verdict.signature_valid {
                        "SIGNED"
                    } else {
                        "UNTRUSTED"
                    }
                    .to_string();
                    gate_sig_override = Some((sig_lbl, verdict.signer_cn.clone()));
                    gate_failure_note = format!(
                        " [Trusted-Owner Gate FAILED: {}]",
                        verdict.failure_reasons.join("; ")
                    );
                }
                (Some(_gate), None) => {
                    let trimmed_proc = effective_process_name.trim().trim_matches('"');
                    let resolved_proc = if trimmed_proc
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case(r"\device\"))
                        || trimmed_proc
                            .get(..15)
                            .is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\globalroot\"))
                        || trimmed_proc
                            .get(..15)
                            .is_some_and(|s| s.eq_ignore_ascii_case(r"\\.\globalroot\"))
                    {
                        crate::engine::process_integrity::normalize_nt_device_path(trimmed_proc)
                    } else {
                        trimmed_proc.to_string()
                    };
                    let has_abs_path = Path::new(&resolved_proc).is_absolute();
                    let (sig_ok, sig_status, signer_cn) = if has_abs_path {
                        crate::engine::process_integrity::verify_authenticode_native(
                            &resolved_proc,
                        )
                    } else {
                        (false, "NO_ABSOLUTE_PATH".to_string(), String::new())
                    };
                    let (canon_ok, canon_err) =
                        crate::engine::process_integrity::check_canonical_path_and_signer(
                            &resolved_proc,
                            &signer_cn,
                            &trusted_owners,
                        );
                    if has_abs_path && sig_ok && canon_ok {
                        return None;
                    }
                    let mut reasons = vec!["Missing PID in event".to_string()];
                    if !has_abs_path {
                        reasons.push("Process name has no absolute path".to_string());
                    } else if !sig_ok {
                        reasons.push(format!("Gate 1 Authenticode failed ({sig_status})"));
                    }
                    if let Some(err) = canon_err {
                        reasons.push(format!("Gate 1 {err}"));
                    }
                    let sig_lbl = if sig_ok { "SIGNED" } else { "UNTRUSTED" }.to_string();
                    gate_sig_override = Some((sig_lbl, signer_cn));
                    gate_failure_note = format!(
                        " [Trusted-Owner Gate FAILED: {}]",
                        reasons.join("; ")
                    );
                }
                (None, _) => {
                    // Legacy mode (no ProcessIntegrityGate): allow matching owner name
                    return None;
                }
            }
        }

        let mitre = mitre_for_category(&vault_category);

        let (raw_sig_status, raw_signer) = match gate_sig_override {
            Some(pair) => pair,
            None => match pid_opt {
                Some(pid) => proc_sig_lookup(pid),
                None => (String::new(), String::new()),
            },
        };
        let signature_status = if raw_sig_status.trim().is_empty() {
            "UNKNOWN".to_string()
        } else {
            raw_sig_status.trim().to_string()
        };
        let signer_suffix = if raw_signer.trim().is_empty() {
            String::new()
        } else {
            format!(" [signer: {}]", raw_signer.trim())
        };

        let display_proc = if proc_base.is_empty() {
            effective_process_name.trim().to_string()
        } else {
            proc_base.clone()
        };

        let source_label = if source == "sacl_4663" {
            "SACL 4663".to_string()
        } else {
            source.to_ascii_uppercase()
        };

        let (auto_suspended, action_detail) = if !auto_suspend_enabled {
            (
                false,
                format!(
                    "CRITICAL: Unauthorized {source_label} access to {} by {}{}{} (auto-suspend disabled by policy)",
                    vault_name, display_proc, signer_suffix, gate_failure_note
                ),
            )
        } else if let Some(pid) = pid_opt {
            if is_protected_pid(pid, &proc_base, effective_process_name) {
                (
                    false,
                    format!(
                        "CRITICAL: Unauthorized {source_label} access to {} by protected OS/security PID {} ({}){}{} — auto-suspend refused by safety guardrail",
                        vault_name, pid, display_proc, signer_suffix, gate_failure_note
                    ),
                )
            } else if !is_profile99
                && gate_failure_note.is_empty()
                && allowlist.is_process_allowed(&proc_base, effective_process_name)
            {
                (
                    false,
                    format!(
                        "CRITICAL: Unauthorized {source_label} access to {} by allowlisted process {} (PID {}){} — alert raised without auto-suspend",
                        vault_name, display_proc, pid, signer_suffix
                    ),
                )
            } else {
                let reason = format!(
                    "Unauthorized infostealer credential vault access to {} ({}){}",
                    vault_name, object_name, gate_failure_note
                );
                match suspend_pid(pid, &reason) {
                    Ok(ctrl) => (
                        true,
                        format!(
                            "{}{}{}",
                            ctrl.message.unwrap_or_else(|| format!(
                                "Auto-suspended unauthorized PID {pid} ({display_proc}) accessing {vault_name}"
                            )),
                            signer_suffix,
                            gate_failure_note
                        ),
                    ),
                    Err(err) => (
                        false,
                        format!(
                            "CRITICAL: Unauthorized {source_label} access to {} by {} (PID {}){}{} — auto-suspend attempted: {}",
                            vault_name, display_proc, pid, signer_suffix, gate_failure_note, err
                        ),
                    ),
                }
            }
        } else {
            (
                false,
                format!(
                    "CRITICAL: Unauthorized {source_label} access to {} by {}{}{} (no PID attributed)",
                    vault_name, display_proc, signer_suffix, gate_failure_note
                ),
            )
        };

        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let ts = if event_ts.trim().is_empty() {
            utc_now_iso()
        } else {
            event_ts.to_string()
        };

        let risk_score = if is_profile99 { 100.0 } else { 99.0 };

        let alert = CredentialVaultAlert {
            id: format!("vault_{source}_{epoch_ms}_{seq}"),
            ts: ts.clone(),
            vault_name,
            vault_category,
            file_path: object_name.to_string(),
            source: source.to_string(),
            pid: pid_opt,
            process_name: display_proc,
            signature_status,
            auto_suspended,
            action_detail,
            risk_score,
            mitre: mitre.to_string(),
        };

        if let Ok(mut guard) = self.state.lock() {
            if let Some(v) = guard.vaults.get_mut(vault_idx) {
                v.target.access_alerts = v.target.access_alerts.saturating_add(1);
            }
            if is_profile99 {
                guard.profile99_last_trip_ts = Some(ts);
            }
            guard.total_alerts = guard.total_alerts.saturating_add(1);
            if auto_suspended {
                guard.total_auto_suspended = guard.total_auto_suspended.saturating_add(1);
            }
            if guard.recent_alerts.len() >= MAX_STORED_ALERTS {
                guard.recent_alerts.pop_back();
            }
            guard.recent_alerts.push_front(alert.clone());
        }

        Some(alert)
    }

    /// Arm an unlinked `Profile 99` zero-trust honey browser profile inside `user_data_dir`.
    /// NEVER reads or modifies `Local State`.
    pub fn arm_profile99_in_dir(
        &self,
        user_data_dir: &Path,
        browser: &str,
    ) -> Result<Profile99Status, String> {
        let profile_dir = user_data_dir.join("Profile 99");
        let network_dir = profile_dir.join("Network");
        let ext_dir = profile_dir
            .join("Local Extension Settings")
            .join("nkbihfbeogaeaoehlefnkodbefgpgknn");

        if is_windows_reparse_or_symlink(user_data_dir)
            || is_windows_reparse_or_symlink(&profile_dir)
            || is_windows_reparse_or_symlink(&network_dir)
            || is_windows_reparse_or_symlink(&ext_dir)
        {
            return Err("Refusing to arm Profile 99 on symlink or junction reparse point".to_string());
        }

        std::fs::create_dir_all(&network_dir)
            .map_err(|e| format!("Failed to create Profile 99 Network dir: {e}"))?;
        std::fs::create_dir_all(&ext_dir)
            .map_err(|e| format!("Failed to create Profile 99 extension dir: {e}"))?;

        let login_data_path = profile_dir.join("Login Data");
        let web_data_path = profile_dir.join("Web Data");
        let cookies_path = network_dir.join("Cookies");

        create_honey_login_data_db(&login_data_path)?;
        create_honey_web_data_db(&web_data_path)?;
        create_honey_cookies_db(&cookies_path)?;

        // LevelDB-shaped placeholder files for MetaMask honey extension
        std::fs::write(ext_dir.join("CURRENT"), b"MANIFEST-000001\n")
            .map_err(|e| format!("Failed to write Profile 99 CURRENT: {e}"))?;
        std::fs::write(ext_dir.join("000003.log"), b"TRACEBOX_PROFILE99_HONEY_LDB\n")
            .map_err(|e| format!("Failed to write Profile 99 000003.log: {e}"))?;
        std::fs::write(
            ext_dir.join("MANIFEST-000001"),
            b"TRACEBOX_PROFILE99_HONEY_MANIFEST\n",
        )
        .map_err(|e| format!("Failed to write Profile 99 MANIFEST: {e}"))?;

        let files = vec![
            clean_display_path(&login_data_path),
            clean_display_path(&web_data_path),
            clean_display_path(&cookies_path),
            clean_display_path(&ext_dir),
        ];

        let entries = [
            (
                "profile99_login_data",
                "Profile 99 Honey Vault — Login Data",
                login_data_path.clone(),
                false,
            ),
            (
                "profile99_web_data",
                "Profile 99 Honey Vault — Web Data",
                web_data_path.clone(),
                false,
            ),
            (
                "profile99_cookies",
                "Profile 99 Honey Vault — Network Cookies",
                cookies_path.clone(),
                false,
            ),
            (
                "profile99_metamask",
                "Profile 99 Honey Vault — MetaMask Extension",
                ext_dir.clone(),
                true,
            ),
        ];

        let mut watch_paths: Vec<(PathBuf, RecursiveMode)> = Vec::new();
        if let Ok(mut guard) = self.state.lock() {
            for (id, name, path, is_dir_vault) in &entries {
                let display_path = clean_display_path(path);
                let norm_path = normalize_win_path(&display_path);
                if let Some(existing) = guard.vaults.iter_mut().find(|v| v.target.id == *id) {
                    existing.target.path = display_path;
                    existing.target.exists = true;
                    existing.target.trusted_owners.clear();
                    existing.target.category = "profile99_honey_vault".to_string();
                    existing.norm_path = norm_path;
                    existing.is_dir_vault = *is_dir_vault;
                } else {
                    guard.vaults.push(InternalVault {
                        target: VaultTarget {
                            id: (*id).to_string(),
                            name: (*name).to_string(),
                            category: "profile99_honey_vault".to_string(),
                            path: display_path,
                            exists: true,
                            watched: false,
                            sacl_armed: false,
                            trusted_owners: Vec::new(), // Zero-trust: empty trusted owners!
                            access_alerts: 0,
                        },
                        norm_path,
                        is_dir_vault: *is_dir_vault,
                    });
                }
            }
            guard.profile99_armed = true;
            guard.profile99_browser = browser.to_string();
            guard.profile99_dir = clean_display_path(&profile_dir);
            guard.profile99_files = files.clone();
        }

        watch_paths.push((profile_dir.clone(), RecursiveMode::NonRecursive));
        watch_paths.push((network_dir, RecursiveMode::NonRecursive));
        watch_paths.push((ext_dir, RecursiveMode::Recursive));

        let mut watched_any = false;
        if let Ok(mut watcher_slot) = self.watcher.lock() {
            if let Some(ref mut w) = *watcher_slot {
                for (wp, mode) in watch_paths {
                    if w.watch(&wp, mode).is_ok() {
                        watched_any = true;
                    }
                }
            }
        }
        if watched_any {
            if let Ok(mut guard) = self.state.lock() {
                for v in &mut guard.vaults {
                    if v.target.id.starts_with("profile99_") {
                        v.target.watched = true;
                    }
                }
            }
        }

        Ok(self.profile99_status())
    }

    pub fn might_match_path(&self, raw_path: &str) -> bool {
        let norm = normalize_win_path(raw_path);
        if norm.is_empty() {
            return false;
        }
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        guard.vaults.iter().any(|v| vault_matches_path(v, &norm))
    }

    pub fn profile99_status(&self) -> Profile99Status {
        let Ok(guard) = self.state.lock() else {
            return Profile99Status::default();
        };
        let alerts_count: u64 = guard
            .vaults
            .iter()
            .filter(|v| v.target.id.starts_with("profile99_"))
            .map(|v| v.target.access_alerts)
            .sum();
        Profile99Status {
            armed: guard.profile99_armed,
            browser: if guard.profile99_browser.is_empty() {
                "chrome".to_string()
            } else {
                guard.profile99_browser.clone()
            },
            profile_dir: guard.profile99_dir.clone(),
            files: guard.profile99_files.clone(),
            local_state_untouched: true,
            alerts_count,
            last_trip_ts: guard.profile99_last_trip_ts.clone(),
            audit_hash: None,
        }
    }

    /// Return current status, discovered/watched/SACL-armed counts, vaults, and recent alerts.
    pub fn get_status(&self) -> CredentialVaultStatus {
        let Ok(guard) = self.state.lock() else {
            return CredentialVaultStatus::default();
        };

        let discovered_vaults = guard.vaults.iter().filter(|v| v.target.exists).count();
        let watched_vaults = guard.vaults.iter().filter(|v| v.target.watched).count();
        let sacl_armed_vaults = guard.vaults.iter().filter(|v| v.target.sacl_armed).count();

        CredentialVaultStatus {
            enabled: guard.enabled,
            auto_suspend_unauthorized: guard.auto_suspend_unauthorized,
            discovered_vaults,
            watched_vaults,
            sacl_armed_vaults,
            total_alerts: guard.total_alerts,
            total_auto_suspended: guard.total_auto_suspended,
            vaults: guard.vaults.iter().map(|v| v.target.clone()).collect(),
            recent_alerts: guard.recent_alerts.iter().cloned().collect(),
        }
    }

    /// Update `{ enabled, auto_suspend_unauthorized }`, persist to disk, and return updated status.
    pub fn update_config(&self, upd: CredentialVaultConfigUpdate) -> CredentialVaultStatus {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(enabled) = upd.enabled {
                guard.enabled = enabled;
            }
            if let Some(auto_suspend) = upd.auto_suspend_unauthorized {
                guard.auto_suspend_unauthorized = auto_suspend;
            }
        }
        let _ = self.persist_config();
        self.get_status()
    }

    /// Mark vaults whose path matches (or inherits from) any SACL-armed Windows path.
    pub fn mark_sacl_armed(&self, armed_paths: &[String]) {
        let norm_armed: Vec<String> = armed_paths
            .iter()
            .map(|p| normalize_win_path(p))
            .filter(|p| !p.is_empty())
            .collect();

        if let Ok(mut guard) = self.state.lock() {
            for v in &mut guard.vaults {
                v.target.sacl_armed = norm_armed
                    .iter()
                    .any(|armed| path_covers(armed, &v.norm_path));
            }
        }
    }

    fn persist_config(&self) -> Result<(), String> {
        let cfg = {
            let guard = self
                .state
                .lock()
                .map_err(|_| "CredentialVaultGuard state mutex poisoned".to_string())?;
            PersistedGuardConfig {
                enabled: guard.enabled,
                auto_suspend_unauthorized: guard.auto_suspend_unauthorized,
            }
        };

        if let Some(parent) = self.config_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create credential_guard dir: {e}"))?;
            }
        }

        let json = serde_json::to_string_pretty(&cfg)
            .map_err(|e| format!("Failed to serialize credential_guard config: {e}"))?;

        let tmp_path = self.config_path.with_extension("json.tmp");
        if std::fs::write(&tmp_path, json.as_bytes()).is_ok() {
            if std::fs::rename(&tmp_path, &self.config_path).is_ok() {
                return Ok(());
            }
            let _ = std::fs::remove_file(&tmp_path);
        }

        std::fs::write(&self.config_path, json.as_bytes())
            .map_err(|e| format!("Failed to write credential_guard config: {e}"))
    }
}

// ============================================================================
// Vault Auto-Discovery (Metadata / Path::exists() ONLY — Zero File Reads!)
// ============================================================================

fn default_user_roots() -> (PathBuf, PathBuf, PathBuf) {
    let user_profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
    let roaming_app_data = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
    (user_profile, local_app_data, roaming_app_data)
}

fn is_windows_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn check_forbidden_system_roots(custom: &str, candidate: &Path) -> Result<(), String> {
    let raw = candidate.to_string_lossy();
    let norm = raw
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if norm.len() == 2 && norm.as_bytes()[1] == b':' {
        return Err(format!(
            "custom_dir '{custom}' rejected: drive root cannot be used as Profile 99 target"
        ));
    }
    let after_drive =
        if norm.len() >= 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\' {
            &norm[3..]
        } else {
            norm.as_str()
        };
    for sys_root in [
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "system volume information",
        "recovery",
        "$recycle.bin",
    ] {
        if after_drive == sys_root || after_drive.starts_with(&format!("{sys_root}\\")) {
            return Err(format!(
                "custom_dir '{custom}' rejected: Windows system directory is forbidden"
            ));
        }
    }
    for env_var in ["SystemRoot", "WINDIR"] {
        if let Ok(sys) = std::env::var(env_var) {
            let sys_norm = sys
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !sys_norm.is_empty()
                && (norm == sys_norm || norm.starts_with(&format!("{sys_norm}\\")))
            {
                return Err(format!(
                    "custom_dir '{custom}' rejected: Windows system root is forbidden"
                ));
            }
        }
    }
    Ok(())
}

fn validate_profile99_custom_dir(custom: &str) -> Result<PathBuf, String> {
    if custom.contains('\0') {
        return Err("custom_dir contains invalid NUL byte".to_string());
    }
    if custom.starts_with(r"\\") || custom.starts_with("//") {
        return Err(format!(
            "custom_dir '{custom}' rejected: UNC and Win32 device namespace paths are forbidden"
        ));
    }
    let path = Path::new(custom);
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(format!(
                    "custom_dir '{custom}' rejected: parent directory traversal ('..') is forbidden"
                ));
            }
            std::path::Component::Prefix(pref) => match pref.kind() {
                std::path::Prefix::Disk(_) => {}
                _ => {
                    return Err(format!(
                        "custom_dir '{custom}' rejected: only standard local drive paths are allowed"
                    ));
                }
            },
            std::path::Component::Normal(os) => {
                let comp_str = os.to_string_lossy();
                if comp_str.ends_with('.') || comp_str.trim_end().len() != comp_str.len() {
                    return Err(format!(
                        "custom_dir '{custom}' rejected: Win32 trailing dot or whitespace in path component is forbidden"
                    ));
                }
                let comp_lower = comp_str.to_ascii_lowercase();
                if matches!(
                    comp_lower.as_str(),
                    "progra~1"
                        | "progra~2"
                        | "progra~3"
                        | "progra~4"
                        | "window~1"
                        | "system~1"
                        | "$recyc~1"
                        | "recove~1"
                        | "recycl~1"
                ) {
                    return Err(format!(
                        "custom_dir '{custom}' rejected: 8.3 short-name system directory alias is forbidden"
                    ));
                }
            }
            _ => {}
        }
    }
    if !path.is_absolute() {
        return Err(format!(
            "custom_dir '{custom}' rejected: path must be absolute"
        ));
    }

    check_forbidden_system_roots(custom, path)?;

    for anc in path.ancestors() {
        if anc.parent().is_some() && is_windows_reparse_or_symlink(anc) {
            return Err(format!(
                "custom_dir '{custom}' rejected: symlink or junction reparse point in path"
            ));
        }
    }

    #[cfg(windows)]
    {
        for anc in path.ancestors() {
            if anc.exists() {
                if let Ok(canon) = std::fs::canonicalize(anc) {
                    let canon_str = canon.to_string_lossy();
                    if canon_str.starts_with(r"\\?\UNC\") || canon_str.starts_with(r"\\?\unc\") {
                        return Err(format!(
                            "custom_dir '{custom}' rejected: canonical path resolves to UNC share"
                        ));
                    }
                    let stripped = canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str);
                    let tail = path.strip_prefix(anc).unwrap_or_else(|_| Path::new(""));
                    let resolved = if tail.as_os_str().is_empty() {
                        PathBuf::from(stripped)
                    } else {
                        PathBuf::from(stripped).join(tail)
                    };
                    check_forbidden_system_roots(custom, &resolved)?;
                    for r_anc in resolved.ancestors() {
                        if r_anc.parent().is_some() && is_windows_reparse_or_symlink(r_anc) {
                            return Err(format!(
                                "custom_dir '{custom}' rejected: symlink or junction reparse point in canonical path"
                            ));
                        }
                    }
                }
                break;
            }
        }
    }

    Ok(path.to_path_buf())
}

pub fn resolve_browser_user_data_dir(
    browser: &str,
    custom_dir: Option<&str>,
) -> Result<(String, PathBuf), String> {
    let norm_browser = match browser.trim().to_ascii_lowercase().as_str() {
        "" | "chrome" => "chrome",
        "brave" => "brave",
        "edge" => "edge",
        other => {
            return Err(format!(
                "Unsupported browser '{other}'. Expected 'chrome', 'brave', or 'edge'."
            ));
        }
    };
    if let Some(custom) = custom_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let validated = validate_profile99_custom_dir(custom)?;
        return Ok((norm_browser.to_string(), validated));
    }
    let (_, local_app_data, _) = default_user_roots();
    let dir = match norm_browser {
        "brave" => local_app_data
            .join("BraveSoftware")
            .join("Brave-Browser")
            .join("User Data"),
        "edge" => local_app_data
            .join("Microsoft")
            .join("Edge")
            .join("User Data"),
        _ => local_app_data.join("Google").join("Chrome").join("User Data"),
    };
    Ok((norm_browser.to_string(), dir))
}

fn create_honey_login_data_db(path: &Path) -> Result<(), String> {
    let conn = Connection::open(path)
        .map_err(|e| format!("Failed to open Profile 99 Login Data SQLite: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
         CREATE TABLE IF NOT EXISTS logins (
             origin_url VARCHAR NOT NULL,
             action_url VARCHAR,
             username_element VARCHAR,
             username_value VARCHAR,
             password_element VARCHAR,
             password_value BLOB,
             submit_element VARCHAR,
             signon_realm VARCHAR NOT NULL,
             date_created INTEGER NOT NULL DEFAULT 0,
             blacklisted_by_user INTEGER NOT NULL DEFAULT 0,
             scheme INTEGER NOT NULL DEFAULT 0,
             password_type INTEGER DEFAULT 0,
             times_used INTEGER DEFAULT 0,
             form_data BLOB,
             display_name VARCHAR,
             icon_url VARCHAR,
             federation_url VARCHAR,
             skip_zero_click INTEGER DEFAULT 0,
             generation_upload_status INTEGER DEFAULT 0,
             possible_username_pairs BLOB,
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             date_last_used INTEGER NOT NULL DEFAULT 0,
             moving_blocked_for BLOB,
             date_password_modified INTEGER NOT NULL DEFAULT 0,
             sender_email VARCHAR,
             sender_name VARCHAR,
             date_received INTEGER DEFAULT 0,
             sharing_notification_displayed INTEGER NOT NULL DEFAULT 0,
             keychain_identifier BLOB,
             sender_profile_image_url VARCHAR,
             UNIQUE (origin_url, username_element, username_value, password_element, signon_realm)
         );
         INSERT OR IGNORE INTO meta (key, value) VALUES ('version', '40');
         INSERT OR IGNORE INTO logins (origin_url, action_url, username_element, username_value, password_element, password_value, signon_realm)
             VALUES ('https://honey-vault.invalid/login', 'https://honey-vault.invalid/auth', 'user', 'decoy_honey_user', 'pass', X'7631300000000000', 'https://honey-vault.invalid/');"
    )
    .map_err(|e| format!("Failed to initialize Profile 99 Login Data schema: {e}"))?;
    Ok(())
}

fn create_honey_web_data_db(path: &Path) -> Result<(), String> {
    let conn = Connection::open(path)
        .map_err(|e| format!("Failed to open Profile 99 Web Data SQLite: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
         CREATE TABLE IF NOT EXISTS credit_cards (
             guid VARCHAR PRIMARY KEY,
             name_on_card VARCHAR,
             expiration_month INTEGER,
             expiration_year INTEGER,
             card_number_encrypted BLOB,
             date_modified INTEGER NOT NULL DEFAULT 0,
             origin VARCHAR DEFAULT '',
             use_count INTEGER NOT NULL DEFAULT 0,
             use_date INTEGER NOT NULL DEFAULT 0,
             billing_address_id VARCHAR,
             nickname VARCHAR
         );
         CREATE TABLE IF NOT EXISTS autofill (
             name VARCHAR,
             value VARCHAR,
             value_lower VARCHAR,
             date_created INTEGER DEFAULT 0,
             date_last_used INTEGER DEFAULT 0,
             count INTEGER DEFAULT 1,
             PRIMARY KEY (name, value)
         );
         INSERT OR IGNORE INTO meta (key, value) VALUES ('version', '128');
         INSERT OR IGNORE INTO credit_cards (guid, name_on_card, expiration_month, expiration_year, card_number_encrypted, origin)
             VALUES ('00000000-0000-0000-0000-000000000099', 'DECOY HONEY HOLDER', 12, 2030, X'7631300000000000', 'https://honey-vault.invalid');
         INSERT OR IGNORE INTO autofill (name, value, value_lower)
             VALUES ('email', 'honey-decoy@honey-vault.invalid', 'honey-decoy@honey-vault.invalid');"
    )
    .map_err(|e| format!("Failed to initialize Profile 99 Web Data schema: {e}"))?;
    Ok(())
}

fn create_honey_cookies_db(path: &Path) -> Result<(), String> {
    let conn = Connection::open(path)
        .map_err(|e| format!("Failed to open Profile 99 Cookies SQLite: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
         CREATE TABLE IF NOT EXISTS cookies (
             creation_utc INTEGER NOT NULL,
             host_key TEXT NOT NULL,
             top_frame_site_key TEXT NOT NULL,
             name TEXT NOT NULL,
             value TEXT NOT NULL,
             encrypted_value BLOB NOT NULL,
             path TEXT NOT NULL,
             expires_utc INTEGER NOT NULL,
             is_secure INTEGER NOT NULL,
             is_httponly INTEGER NOT NULL,
             last_access_utc INTEGER NOT NULL,
             has_expires INTEGER NOT NULL,
             is_persistent INTEGER NOT NULL,
             priority INTEGER NOT NULL,
             samesite INTEGER NOT NULL,
             source_scheme INTEGER NOT NULL,
             source_port INTEGER NOT NULL,
             last_update_utc INTEGER NOT NULL,
             source_type INTEGER NOT NULL DEFAULT 0,
             has_cross_site_ancestor INTEGER NOT NULL DEFAULT 0
         );
         INSERT OR IGNORE INTO meta (key, value) VALUES ('version', '21');
         INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite, source_scheme, source_port, last_update_utc)
             SELECT 13370000000000000, '.honey-vault.invalid', 'https://honey-vault.invalid', 'session_decoy', '', X'7631300000000000', '/', 13400000000000000, 1, 1, 13370000000000000, 1, 1, 1, 0, 2, 443, 13370000000000000
             WHERE NOT EXISTS (SELECT 1 FROM cookies WHERE host_key = '.honey-vault.invalid');"
    )
    .map_err(|e| format!("Failed to initialize Profile 99 Cookies schema: {e}"))?;
    Ok(())
}

fn is_chromium_profile_dir_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "profile 99" {
        return false; // Profile 99 is explicitly zero-trust honey vault only
    }
    lower == "default" || lower == "guest profile" || lower.starts_with("profile ")
}

fn collect_shallow_kdbx(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 2 || !dir.is_dir() || out.len() >= 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 16 {
            break;
        }
        let path = entry.path();
        if path.is_dir() {
            collect_shallow_kdbx(&path, depth + 1, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("kdbx"))
            .unwrap_or(false)
        {
            out.push(path);
        }
    }
}

pub(crate) fn discover_vaults_with_roots(
    user_profile: &Path,
    local_app_data: &Path,
    roaming_app_data: &Path,
) -> Vec<InternalVault> {
    let mut vaults = Vec::new();
    let mut seen_norm_paths: HashSet<String> = HashSet::new();

    let mut push_vault = |id: &str,
                          name: &str,
                          category: &str,
                          path: PathBuf,
                          is_dir_vault: bool,
                          trusted: &[&str]| {
        let exists = path.exists();
        let display_path = clean_display_path(&path);
        let norm_path = normalize_win_path(&display_path);
        if !seen_norm_paths.insert(norm_path.clone()) {
            return;
        }
        vaults.push(InternalVault {
            target: VaultTarget {
                id: id.to_string(),
                name: name.to_string(),
                category: category.to_string(),
                path: display_path,
                exists,
                watched: false,
                sacl_armed: false,
                trusted_owners: trusted.iter().map(|s| (*s).to_string()).collect(),
                access_alerts: 0,
            },
            norm_path,
            is_dir_vault,
        });
    };

    // 1. Brave, Google Chrome & Microsoft Edge (Default + multi-profile + wallet extensions)
    let chromium_browsers: &[(&str, &str, PathBuf, &[&str], &str)] = &[
        (
            "brave",
            "Brave Browser",
            local_app_data
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
            &["brave.exe"],
            "nkbihfbeogaeaoehlefnkodbefgpgknn",
        ),
        (
            "chrome",
            "Google Chrome",
            local_app_data
                .join("Google")
                .join("Chrome")
                .join("User Data"),
            &["chrome.exe"],
            "nkbihfbeogaeaoehlefnkodbefgpgknn",
        ),
        (
            "edge",
            "Microsoft Edge",
            local_app_data
                .join("Microsoft")
                .join("Edge")
                .join("User Data"),
            &["msedge.exe", "msedgewebview2.exe"],
            "ejbalbakoplchlghecdalmeeeajnimhm",
        ),
    ];

    let wallet_extensions: &[(&str, &str)] = &[
        ("phantom", "bfnaelmomeimhlpmgjnjophhpkkoljpa"),
        ("rabby", "acmacodkjbdgmoleebolmdjonilkdbch"),
        ("trustwallet", "egjidjbpglichdcondbcbdnbeeppgdph"),
    ];

    for &(slug, label, ref base_dir, owners, metamask_id) in chromium_browsers {
        push_vault(
            &format!("{slug}_local_state"),
            &format!("{label} — Local State (DPAPI Key)"),
            "browser",
            base_dir.join("Local State"),
            false,
            owners,
        );
        push_vault(
            &format!("{slug}_login_data"),
            &format!("{label} — Login Data"),
            "browser",
            base_dir.join("Default").join("Login Data"),
            false,
            owners,
        );
        push_vault(
            &format!("{slug}_cookies"),
            &format!("{label} — Network Cookies"),
            "browser",
            base_dir.join("Default").join("Network").join("Cookies"),
            false,
            owners,
        );

        let mut profile_dirs: Vec<PathBuf> = vec![base_dir.join("Default")];
        if base_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(base_dir) {
                let mut extra: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|n| n.to_str())
                                .map(is_chromium_profile_dir_name)
                                .unwrap_or(false)
                    })
                    .collect();
                extra.sort();
                for p in extra {
                    if !profile_dirs.contains(&p) {
                        profile_dirs.push(p);
                    }
                }
            }
        }

        for pdir in profile_dirs {
            let pname = pdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Default".to_string());
            let pslug = sanitize_slug(&pname);

            for (file_slug, file_label, rel) in [
                ("login_data", "Login Data", pdir.join("Login Data")),
                (
                    "login_data_account",
                    "Login Data For Account",
                    pdir.join("Login Data For Account"),
                ),
                ("web_data", "Web Data", pdir.join("Web Data")),
                (
                    "network_cookies",
                    "Network Cookies",
                    pdir.join("Network").join("Cookies"),
                ),
                ("legacy_cookies", "Cookies", pdir.join("Cookies")),
            ] {
                if pname == "Default"
                    && matches!(file_slug, "login_data" | "network_cookies")
                {
                    continue;
                }
                if rel.exists() || pname != "Default" && file_slug == "login_data" {
                    push_vault(
                        &format!("{slug}_{pslug}_{file_slug}"),
                        &format!("{label} ({pname}) — {file_label}"),
                        "browser",
                        rel,
                        false,
                        owners,
                    );
                }
            }

            let ext_root = pdir.join("Local Extension Settings");
            let mm_dir = ext_root.join(metamask_id);
            if mm_dir.exists() {
                push_vault(
                    &format!("{slug}_{pslug}_wallet_metamask"),
                    &format!("{label} ({pname}) — MetaMask Wallet Extension"),
                    "crypto",
                    mm_dir,
                    true,
                    owners,
                );
            }
            for &(wname, wid) in wallet_extensions {
                let wdir = ext_root.join(wid);
                if wdir.exists() {
                    push_vault(
                        &format!("{slug}_{pslug}_wallet_{wname}"),
                        &format!("{label} ({pname}) — {wname} Wallet Extension"),
                        "crypto",
                        wdir,
                        true,
                        owners,
                    );
                }
            }
        }
    }

    // 4. Mozilla Firefox Profiles (enumerates profile dirs only — NEVER reads file contents)
    let ff_profiles_dir = roaming_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles");
    let mut ff_added = false;
    if ff_profiles_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&ff_profiles_dir) {
            let mut profile_dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            profile_dirs.sort();
            for pdir in profile_dirs {
                let logins = pdir.join("logins.json");
                let key4 = pdir.join("key4.db");
                let cookies = pdir.join("cookies.sqlite");
                if logins.exists() || key4.exists() || cookies.exists() {
                    let pname = pdir
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "profile".to_string());
                    let slug = sanitize_slug(&pname);
                    push_vault(
                        &format!("firefox_{slug}_logins"),
                        &format!("Firefox ({pname}) — logins.json"),
                        "browser",
                        logins,
                        false,
                        &["firefox.exe"],
                    );
                    push_vault(
                        &format!("firefox_{slug}_key4"),
                        &format!("Firefox ({pname}) — key4.db"),
                        "browser",
                        key4,
                        false,
                        &["firefox.exe"],
                    );
                    push_vault(
                        &format!("firefox_{slug}_cookies"),
                        &format!("Firefox ({pname}) — cookies.sqlite"),
                        "browser",
                        cookies,
                        false,
                        &["firefox.exe"],
                    );
                    ff_added = true;
                }
            }
        }
    }
    if !ff_added {
        push_vault(
            "firefox_profiles",
            "Firefox Profiles — logins.json / key4.db",
            "browser",
            ff_profiles_dir,
            true,
            &["firefox.exe"],
        );
    }

    // 5. Windows DPAPI & Credential Manager
    push_vault(
        "dpapi_protect",
        "Windows DPAPI Master Keys (%APPDATA%\\Microsoft\\Protect)",
        "dpapi",
        roaming_app_data.join("Microsoft").join("Protect"),
        true,
        &["lsass.exe", "svchost.exe", "explorer.exe"],
    );
    push_vault(
        "credman_roaming",
        "Windows Credential Manager (Roaming)",
        "credman",
        roaming_app_data.join("Microsoft").join("Credentials"),
        true,
        &["lsass.exe", "svchost.exe", "explorer.exe"],
    );
    push_vault(
        "credman_local",
        "Windows Credential Manager (Local)",
        "credman",
        local_app_data.join("Microsoft").join("Credentials"),
        true,
        &["lsass.exe", "svchost.exe", "explorer.exe"],
    );
    push_vault(
        "win_vault_local",
        "Windows Vault Store (%LOCALAPPDATA%\\Microsoft\\Vault)",
        "credman",
        local_app_data.join("Microsoft").join("Vault"),
        true,
        &["lsass.exe", "svchost.exe", "explorer.exe"],
    );

    // 6. SSH, Cloud & Container Keys
    push_vault(
        "ssh_keys",
        "SSH Private Keys & Config (~/.ssh)",
        "ssh",
        user_profile.join(".ssh"),
        true,
        &[
            "ssh.exe",
            "ssh-agent.exe",
            "ssh-keygen.exe",
            "git.exe",
            "scp.exe",
            "sftp.exe",
            "code.exe",
            "ide-helper.exe",
            "cursor.exe",
        ],
    );
    push_vault(
        "aws_credentials",
        "AWS Credentials Vault (~/.aws)",
        "cloud",
        user_profile.join(".aws"),
        true,
        &["aws.exe", "python.exe", "code.exe", "ide-helper.exe"],
    );
    push_vault(
        "azure_cli",
        "Azure CLI Token Cache (~/.azure)",
        "cloud",
        user_profile.join(".azure"),
        true,
        &["az.cmd", "python.exe", "pwsh.exe", "code.exe"],
    );
    push_vault(
        "gcloud_config",
        "Google Cloud SDK Credentials (%APPDATA%\\gcloud)",
        "cloud",
        roaming_app_data.join("gcloud"),
        true,
        &["gcloud.cmd", "python.exe", "code.exe"],
    );
    push_vault(
        "kube_config",
        "Kubernetes Config Vault (~/.kube)",
        "cloud",
        user_profile.join(".kube"),
        true,
        &["kubectl.exe", "helm.exe", "code.exe"],
    );
    push_vault(
        "docker_config",
        "Docker Auth Config (~/.docker/config.json)",
        "docker",
        user_profile.join(".docker").join("config.json"),
        false,
        &["docker.exe", "com.docker.backend.exe", "docker desktop.exe"],
    );

    // 7. 2026 Dev / AI Agent Tokens & Editor Secret Stores
    push_vault(
        "claude_json",
        "Claude CLI Config (~/.claude.json)",
        "dev_ai",
        user_profile.join(".claude.json"),
        false,
        &["claude.exe", "node.exe", "code.exe"],
    );
    push_vault(
        "claude_dir",
        "Claude Code Credentials (~/.claude)",
        "dev_ai",
        user_profile.join(".claude"),
        true,
        &["claude.exe", "node.exe", "code.exe"],
    );
    push_vault(
        "claude_appdata",
        "Claude Desktop Store (%APPDATA%\\Claude)",
        "dev_ai",
        roaming_app_data.join("Claude"),
        true,
        &["claude.exe", "node.exe", "code.exe"],
    );
    push_vault(
        "cursor_dir",
        "Cursor AI Config (~/.cursor)",
        "dev_ai",
        user_profile.join(".cursor"),
        true,
        &["cursor.exe", "node.exe"],
    );
    push_vault(
        "cursor_state_db",
        "Cursor Global Storage (state.vscdb)",
        "dev_ai",
        roaming_app_data
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        false,
        &["cursor.exe"],
    );
    push_vault(
        "vscode_state_db",
        "VS Code Global Storage (state.vscdb)",
        "dev_ai",
        roaming_app_data
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        false,
        &["code.exe"],
    );
    push_vault(
        "gemini_dir",
        "Gemini CLI Credentials (~/.gemini)",
        "dev_ai",
        user_profile.join(".gemini"),
        true,
        &["node.exe", "gemini.exe", "code.exe"],
    );
    push_vault(
        "codex_dir",
        "Codex CLI Credentials (~/.codex)",
        "dev_ai",
        user_profile.join(".codex"),
        true,
        &["node.exe", "codex.exe", "code.exe"],
    );
    push_vault(
        "gh_cli_appdata",
        "GitHub CLI Hosts (%APPDATA%\\GitHub CLI\\hosts.yml)",
        "dev_ai",
        roaming_app_data.join("GitHub CLI").join("hosts.yml"),
        false,
        &["gh.exe", "git.exe", "code.exe"],
    );
    push_vault(
        "gh_cli_dotconfig",
        "GitHub CLI Hosts (~/.config/gh/hosts.yml)",
        "dev_ai",
        user_profile.join(".config").join("gh").join("hosts.yml"),
        false,
        &["gh.exe", "git.exe", "code.exe"],
    );
    push_vault(
        "npmrc_token",
        "npm Auth Token (~/.npmrc)",
        "dev_ai",
        user_profile.join(".npmrc"),
        false,
        &["node.exe", "npm.cmd", "code.exe"],
    );
    push_vault(
        "git_credentials",
        "Git Plaintext Credentials (~/.git-credentials)",
        "dev_ai",
        user_profile.join(".git-credentials"),
        false,
        &["git.exe", "git-credential-manager.exe", "code.exe"],
    );

    // 8. GnuPG, Crypto Wallets & Local Password Manager Vaults
    push_vault(
        "gnupg_keyring",
        "GnuPG Keyring (~/.gnupg)",
        "crypto",
        user_profile.join(".gnupg"),
        true,
        &[
            "gpg.exe",
            "gpg-agent.exe",
            "gpg2.exe",
            "git.exe",
            "kleopatra.exe",
        ],
    );
    push_vault(
        "exodus_wallet",
        "Exodus Crypto Wallet",
        "crypto",
        roaming_app_data.join("Exodus").join("exodus.wallet"),
        true,
        &["exodus.exe"],
    );
    push_vault(
        "electrum_wallets",
        "Electrum Crypto Wallets",
        "crypto",
        roaming_app_data.join("Electrum").join("wallets"),
        true,
        &["electrum.exe"],
    );
    push_vault(
        "onepassword_vault",
        "1Password Local Vault",
        "crypto",
        local_app_data.join("1Password"),
        true,
        &[
            "1password.exe",
            "1password-browser-support.exe",
            "op.exe",
        ],
    );
    push_vault(
        "bitwarden_vault",
        "Bitwarden Local Vault",
        "crypto",
        roaming_app_data.join("Bitwarden"),
        true,
        &["bitwarden.exe", "bw.exe"],
    );

    // Shallow metadata-only KeePass *.kdbx discovery
    let mut kdbx_paths = Vec::new();
    for folder in ["Documents", "Desktop", "Downloads"] {
        collect_shallow_kdbx(&user_profile.join(folder), 0, &mut kdbx_paths);
    }
    for (idx, kpath) in kdbx_paths.into_iter().enumerate() {
        let fname = kpath
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault.kdbx".to_string());
        push_vault(
            &format!("keepass_{idx}_{}", sanitize_slug(&fname)),
            &format!("KeePass Database ({fname})"),
            "crypto",
            kpath,
            false,
            &["keepass.exe", "keepassxc.exe"],
        );
    }

    vaults
}

// ============================================================================
// Native ReadDirectoryChangesW Notify Event Handler
// ============================================================================

type OwnerRunningFn = Arc<dyn Fn(&[String]) -> bool + Send + Sync>;

fn handle_notify_event(
    shared: &Arc<Mutex<GuardSharedState>>,
    on_alert: &Arc<dyn Fn(CredentialVaultAlert) + Send + Sync>,
    owner_is_running: &OwnerRunningFn,
    event: Event,
) {
    let event_op = match event.kind {
        EventKind::Create(_) => "created",
        EventKind::Modify(ModifyKind::Name(_)) => "renamed",
        EventKind::Modify(ModifyKind::Data(_)) | EventKind::Modify(ModifyKind::Any) => "modified",
        EventKind::Remove(_) => "deleted",
        _ => return,
    };

    for raw_path in event.paths {
        if raw_path.is_dir() {
            continue;
        }
        let clean_path = clean_display_path(&raw_path);
        if is_temp_or_journal_file(&clean_path) {
            continue;
        }
        let norm_path = normalize_win_path(&clean_path);
        if norm_path.is_empty() {
            continue;
        }

        let maybe_alert = {
            let Ok(mut guard) = shared.lock() else {
                return;
            };
            if !guard.enabled {
                return;
            }

            let Some((vault_idx, vault_name, vault_category, trusted_owners)) = guard
                .vaults
                .iter()
                .enumerate()
                .find(|(_, v)| vault_matches_path(v, &norm_path))
                .map(|(i, v)| {
                    (
                        i,
                        v.target.name.clone(),
                        v.target.category.clone(),
                        v.target.trusted_owners.clone(),
                    )
                })
            else {
                continue;
            };

            // Browser processes legitimately flush Local State / Cookies / Login Data while open;
            // suppress FS-only watcher noise when the browser owner is actively running (Kernel
            // SACL 4663 still enforces exact per-PID alerting & auto-suspension at all times!).
            if vault_category == "browser" && owner_is_running(&trusted_owners) {
                continue;
            }

            let now = Instant::now();
            if let Some(&prev) = guard.last_notify_ts.get(&norm_path) {
                if now.saturating_duration_since(prev) < NOTIFY_DEBOUNCE_WINDOW {
                    continue;
                }
            }
            guard.last_notify_ts.insert(norm_path.clone(), now);

            if guard.last_notify_ts.len() > 512 {
                let cutoff = NOTIFY_DEBOUNCE_WINDOW * 4;
                guard
                    .last_notify_ts
                    .retain(|_, ts| now.saturating_duration_since(*ts) < cutoff);
            }

            guard.alert_seq = guard.alert_seq.saturating_add(1);
            let seq = guard.alert_seq;
            let epoch_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);

            let risk_score = if vault_category == "profile99_honey_vault" {
                100.0
            } else {
                match event_op {
                    "deleted" | "renamed" => 85.0,
                    _ => 78.0,
                }
            };

            let alert = CredentialVaultAlert {
                id: format!("vault_notify_{epoch_ms}_{seq}"),
                ts: utc_now_iso(),
                vault_name: vault_name.clone(),
                vault_category: vault_category.clone(),
                file_path: clean_path.clone(),
                source: "notify_watcher".to_string(),
                pid: None,
                process_name: "FS Watcher (enable Kernel SACL 4663 for PID attribution)".to_string(),
                signature_status: "UNKNOWN".to_string(),
                auto_suspended: false,
                action_detail: format!(
                    "ReadDirectoryChangesW observed {event_op} event on protected vault {vault_name}"
                ),
                risk_score,
                mitre: mitre_for_category(&vault_category).to_string(),
            };

            if let Some(v) = guard.vaults.get_mut(vault_idx) {
                v.target.access_alerts = v.target.access_alerts.saturating_add(1);
            }
            if vault_category == "profile99_honey_vault" {
                guard.profile99_last_trip_ts = Some(alert.ts.clone());
            }
            guard.total_alerts = guard.total_alerts.saturating_add(1);
            if guard.recent_alerts.len() >= MAX_STORED_ALERTS {
                guard.recent_alerts.pop_back();
            }
            guard.recent_alerts.push_front(alert.clone());

            Some(alert)
        };

        if let Some(alert) = maybe_alert {
            let cb = Arc::clone(on_alert);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                cb(alert);
            }));
        }
    }
}

// ============================================================================
// Pure Path & Classification Helpers
// ============================================================================

fn mitre_for_category(category: &str) -> &'static str {
    match category.trim().to_ascii_lowercase().as_str() {
        "browser" | "crypto" | "dpapi" | "credman" | "profile99_honey_vault" => "T1555",
        "ssh" | "cloud" | "docker" | "dev_ai" => "T1552",
        _ => "T1552",
    }
}

fn clean_display_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    let stripped = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\??\"))
        .unwrap_or(&s);
    stripped.replace('/', "\\")
}

fn normalize_win_path(raw: &str) -> String {
    crate::engine::process_integrity::normalize_nt_device_path(raw)
        .trim_end_matches('\\')
        .to_string()
}

fn vault_matches_path(vault: &InternalVault, candidate_norm: &str) -> bool {
    if vault.norm_path.is_empty() || candidate_norm.is_empty() {
        return false;
    }
    if vault.is_dir_vault {
        if candidate_norm == vault.norm_path {
            return true;
        }
        let prefix = format!("{}\\", vault.norm_path);
        if !candidate_norm.starts_with(&prefix) {
            return false;
        }
        // For dev_ai directory vaults (~/.gemini, ~/.codex, ~/.cursor), ignore high-churn
        // IDE/agent session logs, transcripts, scratch files, and caches while keeping full
        // protection on auth tokens, JSON configs, keys, and SQLite credential stores.
        if vault.target.category == "dev_ai" {
            let rel = &candidate_norm[prefix.len()..];
            if is_dev_ai_non_credential_artifact(rel) {
                return false;
            }
        }
        true
    } else {
        candidate_norm == vault.norm_path
    }
}

fn is_dev_ai_non_credential_artifact(rel_norm: &str) -> bool {
    let base = extract_basename(rel_norm).to_ascii_lowercase();
    const PROTECTED_CREDENTIAL_FILES: &[&str] = &[
        "oauth_creds.json",
        "google_accounts.json",
        "settings.json",
        "credentials.json",
        "auth.json",
        "token.json",
        "mcp_config.json",
        ".env",
    ];
    if PROTECTED_CREDENTIAL_FILES.contains(&base.as_str()) {
        return false;
    }
    if base == "conversation_summaries.db" {
        return true;
    }
    let wrapped = format!("\\{rel_norm}\\");
    const IGNORED_SEGMENTS: &[&str] = &[
        "\\brain\\",
        "\\scratch\\",
        "\\logs\\",
        "\\.system_generated\\",
        "\\tmp\\",
        "\\temp\\",
        "\\cache\\",
        "\\sessions\\",
        "\\history\\",
        "\\conversations\\",
        "\\code_tracker\\",
        "\\annotations\\",
        "\\browser_recordings\\",
        "\\knowledge\\",
        "\\implicit\\",
        "\\extensions\\",
        "\\telemetry\\",
        "\\antigravity\\",
    ];
    if IGNORED_SEGMENTS.iter().any(|seg| wrapped.contains(seg)) {
        return true;
    }
    rel_norm.ends_with(".log")
        || rel_norm.ends_with(".jsonl")
        || rel_norm.ends_with(".pb")
        || rel_norm.ends_with(".png")
        || rel_norm.ends_with(".jpg")
        || rel_norm.ends_with(".md")
}

fn path_covers(armed_norm: &str, vault_norm: &str) -> bool {
    if armed_norm.is_empty() || vault_norm.is_empty() {
        return false;
    }
    vault_norm == armed_norm
        || vault_norm.starts_with(&format!("{armed_norm}\\"))
        || armed_norm.starts_with(&format!("{vault_norm}\\"))
}

fn extract_basename(path_or_name: &str) -> String {
    let trimmed = path_or_name
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/']);
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

fn is_temp_or_journal_file(path_str: &str) -> bool {
    let base = extract_basename(path_str).to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    base.starts_with("~$")
        || base.starts_with(".#")
        || base.ends_with('~')
        || base.ends_with(".tmp")
        || base.ends_with(".temp")
        || base.ends_with(".crdownload")
        || base.ends_with(".part")
        || base.ends_with(".lock")
        || base.ends_with(".bak")
        || base.ends_with("-journal")
        || base.ends_with("-wal")
        || base.ends_with("-shm")
        || base.contains(".tmp.")
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "tracebox_cred_guard_test_{tag}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    fn make_sacl_4663(pid: Option<u32>, process_name: &str, object_name: &str) -> SecuritySaclEvent {
        SecuritySaclEvent {
            id: "sacl_test_1".into(),
            event_id: 4663,
            event_name: "Object Access".into(),
            timestamp: utc_now_iso(),
            pid,
            process_name: process_name.into(),
            object_name: object_name.into(),
            access_mask: "0x1".into(),
            accesses: "ReadData".into(),
            user: "HOST\\User".into(),
            ..Default::default()
        }
    }

    #[test]
    fn real_discovery_on_windows_populates_vaults_safely() {
        let cfg_path = temp_path("discovery");
        let guard = CredentialVaultGuard::new(cfg_path.clone());
        let status = guard.get_status();

        assert!(status.enabled);
        assert!(status.auto_suspend_unauthorized);
        assert!(status.vaults.len() >= 12);
        assert!(status.vaults.iter().any(|v| v.id == "brave_login_data"));
        assert!(status.vaults.iter().any(|v| v.id == "chrome_login_data"));
        assert!(status.vaults.iter().any(|v| v.id == "ssh_keys"));
        assert!(status.vaults.iter().any(|v| v.id == "aws_credentials"));
        assert!(status.vaults.iter().any(|v| v.id == "kube_config"));
        assert!(status.vaults.iter().any(|v| v.id == "docker_config"));
        assert_eq!(
            status.discovered_vaults,
            status.vaults.iter().filter(|v| v.exists).count()
        );

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn trusted_owner_and_os_scanners_allowed_on_brave_login_data() {
        let cfg_path = temp_path("trusted");
        let allow_path = temp_path("trusted_allow");
        let guard = CredentialVaultGuard::new(cfg_path.clone());
        let allowlist = AllowlistEngine::new(allow_path.clone());

        let brave_login = guard
            .get_status()
            .vaults
            .into_iter()
            .find(|v| v.id == "brave_login_data")
            .expect("brave_login_data target should exist")
            .path;

        // Legitimate Brave process must be allowed
        let ev_brave = make_sacl_4663(
            Some(999_101),
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            &brave_login,
        );
        assert!(guard
            .evaluate_sacl_event(&ev_brave, 7777, &allowlist, &|_| (
                "SIGNED".into(),
                "Brave Software, Inc.".into()
            ))
            .is_none());

        // Windows Defender MsMpEng.exe must be ignored
        let ev_defender = make_sacl_4663(
            Some(999_102),
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            &brave_login,
        );
        assert!(guard
            .evaluate_sacl_event(&ev_defender, 7777, &allowlist, &|_| (
                "SIGNED".into(),
                "Microsoft Corporation".into()
            ))
            .is_none());

        // Own PID must be ignored
        let ev_self = make_sacl_4663(Some(7777), r"C:\Temp\stealer.exe", &brave_login);
        assert!(guard
            .evaluate_sacl_event(&ev_self, 7777, &allowlist, &|_| (
                "UNSIGNED".into(),
                String::new()
            ))
            .is_none());

        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&allow_path);
    }

    #[test]
    fn unauthorized_stealer_triggers_critical_t1555_and_t1552_alerts() {
        let cfg_path = temp_path("stealer");
        let allow_path = temp_path("stealer_allow");
        let guard = CredentialVaultGuard::new(cfg_path.clone());
        let allowlist = AllowlistEngine::new(allow_path.clone());

        let status = guard.get_status();
        let brave_login = status
            .vaults
            .iter()
            .find(|v| v.id == "brave_login_data")
            .expect("brave_login_data target")
            .path
            .clone();
        let ssh_dir = status
            .vaults
            .iter()
            .find(|v| v.id == "ssh_keys")
            .expect("ssh_keys target")
            .path
            .clone();
        let ssh_id_rsa = format!(r"{ssh_dir}\id_rsa");

        // 1. Stealer reading Brave Login Data -> CRITICAL T1555
        let ev_browser = make_sacl_4663(
            Some(999_991),
            r"C:\Users\Public\stealer.exe",
            &brave_login,
        );
        let alert_browser = guard
            .evaluate_sacl_event(&ev_browser, 7777, &allowlist, &|_| (
                "UNSIGNED".into(),
                String::new(),
            ))
            .expect("unauthorized stealer on Brave Login Data must alert");
        assert_eq!(alert_browser.mitre, "T1555");
        assert_eq!(alert_browser.risk_score, 99.0);
        assert_eq!(alert_browser.vault_category, "browser");
        assert_eq!(alert_browser.source, "sacl_4663");
        assert_eq!(alert_browser.process_name, "stealer.exe");

        // 2. Stealer reading ~/.ssh/id_rsa -> CRITICAL T1552
        let ev_ssh = make_sacl_4663(
            Some(999_992),
            r"C:\Users\Public\stealer.exe",
            &ssh_id_rsa,
        );
        let alert_ssh = guard
            .evaluate_sacl_event(&ev_ssh, 7777, &allowlist, &|_| (
                "UNSIGNED".into(),
                String::new(),
            ))
            .expect("unauthorized stealer on ~/.ssh/id_rsa must alert");
        assert_eq!(alert_ssh.mitre, "T1552");
        assert_eq!(alert_ssh.risk_score, 99.0);
        assert_eq!(alert_ssh.vault_category, "ssh");

        // 3. Trusted ssh.exe reading ~/.ssh/id_rsa -> allowed (None)
        let ev_ssh_ok = make_sacl_4663(
            Some(999_993),
            r"C:\Windows\System32\OpenSSH\ssh.exe",
            &ssh_id_rsa,
        );
        assert!(guard
            .evaluate_sacl_event(&ev_ssh_ok, 7777, &allowlist, &|_| (
                "SIGNED".into(),
                "Microsoft Corporation".into(),
            ))
            .is_none());

        assert_eq!(guard.get_status().total_alerts, 2);

        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&allow_path);
    }

    #[test]
    fn protected_pid_refuses_auto_suspend_while_raising_critical_alert() {
        let cfg_path = temp_path("protected");
        let allow_path = temp_path("protected_allow");
        let guard = CredentialVaultGuard::new(cfg_path.clone());
        let allowlist = AllowlistEngine::new(allow_path.clone());

        let brave_login = guard
            .get_status()
            .vaults
            .into_iter()
            .find(|v| v.id == "brave_login_data")
            .expect("brave_login_data target")
            .path;

        // explorer.exe is protected by blocker::is_protected_pid (and also test PID 4 / lsass.exe)
        let ev_protected = make_sacl_4663(
            Some(4),
            r"C:\Windows\System32\lsass.exe",
            &brave_login,
        );
        let alert = guard
            .evaluate_sacl_event(&ev_protected, 7777, &allowlist, &|_| (
                "SIGNED".into(),
                "Microsoft Corporation".into(),
            ))
            .expect("unauthorized protected PID should still emit CRITICAL alert");

        assert_eq!(alert.risk_score, 99.0);
        assert_eq!(alert.mitre, "T1555");
        assert!(!alert.auto_suspended);
        assert!(alert.action_detail.to_ascii_lowercase().contains("refused"));
        assert_eq!(guard.get_status().total_auto_suspended, 0);

        let _ = std::fs::remove_file(&cfg_path);
        let _ = std::fs::remove_file(&allow_path);
    }

    #[test]
    fn config_persistence_and_sacl_arming() {
        let cfg_path = temp_path("persist_sacl");
        let ssh_path = {
            let guard = CredentialVaultGuard::new(cfg_path.clone());
            let updated = guard.update_config(CredentialVaultConfigUpdate {
                enabled: Some(true),
                auto_suspend_unauthorized: Some(false),
            });
            assert!(updated.enabled);
            assert!(!updated.auto_suspend_unauthorized);

            let ssh_path = updated
                .vaults
                .iter()
                .find(|v| v.id == "ssh_keys")
                .expect("ssh_keys")
                .path
                .clone();
            guard.mark_sacl_armed(std::slice::from_ref(&ssh_path));
            let after_arm = guard.get_status();
            assert!(after_arm.sacl_armed_vaults >= 1);
            assert!(after_arm
                .vaults
                .iter()
                .any(|v| v.id == "ssh_keys" && v.sacl_armed));
            ssh_path
        };

        let reloaded = CredentialVaultGuard::new(cfg_path.clone());
        let st = reloaded.get_status();
        assert!(st.enabled);
        assert!(!st.auto_suspend_unauthorized);
        assert!(!ssh_path.is_empty());

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn f06_discovers_2026_vaults_metadata_only_in_isolated_temp_tree() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_f06_vaults_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_profile = root.join("User");
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");

        // Chrome Profile 1 + MetaMask wallet extension + Login Data For Account + Web Data
        let chrome_p1 = local_app_data
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Profile 1");
        std::fs::create_dir_all(
            chrome_p1
                .join("Local Extension Settings")
                .join("nkbihfbeogaeaoehlefnkodbefgpgknn"),
        )
        .unwrap();
        std::fs::write(chrome_p1.join("Login Data"), b"FAKE_METADATA_TEST").unwrap();
        std::fs::write(chrome_p1.join("Login Data For Account"), b"FAKE").unwrap();
        std::fs::write(chrome_p1.join("Web Data"), b"FAKE").unwrap();

        // DPAPI & CredMan
        std::fs::create_dir_all(roaming_app_data.join("Microsoft").join("Protect")).unwrap();
        std::fs::create_dir_all(local_app_data.join("Microsoft").join("Credentials")).unwrap();
        std::fs::create_dir_all(local_app_data.join("Microsoft").join("Vault")).unwrap();

        // 2026 Dev / AI tokens
        std::fs::write(user_profile.join(".claude.json"), b"DO_NOT_READ").unwrap();
        std::fs::create_dir_all(user_profile.join(".cursor")).unwrap();
        std::fs::create_dir_all(user_profile.join(".gemini")).unwrap();
        std::fs::create_dir_all(user_profile.join(".codex")).unwrap();
        std::fs::create_dir_all(roaming_app_data.join("Cursor").join("User").join("globalStorage"))
            .unwrap();
        std::fs::write(
            roaming_app_data
                .join("Cursor")
                .join("User")
                .join("globalStorage")
                .join("state.vscdb"),
            b"DO_NOT_READ",
        )
        .unwrap();
        std::fs::create_dir_all(user_profile.join(".config").join("gh")).unwrap();
        std::fs::write(
            user_profile.join(".config").join("gh").join("hosts.yml"),
            b"DO_NOT_READ",
        )
        .unwrap();
        std::fs::write(user_profile.join(".npmrc"), b"DO_NOT_READ").unwrap();
        std::fs::write(user_profile.join(".git-credentials"), b"DO_NOT_READ").unwrap();
        std::fs::create_dir_all(user_profile.join("Documents")).unwrap();
        std::fs::write(user_profile.join("Documents").join("secrets.kdbx"), b"KDBX").unwrap();

        let cfg_path = root.join("credential_guard.json");
        let guard = CredentialVaultGuard::new_with_roots(
            cfg_path,
            &user_profile,
            &local_app_data,
            &roaming_app_data,
        );
        let st = guard.get_status();

        for expected_id in [
            "chrome_profile_1_login_data",
            "chrome_profile_1_login_data_account",
            "chrome_profile_1_web_data",
            "chrome_profile_1_wallet_metamask",
            "dpapi_protect",
            "credman_local",
            "win_vault_local",
            "claude_json",
            "cursor_dir",
            "cursor_state_db",
            "gemini_dir",
            "codex_dir",
            "gh_cli_dotconfig",
            "npmrc_token",
            "git_credentials",
        ] {
            assert!(
                st.vaults.iter().any(|v| v.id == expected_id && v.exists),
                "expected vault '{expected_id}' to be discovered and exist"
            );
        }
        assert!(
            st.vaults
                .iter()
                .any(|v| v.id.starts_with("keepass_") && v.exists),
            "expected shallow *.kdbx vault discovery"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn f07_profile99_honey_vault_is_unlinked_schema_valid_and_zero_trust() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_f07_profile99_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_data = root.join("Chrome").join("User Data");
        std::fs::create_dir_all(&user_data).unwrap();

        let cfg_path = root.join("credential_guard.json");
        let allow_path = root.join("allowlist.json");
        let guard = CredentialVaultGuard::new_with_roots(
            cfg_path,
            &root.join("User"),
            &root.join("Local"),
            &root.join("Roaming"),
        );
        let allowlist = AllowlistEngine::new(allow_path);

        let p99 = guard
            .arm_profile99_in_dir(&user_data, "chrome")
            .expect("arm profile 99");
        assert!(p99.armed);
        assert!(p99.local_state_untouched);
        assert!(
            !user_data.join("Local State").exists(),
            "arming Profile 99 MUST NOT create or touch Local State"
        );

        // Verify SQLite schemas are genuine and readable via SQLITE_OPEN_READ_ONLY
        for (rel, table) in [
            ("Profile 99/Login Data", "logins"),
            ("Profile 99/Web Data", "credit_cards"),
            ("Profile 99/Network/Cookies", "cookies"),
        ] {
            let db_path = user_data.join(rel);
            let conn = rusqlite::Connection::open_with_flags(
                &db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .expect("valid SQLite DB");
            let cnt: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .expect("table exists and has decoy row");
            assert!(cnt >= 1, "{rel} should contain synthetic decoy row");
        }

        // Verify zero-trust: even signed chrome.exe triggers CRITICAL risk 100.0 & is NEVER suppressed
        let st = guard.get_status();
        let p99_login = st
            .vaults
            .iter()
            .find(|v| v.id == "profile99_login_data")
            .expect("profile99_login_data registered");
        assert!(p99_login.trusted_owners.is_empty());
        assert_eq!(p99_login.category, "profile99_honey_vault");

        let ev_chrome = make_sacl_4663(
            Some(999_888),
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            &p99_login.path,
        );
        let alert = guard
            .evaluate_sacl_event(&ev_chrome, 7777, &allowlist, &|_| (
                "SIGNED".into(),
                "Google LLC".into(),
            ))
            .expect("even signed chrome.exe MUST trigger Profile 99 alert");
        assert_eq!(alert.risk_score, 100.0);
        assert_eq!(alert.mitre, "T1555");
        assert_eq!(alert.vault_category, "profile99_honey_vault");

        let det = crate::engine::types::LiveDetection {
            det_type: alert.vault_category.clone(),
            category: alert.vault_category.clone(),
            process_name: Some("chrome.exe".into()),
            title: "Profile 99 Honey Vault Triggered".into(),
            ..Default::default()
        };
        assert!(
            !allowlist.is_detection_suppressed(&det),
            "profile99_honey_vault must NEVER be suppressed by AllowlistEngine"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    fn to_real_nt_device_path(dos_path: &str) -> String {
        let norm_dos = crate::engine::process_integrity::normalize_dos_path(dos_path);
        let map = crate::engine::process_integrity::current_device_to_dos_map();
        for (dev, dos) in &map {
            if let Some(rest) = norm_dos.strip_prefix(dos.as_str()) {
                if rest.is_empty() || rest.starts_with('\\') {
                    return format!("{dev}{rest}");
                }
            }
        }
        panic!("Unable to map DOS path '{dos_path}' to NT device path using {map:?}");
    }

    #[test]
    fn regression_etw_nt_device_path_matches_vault_and_profile99() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_reg_nt_path_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_profile = root.join("User");
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");
        let chrome_user_data = local_app_data.join("Google").join("Chrome").join("User Data");
        let chrome_default = chrome_user_data.join("Default");
        std::fs::create_dir_all(&chrome_default).unwrap();
        std::fs::write(chrome_default.join("Login Data"), b"SQLite format 3\0").unwrap();

        let guard = CredentialVaultGuard::new_with_roots(
            root.join("credential_guard.json"),
            &user_profile,
            &local_app_data,
            &roaming_app_data,
        );
        let allowlist = AllowlistEngine::new(root.join("allowlist.json"));
        let gate = ProcessIntegrityGate::new();

        let p99 = guard
            .arm_profile99_in_dir(&chrome_user_data, "chrome")
            .expect("arm profile 99");
        assert!(p99.armed);

        let st = guard.get_status();
        let chrome_login = st
            .vaults
            .iter()
            .find(|v| v.id == "chrome_login_data")
            .expect("chrome_login_data")
            .path
            .clone();
        let p99_login = st
            .vaults
            .iter()
            .find(|v| v.id == "profile99_login_data")
            .expect("profile99_login_data")
            .path
            .clone();

        let nt_chrome_login = to_real_nt_device_path(&chrome_login);
        assert!(nt_chrome_login.starts_with(r"\device\"));
        assert!(
            guard.might_match_path(&nt_chrome_login),
            "might_match_path must match real NT device path '{nt_chrome_login}'"
        );
        let alert = guard
            .evaluate_etw_file_event(
                999_123,
                r"C:\Temp\stealer.exe",
                &nt_chrome_login,
                "create",
                7777,
                &allowlist,
                &gate,
            )
            .expect("evaluate_etw_file_event must alert on real NT device path");
        assert_eq!(alert.mitre, "T1555");
        assert_eq!(alert.risk_score, 99.0);
        assert_eq!(alert.source, "etw_file_create");

        let nt_p99_login = to_real_nt_device_path(&p99_login);
        assert!(guard.might_match_path(&nt_p99_login));
        let p99_alert = guard
            .evaluate_etw_file_event(
                999_124,
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                &nt_p99_login,
                "create",
                7777,
                &allowlist,
                &gate,
            )
            .expect("Profile 99 must alert on real NT device path");
        assert_eq!(p99_alert.risk_score, 100.0);
        assert_eq!(p99_alert.vault_category, "profile99_honey_vault");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_sacl_4663_missing_pid_spoof_rejected_by_gate() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_reg_sacl_nopid_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_profile = root.join("User");
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");
        let chrome_default = local_app_data
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default");
        std::fs::create_dir_all(&chrome_default).unwrap();
        std::fs::write(chrome_default.join("Login Data"), b"FAKE").unwrap();

        let guard = CredentialVaultGuard::new_with_roots(
            root.join("credential_guard.json"),
            &user_profile,
            &local_app_data,
            &roaming_app_data,
        );
        let allowlist = AllowlistEngine::new(root.join("allowlist.json"));
        let gate = ProcessIntegrityGate::new();

        let chrome_login = guard
            .get_status()
            .vaults
            .into_iter()
            .find(|v| v.id == "chrome_login_data")
            .expect("chrome_login_data")
            .path;

        let ev_spoof = make_sacl_4663(None, r"C:\Temp\chrome.exe", &chrome_login);
        let alert = guard
            .evaluate_sacl_event_with_gate(
                &ev_spoof,
                7777,
                &allowlist,
                &|_| (String::new(), String::new()),
                Some(&gate),
            )
            .expect("missing-PID spoof C:\\Temp\\chrome.exe MUST NOT be suppressed");
        assert_eq!(alert.risk_score, 99.0);
        assert_eq!(alert.mitre, "T1555");
        assert_eq!(alert.signature_status, "UNTRUSTED");
        assert!(alert.action_detail.contains("Trusted-Owner Gate FAILED"));

        let ev_bare = make_sacl_4663(None, "chrome.exe", &chrome_login);
        assert!(
            guard
                .evaluate_sacl_event_with_gate(
                    &ev_bare,
                    7777,
                    &allowlist,
                    &|_| (String::new(), String::new()),
                    Some(&gate),
                )
                .is_some(),
            "missing-PID bare basename chrome.exe MUST NOT be suppressed"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_etw_file_event_empty_exe_resolves_live_process_image() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_reg_etw_empty_exe_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_profile = root.join("User");
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");
        let chrome_default = local_app_data
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default");
        std::fs::create_dir_all(&chrome_default).unwrap();
        std::fs::write(chrome_default.join("Login Data"), b"FAKE").unwrap();

        let guard = CredentialVaultGuard::new_with_roots(
            root.join("credential_guard.json"),
            &user_profile,
            &local_app_data,
            &roaming_app_data,
        );
        let allowlist = AllowlistEngine::new(root.join("allowlist.json"));
        let gate = ProcessIntegrityGate::new();

        let chrome_login = guard
            .get_status()
            .vaults
            .into_iter()
            .find(|v| v.id == "chrome_login_data")
            .expect("chrome_login_data")
            .path;

        let self_pid = std::process::id();
        let fake_own_pid = self_pid.wrapping_add(1000);
        let expected_exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_default();
        assert!(!expected_exe_name.is_empty());

        let alert = guard
            .evaluate_etw_file_event(
                self_pid,
                "",
                &chrome_login,
                "create",
                fake_own_pid,
                &allowlist,
                &gate,
            )
            .expect("empty process_exe with live PID should resolve image path and emit alert");
        assert!(!alert.process_name.is_empty());
        assert!(
            alert.process_name.eq_ignore_ascii_case(&expected_exe_name),
            "expected resolved process_name '{}', got '{}'",
            expected_exe_name,
            alert.process_name
        );
        assert!(!alert.auto_suspended, "current PID must be protected from auto-suspend");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_utf8_paths_no_panic_in_might_match_and_sacl_gate() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_reg_utf8_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let user_profile = root.join("Jé");
        let local_app_data = user_profile.join("AppData").join("Local");
        let roaming_app_data = user_profile.join("AppData").join("Roaming");
        let chrome_default = local_app_data
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default");
        std::fs::create_dir_all(&chrome_default).unwrap();
        std::fs::write(chrome_default.join("Login Data"), b"FAKE").unwrap();

        let guard = CredentialVaultGuard::new_with_roots(
            root.join("credential_guard.json"),
            &user_profile,
            &local_app_data,
            &roaming_app_data,
        );
        let allowlist = AllowlistEngine::new(root.join("allowlist.json"));
        let gate = ProcessIntegrityGate::new();

        let utf8_chrome_vault = guard
            .get_status()
            .vaults
            .into_iter()
            .find(|v| v.id == "chrome_login_data")
            .expect("chrome_login_data")
            .path;

        assert!(guard.might_match_path(&utf8_chrome_vault));
        for probe in [
            r"C:\Users\Jé\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Tmp\日本語",
            r"C:\Tmp\日",
            "éééééé",
            r"\\server\ééchrome.exe",
        ] {
            let _ = guard.might_match_path(probe);
            let ev = make_sacl_4663(None, probe, &utf8_chrome_vault);
            let alert = guard
                .evaluate_sacl_event_with_gate(
                    &ev,
                    7777,
                    &allowlist,
                    &|_| (String::new(), String::new()),
                    Some(&gate),
                )
                .expect("unauthorized missing-PID UTF-8 process access must alert without panic");
            assert_eq!(alert.risk_score, 99.0);
        }

        // Also test missing-PID trusted owner basename with multi-byte UTF-8 paths (exercises Gate 1 missing-PID branch)
        for spoof_proc in [
            r"C:\Users\Jé\chrome.exe",
            r"\\server\éé\chrome.exe",
            r"éééééé\chrome.exe",
        ] {
            let ev = make_sacl_4663(None, spoof_proc, &utf8_chrome_vault);
            let alert = guard
                .evaluate_sacl_event_with_gate(
                    &ev,
                    7777,
                    &allowlist,
                    &|_| (String::new(), String::new()),
                    Some(&gate),
                )
                .expect("missing-PID UTF-8 chrome.exe spoof must be rejected without panic");
            assert_eq!(alert.risk_score, 99.0);
            assert!(alert.action_detail.contains("Trusted-Owner Gate FAILED"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn t5_profile99_rejects_parent_traversal_and_unc_paths() {
        for bad in [
            r"..\outside_p99",
            r"C:\Temp\a\..\b",
            r"\\127.0.0.1\c$\temp",
            r"\\?\C:\Temp\p99",
            r"\\.\pipe\p99",
            r"//evil/share",
            "relative_dir_only",
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files\Evil",
        ] {
            let res = resolve_browser_user_data_dir("chrome", Some(bad));
            assert!(res.is_err(), "Profile 99 custom_dir '{bad}' MUST be rejected");
        }

        let valid_tmp = std::env::temp_dir().join("tracebox_p99_valid_check");
        let ok = resolve_browser_user_data_dir("chrome", Some(&valid_tmp.to_string_lossy()));
        assert!(ok.is_ok(), "normal TempDir path must still succeed: {ok:?}");
    }

    #[test]
    fn t5_profile99_rejects_win32_trailing_dot_space_and_83_aliases() {
        for bad in [
            r"C:\Windows.\p99_test",
            r"C:\Windows \p99_test",
            r"C:\Program Files.\p99_test",
            r"C:\Progra~1\p99_test",
            r"C:\Progra~2\p99_test",
            r"C:\ProgramData.\p99_test",
            r"C:\$Recycle.Bin.\p99_test",
            r"C:\Temp\trailing_dot.\p99_test",
            r"C:\Temp\trailing_space \p99_test",
        ] {
            let res = resolve_browser_user_data_dir("chrome", Some(bad));
            assert!(
                res.is_err(),
                "Win32 alias/trailing-dot/8.3 custom_dir '{bad}' MUST be rejected"
            );
        }

        let valid_tmp = std::env::temp_dir().join("tracebox_p99_r2_valid_check");
        let ok = resolve_browser_user_data_dir("chrome", Some(&valid_tmp.to_string_lossy()));
        assert!(ok.is_ok(), "normal TempDir path must still succeed: {ok:?}");
    }

    #[test]
    fn dev_ai_dir_vault_ignores_session_logs_but_catches_oauth_creds() {
        let vault = InternalVault {
            target: VaultTarget {
                id: "gemini_dir".to_string(),
                name: "Gemini CLI Credentials (~/.gemini)".to_string(),
                category: "dev_ai".to_string(),
                path: r"C:\Users\Analyst\.gemini".to_string(),
                exists: true,
                watched: true,
                sacl_armed: false,
                trusted_owners: vec!["node.exe".to_string()],
                access_alerts: 0,
            },
            norm_path: normalize_win_path(r"C:\Users\Analyst\.gemini"),
            is_dir_vault: true,
        };
        assert!(vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\oauth_creds.json")
        ));
        assert!(vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\google_accounts.json")
        ));
        assert!(vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\settings.json")
        ));
        assert!(vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\antigravity\mcp_config.json")
        ));
        assert!(!vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\antigravity\conversation_summaries.db")
        ));
        assert!(!vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\antigravity\session_state.db")
        ));
        assert!(!vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\ide\brain\conv1\logs\transcript.jsonl")
        ));
        assert!(!vault_matches_path(
            &vault,
            &normalize_win_path(r"C:\Users\Analyst\.gemini\ide\scratch\temp.log")
        ));
    }
}
