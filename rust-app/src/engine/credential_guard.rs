use crate::engine::allowlist::AllowlistEngine;
use crate::engine::blocker::{is_protected_pid, suspend_pid};
use crate::engine::types::{
    utc_now_iso, CredentialVaultAlert, CredentialVaultConfigUpdate, CredentialVaultStatus,
    SecuritySaclEvent, VaultTarget,
};
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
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
struct InternalVault {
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

        let vaults = discover_host_vaults();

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
        owner_is_running: Arc<dyn Fn(&[String]) -> bool + Send + Sync>,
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
        if ev.event_id != 4663 {
            return None;
        }
        if ev.pid == Some(own_pid) {
            return None;
        }
        if ev.object_name.trim().is_empty() {
            return None;
        }

        let proc_base = extract_basename(&ev.process_name);
        let proc_base_l = proc_base.to_ascii_lowercase();
        if IGNORED_OS_PROCESSES.contains(&proc_base_l.as_str()) {
            return None;
        }

        let norm_obj = normalize_win_path(&ev.object_name);
        if norm_obj.is_empty() {
            return None;
        }

        // Lookup vault match & policy under short lock (never hold lock across suspend_pid!)
        let (vault_idx, vault_name, vault_category, auto_suspend_enabled, seq) = {
            let mut guard = self.state.lock().ok()?;
            if !guard.enabled {
                return None;
            }
            let (idx, vault_name, vault_category) = {
                let (idx, vault) = guard
                    .vaults
                    .iter()
                    .enumerate()
                    .find(|(_, v)| vault_matches_path(v, &norm_obj))?;

                if vault
                    .target
                    .trusted_owners
                    .iter()
                    .any(|owner| owner.eq_ignore_ascii_case(&proc_base_l))
                {
                    return None;
                }

                (idx, vault.target.name.clone(), vault.target.category.clone())
            };

            guard.alert_seq = guard.alert_seq.saturating_add(1);
            (
                idx,
                vault_name,
                vault_category,
                guard.auto_suspend_unauthorized,
                guard.alert_seq,
            )
        };

        let mitre = mitre_for_category(&vault_category);

        let (raw_sig_status, raw_signer) = match ev.pid {
            Some(pid) => proc_sig_lookup(pid),
            None => (String::new(), String::new()),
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
            ev.process_name.trim().to_string()
        } else {
            proc_base.clone()
        };

        let (auto_suspended, action_detail) = if !auto_suspend_enabled {
            (
                false,
                format!(
                    "CRITICAL: Unauthorized SACL 4663 access to {} by {}{} (auto-suspend disabled by policy)",
                    vault_name, display_proc, signer_suffix
                ),
            )
        } else if let Some(pid) = ev.pid {
            if is_protected_pid(pid, &proc_base, &ev.process_name) {
                (
                    false,
                    format!(
                        "CRITICAL: Unauthorized SACL 4663 access to {} by protected OS/security PID {} ({}){} — auto-suspend refused by safety guardrail",
                        vault_name, pid, display_proc, signer_suffix
                    ),
                )
            } else if allowlist.is_process_allowed(&proc_base, &ev.process_name) {
                (
                    false,
                    format!(
                        "CRITICAL: Unauthorized SACL 4663 access to {} by allowlisted process {} (PID {}){} — alert raised without auto-suspend",
                        vault_name, display_proc, pid, signer_suffix
                    ),
                )
            } else {
                let reason = format!(
                    "Unauthorized infostealer credential vault access to {} ({})",
                    vault_name, ev.object_name
                );
                match suspend_pid(pid, &reason) {
                    Ok(ctrl) => (
                        true,
                        format!(
                            "{}{}",
                            ctrl.message.unwrap_or_else(|| format!(
                                "Auto-suspended unauthorized PID {pid} ({display_proc}) accessing {vault_name}"
                            )),
                            signer_suffix
                        ),
                    ),
                    Err(err) => (
                        false,
                        format!(
                            "CRITICAL: Unauthorized SACL 4663 access to {} by {} (PID {}){} — auto-suspend attempted: {}",
                            vault_name, display_proc, pid, signer_suffix, err
                        ),
                    ),
                }
            }
        } else {
            (
                false,
                format!(
                    "CRITICAL: Unauthorized SACL 4663 access to {} by {}{} (no PID attributed)",
                    vault_name, display_proc, signer_suffix
                ),
            )
        };

        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        let alert = CredentialVaultAlert {
            id: format!("vault_sacl_{epoch_ms}_{seq}"),
            ts: if ev.timestamp.trim().is_empty() {
                utc_now_iso()
            } else {
                ev.timestamp.clone()
            },
            vault_name,
            vault_category,
            file_path: ev.object_name.clone(),
            source: "sacl_4663".to_string(),
            pid: ev.pid,
            process_name: display_proc,
            signature_status,
            auto_suspended,
            action_detail,
            risk_score: 99.0,
            mitre: mitre.to_string(),
        };

        if let Ok(mut guard) = self.state.lock() {
            if let Some(v) = guard.vaults.get_mut(vault_idx) {
                v.target.access_alerts = v.target.access_alerts.saturating_add(1);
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

fn discover_host_vaults() -> Vec<InternalVault> {
    let user_profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
    let roaming_app_data = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));

    let mut vaults = Vec::new();

    let push_vault = |list: &mut Vec<InternalVault>,
                      id: &str,
                      name: &str,
                      category: &str,
                      path: PathBuf,
                      is_dir_vault: bool,
                      trusted: &[&str]| {
        let exists = path.exists();
        let display_path = clean_display_path(&path);
        let norm_path = normalize_win_path(&display_path);
        list.push(InternalVault {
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

    // 1. Brave Browser
    let brave_base = local_app_data
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data");
    push_vault(
        &mut vaults,
        "brave_local_state",
        "Brave Browser — Local State (DPAPI Key)",
        "browser",
        brave_base.join("Local State"),
        false,
        &["brave.exe"],
    );
    push_vault(
        &mut vaults,
        "brave_login_data",
        "Brave Browser — Login Data",
        "browser",
        brave_base.join("Default").join("Login Data"),
        false,
        &["brave.exe"],
    );
    push_vault(
        &mut vaults,
        "brave_cookies",
        "Brave Browser — Network Cookies",
        "browser",
        brave_base.join("Default").join("Network").join("Cookies"),
        false,
        &["brave.exe"],
    );

    // 2. Google Chrome
    let chrome_base = local_app_data
        .join("Google")
        .join("Chrome")
        .join("User Data");
    push_vault(
        &mut vaults,
        "chrome_local_state",
        "Google Chrome — Local State (DPAPI Key)",
        "browser",
        chrome_base.join("Local State"),
        false,
        &["chrome.exe"],
    );
    push_vault(
        &mut vaults,
        "chrome_login_data",
        "Google Chrome — Login Data",
        "browser",
        chrome_base.join("Default").join("Login Data"),
        false,
        &["chrome.exe"],
    );
    push_vault(
        &mut vaults,
        "chrome_cookies",
        "Google Chrome — Network Cookies",
        "browser",
        chrome_base.join("Default").join("Network").join("Cookies"),
        false,
        &["chrome.exe"],
    );

    // 3. Microsoft Edge
    let edge_base = local_app_data
        .join("Microsoft")
        .join("Edge")
        .join("User Data");
    push_vault(
        &mut vaults,
        "edge_local_state",
        "Microsoft Edge — Local State (DPAPI Key)",
        "browser",
        edge_base.join("Local State"),
        false,
        &["msedge.exe", "msedgewebview2.exe"],
    );
    push_vault(
        &mut vaults,
        "edge_login_data",
        "Microsoft Edge — Login Data",
        "browser",
        edge_base.join("Default").join("Login Data"),
        false,
        &["msedge.exe", "msedgewebview2.exe"],
    );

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
                if logins.exists() || key4.exists() {
                    let pname = pdir
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "profile".to_string());
                    let slug = sanitize_slug(&pname);
                    push_vault(
                        &mut vaults,
                        &format!("firefox_{slug}_logins"),
                        &format!("Firefox ({pname}) — logins.json"),
                        "browser",
                        logins,
                        false,
                        &["firefox.exe"],
                    );
                    push_vault(
                        &mut vaults,
                        &format!("firefox_{slug}_key4"),
                        &format!("Firefox ({pname}) — key4.db"),
                        "browser",
                        key4,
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
            &mut vaults,
            "firefox_profiles",
            "Firefox Profiles — logins.json / key4.db",
            "browser",
            ff_profiles_dir,
            true,
            &["firefox.exe"],
        );
    }

    // 5. SSH Keys
    push_vault(
        &mut vaults,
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
            "antigravity.exe",
            "cursor.exe",
        ],
    );

    // 6. AWS Credentials
    push_vault(
        &mut vaults,
        "aws_credentials",
        "AWS Credentials Vault (~/.aws)",
        "cloud",
        user_profile.join(".aws"),
        true,
        &["aws.exe", "python.exe", "code.exe", "antigravity.exe"],
    );

    // 7. Kubernetes Config
    push_vault(
        &mut vaults,
        "kube_config",
        "Kubernetes Config Vault (~/.kube)",
        "cloud",
        user_profile.join(".kube"),
        true,
        &["kubectl.exe", "helm.exe", "code.exe"],
    );

    // 8. Docker Auth Config
    push_vault(
        &mut vaults,
        "docker_config",
        "Docker Auth Config (~/.docker/config.json)",
        "docker",
        user_profile.join(".docker").join("config.json"),
        false,
        &["docker.exe", "com.docker.backend.exe", "docker desktop.exe"],
    );

    // 9. GnuPG, Crypto Wallets & Local Password Manager Vaults
    push_vault(
        &mut vaults,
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
        &mut vaults,
        "exodus_wallet",
        "Exodus Crypto Wallet",
        "crypto",
        roaming_app_data.join("Exodus").join("exodus.wallet"),
        true,
        &["exodus.exe"],
    );
    push_vault(
        &mut vaults,
        "electrum_wallets",
        "Electrum Crypto Wallets",
        "crypto",
        roaming_app_data.join("Electrum").join("wallets"),
        true,
        &["electrum.exe"],
    );
    push_vault(
        &mut vaults,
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
        &mut vaults,
        "bitwarden_vault",
        "Bitwarden Local Vault",
        "crypto",
        roaming_app_data.join("Bitwarden"),
        true,
        &["bitwarden.exe", "bw.exe"],
    );

    vaults
}

// ============================================================================
// Native ReadDirectoryChangesW Notify Event Handler
// ============================================================================

fn handle_notify_event(
    shared: &Arc<Mutex<GuardSharedState>>,
    on_alert: &Arc<dyn Fn(CredentialVaultAlert) + Send + Sync>,
    owner_is_running: &Arc<dyn Fn(&[String]) -> bool + Send + Sync>,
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

            let risk_score = match event_op {
                "deleted" | "renamed" => 85.0,
                _ => 78.0,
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
        "browser" | "crypto" => "T1555",
        "ssh" | "cloud" | "docker" => "T1552",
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
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn vault_matches_path(vault: &InternalVault, candidate_norm: &str) -> bool {
    if vault.norm_path.is_empty() || candidate_norm.is_empty() {
        return false;
    }
    if vault.is_dir_vault {
        candidate_norm == vault.norm_path
            || candidate_norm.starts_with(&format!("{}\\", vault.norm_path))
    } else {
        candidate_norm == vault.norm_path
    }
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
    let trimmed = path_or_name.trim().trim_matches('"');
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
}
