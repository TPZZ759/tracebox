pub mod ai_soc;
pub mod allowlist;
pub mod bench;
pub mod blocker;
pub mod byovd;
pub mod canary;
pub mod credential_guard;
pub mod edr_telemetry;
pub mod etw;
pub mod forensic_export;
pub mod gpu_compute;
pub mod memory_yara;
pub mod ml_classifier;
pub mod netpulse;
pub mod persistence;
pub mod pktmon;
pub mod process;
pub mod process_integrity;
pub mod provenance;
pub mod quic_dpi;
pub mod sensor_backend;
pub mod sigma;
pub mod sigmerge;
pub mod split_proxy;
pub mod store;
pub mod surveillance_guard;
pub mod sysmon;
pub mod toast;
pub mod types;
pub mod wfp;
pub mod wire_dpi;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::engine::ai_soc::default_llm_bridge_status;
use crate::engine::allowlist::AllowlistEngine;
use crate::engine::blocker::{
    evaluate_dns_entries, evaluate_listening_ports, evaluate_processes,
    handle_firewall_rule_with_wfp, is_protected_pid, kill_pid, resume_pid, run_canary_touch_probe,
    spawn_unauthorized_exec_probe_marker, suspend_pid,
};
use crate::engine::byovd::ByovdHunter;
use crate::engine::canary::{default_canary_dir, LiveCanaryWatcher};
use crate::engine::credential_guard::{resolve_browser_user_data_dir, CredentialVaultGuard};
use crate::engine::etw::EtwSpine;
use crate::engine::gpu_compute::{apply_background_ecore_priority, GpuComputeEngine};
use crate::engine::memory_yara::{
    scan_priority_processes_with_gpu, scan_process_memory_with_gpu, AntiEvasionMonitor, YaraXEngine,
};
use crate::engine::ml_classifier::InlineMlEngine;
use crate::engine::netpulse::{collect_dns_cache, NetPulseVaultReader};
use crate::engine::persistence::PersistenceHunter;
use crate::engine::process::{
    check_malwarebazaar_hash, detect_host_info, evaluate_lineage_risk, inspect_binaries_batch,
    LiveProcessMonitor, ProcessSample,
};
use crate::engine::process_integrity::ProcessIntegrityGate;
use crate::engine::provenance::CausalProvenanceGraph;
use crate::engine::sensor_backend::SensorBackendManager;
use crate::engine::sigma::LiveSigmaEngine;
use crate::engine::sigmerge::{sanitize_r5_text, SigmergeEngine};
use crate::engine::split_proxy::SplitProxyManager;
use crate::engine::store::{LiveStore, OffHostAlertDispatcher};
use crate::engine::surveillance_guard::SurveillanceGuard;
use crate::engine::sysmon::{
    collect_kernel_posture, collect_windows_event_logs, query_sysmon_events,
    read_security_sacl_tail, start_sysmon_push_subscription,
};
use crate::engine::toast::WindowsToastNotifier;
use crate::engine::types::*;
use crate::engine::wfp::WfpManager;
use crate::engine::wire_dpi::WireDpiSniffer;

static INTERNAL_CHILD_PIDS: OnceLock<Mutex<VecDeque<u32>>> = OnceLock::new();
const MAX_TRACKED_INTERNAL_CHILD_PIDS: usize = 256;

/// Records a short-lived helper child PID spawned internally by `tracebox.exe`
/// (e.g. persistence posture query or Windows toast notification) so ETW, Sysmon,
/// Sigma, ML, and Provenance pipelines never self-alert on Tracebox's own telemetry.
pub(crate) fn register_internal_child_pid(pid: u32) {
    if pid <= 4 {
        return;
    }
    let q_lock = INTERNAL_CHILD_PIDS.get_or_init(|| Mutex::new(VecDeque::with_capacity(64)));
    if let Ok(mut q) = q_lock.lock() {
        if !q.contains(&pid) {
            if q.len() >= MAX_TRACKED_INTERNAL_CHILD_PIDS {
                q.pop_front();
            }
            q.push_back(pid);
        }
    }
}

pub(crate) fn is_internal_child_pid(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    let Some(q_lock) = INTERNAL_CHILD_PIDS.get() else {
        return false;
    };
    q_lock.lock().map(|q| q.contains(&pid)).unwrap_or(false)
}

fn contains_canary_or_probe_marker(low: &str) -> bool {
    low.contains("tracebox-canary")
        || low.contains("tracebox_live_exfil_probe")
        || low.contains("tracebox_sim_exfil_worker")
}

fn contains_internal_script_marker(low: &str) -> bool {
    const INTERNAL_MARKERS: &[&str] = &[
        "get-dnsclientcache",
        "get-authenticodesignature",
        "win32_deviceguard",
        "security-tail-daemon.ps1",
        "tracebox.security.monitor",
    ];
    INTERNAL_MARKERS.iter().any(|m| low.contains(m))
}

/// Returns `true` if a command line or PowerShell script block belongs strictly to
/// Tracebox's own internal read-only posture queries or native toast notifier
/// (including UTF-16LE Base64 `-EncodedCommand` payloads). Deliberate canary/exfil
/// probes and arbitrary encoded scripts always return `false`.
pub(crate) fn is_tracebox_internal_script(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    let low = text.to_ascii_lowercase();
    if contains_canary_or_probe_marker(&low) {
        return false;
    }
    if contains_internal_script_marker(&low) {
        return true;
    }
    if low.contains("-encodedcommand") || low.contains(" -enc ") || low.contains(" -ec ") {
        let deobf = crate::engine::ml_classifier::deobfuscate_cmdline(text);
        let dec_low = deobf.combined_text.to_ascii_lowercase();
        if !contains_canary_or_probe_marker(&dec_low) && contains_internal_script_marker(&dec_low) {
            return true;
        }
    }
    false
}

fn expand_windows_env_vars(raw: &str) -> String {
    let mut out = raw.trim().to_string();
    for var in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"] {
        let token = format!("%{var}%");
        if let Some(val) = std::env::var_os(var) {
            let val_str = val.to_string_lossy();
            // Case-insensitive replacement for %VAR%
            let lower_out = out.to_ascii_lowercase();
            let lower_tok = token.to_ascii_lowercase();
            if let Some(pos) = lower_out.find(&lower_tok) {
                out.replace_range(pos..pos + token.len(), &val_str);
            }
        }
    }
    out
}

/// Resolves the project/data root directory so `tracebox.exe` works both
/// inside the repository tree AND when copied standalone to any directory.
pub fn resolve_project_root() -> PathBuf {
    if let Ok(env_root) = std::env::var("TRACEBOX_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let _ = std::fs::create_dir_all(&p);
            return p;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..5 {
            if let Some(dir) = cur {
                if dir.join("rules").join("sigma").exists() || dir.join("rust-app").exists() {
                    return dir;
                }
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("rules").join("sigma").exists() || cwd.join("rust-app").exists() {
            return cwd;
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub struct TraceboxEngine {
    pub project_root: PathBuf,
    pub canary_dir: PathBuf,
    pub own_pid: u32,
    #[allow(dead_code)]
    pub started_at: Instant,
    pub store: Arc<LiveStore>,
    pub alerting: Arc<OffHostAlertDispatcher>,
    pub process_monitor: Arc<Mutex<LiveProcessMonitor>>,
    pub canary: Arc<LiveCanaryWatcher>,
    pub netpulse: Arc<NetPulseVaultReader>,
    pub yarax: Arc<YaraXEngine>,
    pub sigma: Arc<LiveSigmaEngine>,
    pub provenance: Arc<CausalProvenanceGraph>,
    pub persistence: Arc<PersistenceHunter>,
    pub allowlist: Arc<AllowlistEngine>,
    pub credential_guard: Arc<CredentialVaultGuard>,
    pub process_integrity: Arc<ProcessIntegrityGate>,
    pub wfp: Arc<WfpManager>,
    pub etw: Arc<EtwSpine>,
    pub sensor_backend: Arc<SensorBackendManager>,
    pub toast: Arc<WindowsToastNotifier>,
    pub wire_dpi: Arc<WireDpiSniffer>,
    pub anti_evasion: Arc<AntiEvasionMonitor>,
    pub byovd: Arc<ByovdHunter>,
    pub surveillance_guard: Arc<SurveillanceGuard>,
    pub ml_classifier: Arc<InlineMlEngine>,
    pub sigmerge: Arc<SigmergeEngine>,
    pub split_proxy: Arc<SplitProxyManager>,
    pub gpu_compute: Arc<GpuComputeEngine>,
    pub http_client: reqwest::Client,
    pub ws_tx: broadcast::Sender<WsEnvelope>,

    // Live cached telemetry state (lock-free/short-hold RwLocks for instant HTTP responses)
    last_sample: RwLock<ProcessSample>,
    sig_cache: RwLock<HashMap<String, BinaryIntelRecord>>,
    timeseries: RwLock<VecDeque<TimeseriesPoint>>,
    cached_dns: RwLock<Vec<DnsCacheEntry>>,
    cached_eventlogs: RwLock<Vec<WindowsEventLog>>,
    cached_sysmon: RwLock<Vec<SysmonEvent>>,
    cached_sacl: RwLock<Vec<SecuritySaclEvent>>,
    cached_posture: RwLock<KernelPosture>,
    cached_memory: RwLock<MemoryOverview>,
    cached_persistence: RwLock<Option<PersistenceResponse>>,
    cached_live_endpoints: RwLock<Vec<NetworkEndpoint>>,
    cached_lan_devices: RwLock<Vec<LanDevice>>,
    cached_vault_count: RwLock<usize>,
    cached_capture_mode: RwLock<Option<String>>,
    cached_llm_status: RwLock<LocalLlmBridgeStatus>,

    // Deduplication & CPU efficiency trackers
    seen_sysmon_ids: Mutex<HashSet<String>>,
    seen_sacl_ids: Mutex<HashSet<String>>,
    seen_sigma_procs: Mutex<HashSet<(u32, String)>>,
    seen_ml_procs: Mutex<HashSet<(u32, String)>>,
    seen_yarax_paths: Mutex<HashSet<String>>,
    seen_eventlog_ids: Mutex<HashSet<String>>,
    sysmon_push_active: AtomicBool,
    eco_qos_applied: AtomicBool,
    watchdog_pid_diff_skips: AtomicU64,
    watchdog_known_pids: Mutex<(HashSet<u32>, Instant)>,
    memory_dirty_cache: Mutex<HashMap<u32, (u64, Instant, MemoryScanResult)>>,
    memory_dirty_hits: AtomicU64,
    memory_dirty_misses: AtomicU64,
    enforcer_latency_sum_ms: Mutex<(f64, u64)>,
    runtime_handle: RwLock<Option<tokio::runtime::Handle>>,
}

impl TraceboxEngine {
    pub fn new(project_root: PathBuf, http_client: reqwest::Client) -> Result<Arc<Self>, String> {
        Self::new_with_isolation(project_root, http_client, false)
    }

    pub fn new_in_dir(
        project_root: PathBuf,
        http_client: reqwest::Client,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_isolation(project_root, http_client, true)
    }

    fn new_with_isolation(
        project_root: PathBuf,
        http_client: reqwest::Client,
        isolated: bool,
    ) -> Result<Arc<Self>, String> {
        let data_dir = project_root.join("data");
        let _ = std::fs::create_dir_all(&data_dir);

        let db_path = data_dir.join("tracebox.db");
        let store = Arc::new(LiveStore::open(&db_path)?);
        let alerting = Arc::new(OffHostAlertDispatcher::new(
            data_dir.join("tracebox_alerting.json"),
            http_client.clone(),
        ));

        let yara_dir = project_root.join("rules").join("yara");
        let yarax = Arc::new(YaraXEngine::new(
            yara_dir.exists().then_some(yara_dir.as_path()),
        )?);

        let sigma_dir = project_root.join("rules").join("sigma");
        let sigma = Arc::new(LiveSigmaEngine::new(
            sigma_dir.exists().then_some(sigma_dir.as_path()),
        ));

        let canary_dir = if isolated {
            project_root.join("canary")
        } else {
            match std::env::var("TRACEBOX_ROOT") {
                Ok(v) if !v.trim().is_empty() => project_root.join("canary"),
                _ => default_canary_dir(),
            }
        };
        let canary = Arc::new(LiveCanaryWatcher::new(canary_dir.clone()));
        let netpulse = Arc::new(NetPulseVaultReader::new());
        let provenance = Arc::new(CausalProvenanceGraph::new());
        let persistence = Arc::new(PersistenceHunter::new(
            data_dir.join("persistence_baseline.json"),
        ));
        let allowlist = Arc::new(AllowlistEngine::new(data_dir.join("allowlist.json")));
        let credential_guard = if isolated {
            let local_root = project_root.join("local");
            let roaming_root = project_root.join("roaming");
            Arc::new(CredentialVaultGuard::new_with_roots(
                data_dir.join("credential_guard.json"),
                &project_root,
                &local_root,
                &roaming_root,
            ))
        } else {
            Arc::new(CredentialVaultGuard::new(
                data_dir.join("credential_guard.json"),
            ))
        };
        let process_integrity = Arc::new(ProcessIntegrityGate::new());
        let wfp = WfpManager::new();
        let etw = EtwSpine::new();
        let own_pid = std::process::id();
        let sensor_backend = SensorBackendManager::new(Arc::clone(&etw), own_pid);
        let toast = Arc::new(WindowsToastNotifier::new());
        let wire_dpi = WireDpiSniffer::start();
        wire_dpi.attach_process_integrity(Arc::clone(&process_integrity));
        let anti_evasion = Arc::new(AntiEvasionMonitor::new());
        let byovd = Arc::new(ByovdHunter::new());
        let surveillance_guard = if isolated {
            SurveillanceGuard::new_isolated()
        } else {
            SurveillanceGuard::start()
        };
        surveillance_guard.attach_process_integrity(Arc::clone(&process_integrity));
        let ml_classifier = Arc::new(InlineMlEngine::new());
        let sigmerge = Arc::new(SigmergeEngine::new());
        let split_proxy = Arc::new(SplitProxyManager::new());
        let gpu_compute = Arc::new(GpuComputeEngine::new());

        let (ws_tx, _) = broadcast::channel(256);

        let initial_sample = ProcessSample {
            processes: Vec::new(),
            listening_ports: Vec::new(),
            net_tx_bps: 0.0,
            net_rx_bps: 0.0,
            disk_read_bps: 0.0,
            disk_write_bps: 0.0,
            active_sockets: 0,
        };

        let engine = Arc::new(Self {
            project_root,
            canary_dir,
            own_pid,
            started_at: Instant::now(),
            store,
            alerting,
            process_monitor: Arc::new(Mutex::new(LiveProcessMonitor::new())),
            canary,
            netpulse,
            yarax,
            sigma,
            provenance,
            persistence,
            allowlist,
            credential_guard,
            process_integrity,
            wfp,
            etw,
            sensor_backend,
            toast,
            wire_dpi,
            anti_evasion,
            byovd,
            surveillance_guard,
            ml_classifier,
            sigmerge,
            split_proxy,
            gpu_compute,
            http_client,
            ws_tx,
            last_sample: RwLock::new(initial_sample),
            sig_cache: RwLock::new(HashMap::new()),
            timeseries: RwLock::new(VecDeque::with_capacity(64)),
            cached_dns: RwLock::new(Vec::new()),
            cached_eventlogs: RwLock::new(Vec::new()),
            cached_sysmon: RwLock::new(Vec::new()),
            cached_sacl: RwLock::new(Vec::new()),
            cached_posture: RwLock::new(KernelPosture::default()),
            cached_memory: RwLock::new(MemoryOverview {
                scanned_processes: 0,
                findings: Vec::new(),
                rwx_violations: 0,
                reflective_pe_hits: 0,
                last_scan_ts: utc_now_iso(),
            }),
            cached_persistence: RwLock::new(None),
            cached_live_endpoints: RwLock::new(Vec::new()),
            cached_lan_devices: RwLock::new(Vec::new()),
            cached_vault_count: RwLock::new(0),
            cached_capture_mode: RwLock::new(None),
            cached_llm_status: RwLock::new(default_llm_bridge_status()),
            seen_sysmon_ids: Mutex::new(HashSet::new()),
            seen_sacl_ids: Mutex::new(HashSet::new()),
            seen_sigma_procs: Mutex::new(HashSet::new()),
            seen_ml_procs: Mutex::new(HashSet::new()),
            seen_yarax_paths: Mutex::new(HashSet::new()),
            seen_eventlog_ids: Mutex::new(HashSet::new()),
            sysmon_push_active: AtomicBool::new(false),
            eco_qos_applied: AtomicBool::new(false),
            watchdog_pid_diff_skips: AtomicU64::new(0),
            watchdog_known_pids: Mutex::new((HashSet::new(), Instant::now())),
            memory_dirty_cache: Mutex::new(HashMap::new()),
            memory_dirty_hits: AtomicU64::new(0),
            memory_dirty_misses: AtomicU64::new(0),
            enforcer_latency_sum_ms: Mutex::new((0.0, 0)),
            runtime_handle: RwLock::new(tokio::runtime::Handle::try_current().ok()),
        });

        // Sync any already-armed v6.0 NTFS SACL 4663 credential vault paths
        engine.sync_hardening_sacl_status();

        // Retroactively suppress any open historical false positives matching seeded/persisted allowlist
        let allow_ref = Arc::clone(&engine.allowlist);
        let retro = engine
            .store
            .suppress_matching_detections(|det| allow_ref.is_detection_suppressed(det));
        if retro > 0 {
            info!("Smart Allowlist suppressed {retro} historical benign detections on boot.");
        }

        // Initial audit genesis if chain empty
        let verify = engine.store.verify_audit_chain();
        if verify.count == 0 {
            engine.store.append_audit(
                "engine_boot",
                "tracebox",
                &format!("pid:{}", engine.own_pid),
                "tracebox v2.0 Pure Rust Engine initialized",
                json!({
                    "version": "2.0.0",
                    "runtime": "pure-rust",
                    "yarax_rules": engine.yarax.status().rules_loaded,
                    "sigma_rules": engine.sigma.status().rules_loaded,
                }),
            );
        }

        Ok(engine)
    }

    pub fn sync_hardening_sacl_status(&self) {
        let path = self.project_root.join("logs").join("hardening-result.json");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return;
        };
        if let Some(arr) = val.get("sacl_armed_paths").and_then(Value::as_array) {
            let paths: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            self.credential_guard.mark_sacl_armed(&paths);
        }
    }

    fn resolve_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.read().ok().and_then(|g| g.clone()))
    }

    pub fn broadcast(&self, msg_type: &str, payload: Value) {
        let _ = self.ws_tx.send(WsEnvelope {
            msg_type: msg_type.to_string(),
            payload,
        });
    }

    fn dispatch_alert_if_critical(self: &Arc<Self>, det: &LiveDetection, allow_push: bool) {
        if !allow_push || !det.severity.eq_ignore_ascii_case("CRITICAL") {
            return;
        }
        // Windows 11 Native Toast Notification above Hidden Icons (15s dedupe, zero console flash)
        self.toast
            .notify(&det.title, &det.summary, self.allowlist.is_toast_enabled());

        let alerting = Arc::clone(&self.alerting);
        let title = det.title.clone();
        let summary = det.summary.clone();
        let meta = json!({
            "detection_id": det.id,
            "category": det.category,
            "pid": det.pid,
            "process": det.process_name,
            "ip": det.ip,
            "file_path": det.file_path,
            "mitre": det.mitre_hint,
            "risk_score": det.risk_score,
        });
        if let Some(rt) = self.resolve_runtime_handle() {
            rt.spawn(async move {
                let _ = alerting.send_alert(&title, "CRITICAL", &summary, meta).await;
            });
        }
    }

    /// Starts all pure-Rust background loops + real-time Win32 `EvtSubscribe` push Sysmon
    /// + `notify` `ReadDirectoryChangesW` Canary Vault & Infostealer Credential-Vault watchers.
    pub fn start(self: &Arc<Self>, shutdown: Arc<AtomicBool>) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            if let Ok(mut guard) = self.runtime_handle.write() {
                *guard = Some(rt);
            }
        }
        let rt_opt = self.resolve_runtime_handle();
        // 1. Seed & start native Win32 ReadDirectoryChangesW Canary Vault
        if let Err(e) = self.canary.ensure_canaries_seeded() {
            warn!("Canary seeding warning: {e}");
        }
        {
            let eng = Arc::clone(self);
            let cb = Arc::new(move |trip: CanaryTrip| {
                eng.on_canary_trip(trip);
            });
            if let Err(e) = self.canary.start(cb) {
                warn!("Canary watcher startup warning: {e}");
            }
        }

        // 1b. Start v2.0 Infostealer Credential-Vault Guard (ReadDirectoryChangesW + ProcessIntegrityGate)
        {
            let eng = Arc::clone(self);
            let cb = Arc::new(move |alert: CredentialVaultAlert| {
                eng.on_credential_vault_alert(alert, true);
            });
            let eng_proc = Arc::clone(self);
            let owner_running = Arc::new(move |owners: &[String]| -> bool {
                if owners.is_empty() {
                    return false;
                }
                let candidate_pids: Vec<u32> = eng_proc
                    .last_sample
                    .read()
                    .map(|s| {
                        s.processes
                            .iter()
                            .filter(|p| owners.iter().any(|o| p.name.eq_ignore_ascii_case(o)))
                            .map(|p| p.pid)
                            .collect()
                    })
                    .unwrap_or_default();
                candidate_pids
                    .into_iter()
                    .any(|pid| eng_proc.process_integrity.verify_pid(pid, owners).trusted)
            });
            if let Err(e) = self.credential_guard.start(cb, owner_running) {
                warn!("Credential-Vault Guard startup warning: {e}");
            } else {
                let st = self.credential_guard.get_status();
                info!(
                    "Infostealer Credential-Vault Guard ARMED: {}/{} discovered vaults watched ({} SACL 4663)",
                    st.watched_vaults, st.discovered_vaults, st.sacl_armed_vaults
                );
            }
        }

        // 1c. Native Win32 WFP Dynamic Session + FwpmNetEventSubscribe4 Live Drop Telemetry
        {
            let eng = Arc::clone(self);
            let drop_cb = Arc::new(move |drop_ev: WfpDropEvent| {
                eng.on_wfp_drop_event(drop_ev);
            });
            if let Err(e) = self.wfp.start_drop_subscriber(drop_cb) {
                warn!("WFP drop subscriber startup warning: {e}");
            }
        }

        // 1d. Unified Native Rust ETW Spine (`ferrisetw2` 13-provider bus + stack walk)
        {
            self.etw.start();
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            let mut rx = self.etw.subscribe();
            if let Some(ref rt) = rt_opt {
                rt.spawn(async move {
                    loop {
                        if sd.load(Ordering::Relaxed) {
                            break;
                        }
                        match rx.recv().await {
                            Ok(ev) => eng.on_etw_event(ev),
                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                eng.etw.note_lagged(n);
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }
        }

        // 2. Real-time push-based Win32 EvtSubscribe on Microsoft-Windows-Sysmon/Operational (<5ms!)
        {
            let eng = Arc::clone(self);
            let cb = Arc::new(move |ev: SysmonEvent| {
                eng.on_sysmon_push_event(ev);
            });
            let ok = start_sysmon_push_subscription(cb);
            self.sysmon_push_active.store(ok, Ordering::Relaxed);
            info!(
                "Pure-Rust Win32 EvtSubscribe Sysmon push stream: {}",
                if ok { "ACTIVE (<5ms)" } else { "polling fallback" }
            );
        }

        // 3. Dead-Man's Switch STARTED signal (cleanly no-ops if disabled)
        if let Some(ref rt) = rt_opt {
            let alerting = Arc::clone(&self.alerting);
            rt.spawn(async move {
                alerting.send_deadman("STARTED").await;
            });
        }

        // 4. Initial startup warmup (non-blocking; suppresses webhook storm on historical replay)
        if let Some(ref rt) = rt_opt {
            let eng = Arc::clone(self);
            rt.spawn(async move {
                let e1 = Arc::clone(&eng);
                let _ = tokio::task::spawn_blocking(move || {
                    e1.run_sensor_sample_sync(false);
                    e1.refresh_process_integrity_cache(10);
                })
                .await;

                let e2 = Arc::clone(&eng);
                let _ = tokio::task::spawn_blocking(move || {
                    e2.run_kernel_intel_cycle_sync(0, false);
                    e2.refresh_slow_sensors_sync(false);
                })
                .await;

                let e3 = Arc::clone(&eng);
                let _ = tokio::task::spawn_blocking(move || {
                    e3.run_memory_and_ram_yara_sweep_sync(24, false);
                    e3.run_persistence_scan_sync(false, false);
                })
                .await;
            });
        }

        // 5. Event-Driven / PID-Diff Native Win32 Process Watchdog (EcoQoS / E-Core steered)
        if let Some(ref rt) = rt_opt {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        if apply_background_ecore_priority() {
                            e.eco_qos_applied.store(true, Ordering::Relaxed);
                        }
                        e.run_watchdog_scan_sync();
                    })
                    .await;
                    let sleep_ms = if eng.etw.status().active { 500 } else { 250 };
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                }
            });
        }

        // 6. Adaptive Live Telemetry & WebSocket `metrics_tick` loop (1.5s active UI / 5s idle tray)
        if let Some(ref rt) = rt_opt {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        if apply_background_ecore_priority() {
                            e.eco_qos_applied.store(true, Ordering::Relaxed);
                        }
                        e.run_sensor_sample_sync(true);
                    })
                    .await;
                    let active_clients = eng.ws_tx.receiver_count();
                    if active_clients > 0 {
                        let ov = eng.build_overview();
                        let latest_pt = ov
                            .timeseries
                            .last()
                            .cloned()
                            .unwrap_or_else(|| TimeseriesPoint {
                                ts: utc_now_iso(),
                                ..Default::default()
                            });
                        eng.broadcast(
                            "metrics_tick",
                            json!({
                                "metrics": ov.metrics,
                                "point": latest_pt,
                                "kernel_posture": ov.kernel_posture,
                                "frontier_status": ov.frontier_status,
                            }),
                        );
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    } else {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            });
        }

        // 7. 5s Kernel Intel, Authenticode batching, MalwareBazaar & SACL 4663 loop (E-Core steered)
        if let Some(ref rt) = rt_opt {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let mb_candidates = tokio::task::spawn_blocking(move || {
                        if apply_background_ecore_priority() {
                            e.eco_qos_applied.store(true, Ordering::Relaxed);
                        }
                        e.run_kernel_intel_cycle_sync(20, true)
                    })
                    .await
                    .unwrap_or_default();

                    for (sha, exe_l, proc_info) in mb_candidates.into_iter().take(3) {
                        eng.check_malwarebazaar_for_proc(sha, exe_l, proc_info)
                            .await;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }

        // 8. 15s Slow Sensors + Dirty-Tracked GPU-PreFiltered In-RAM YARA-X Sweep (E-Core steered)
        if let Some(ref rt) = rt_opt {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let mut tick: u64 = 0;
                while !sd.load(Ordering::Relaxed) {
                    tick = tick.wrapping_add(1);
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        if apply_background_ecore_priority() {
                            e.eco_qos_applied.store(true, Ordering::Relaxed);
                        }
                        e.refresh_slow_sensors_sync(true);
                        e.run_memory_and_ram_yara_sweep_with_cache(24, true, true);
                        if tick.is_multiple_of(2) {
                            e.run_yarax_unsigned_scan_sync(8, true);
                        }
                        if tick.is_multiple_of(4) {
                            e.run_persistence_scan_sync(false, true);
                        }
                    })
                    .await;
                    tokio::time::sleep(Duration::from_secs(15)).await;
                }
            });
        }
    }

    pub fn shutdown_sync(&self) {
        self.wfp.shutdown();
        self.etw.stop();
        self.split_proxy.shutdown();
        let alerting = Arc::clone(&self.alerting);
        if let Some(rt) = self.resolve_runtime_handle() {
            rt.spawn(async move {
                alerting.send_deadman("STOPPED").await;
            });
        }
    }

    fn on_wfp_drop_event(self: &Arc<Self>, drop_ev: WfpDropEvent) {
        self.broadcast("wfp_drop", serde_json::to_value(&drop_ev).unwrap_or_default());
        if let Some(ref rule_name) = drop_ev.tracebox_rule_name {
            let remote = drop_ev.remote_ip.clone().unwrap_or_else(|| "unknown".into());
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: drop_ev.ts.clone(),
                det_type: "wfp_block".into(),
                category: "wfp_block".into(),
                severity: "HIGH".into(),
                title: format!("WFP Drop ({rule_name}): {remote}:{}", drop_ev.remote_port),
                summary: format!(
                    "Native Win32 WFP filter {rule_name} (id={}) dropped {} packet to {remote}:{}",
                    drop_ev.filter_id, drop_ev.direction, drop_ev.remote_port
                ),
                source: "win32_wfp".into(),
                subject_type: "ip".into(),
                subject_id: remote.clone(),
                risk_score: 82.0,
                action: "WFP_BLOCK".into(),
                status: "contained".into(),
                pid: None,
                process_name: drop_ev.app_path.clone(),
                ip: drop_ev.remote_ip.clone(),
                remote_ip: drop_ev.remote_ip.clone(),
                file_path: drop_ev.app_path.clone(),
                policy_id: None,
                mitre_hint: Some("T1071".into()),
                mitre_techniques: vec!["T1071".into()],
                audit_hash: None,
                dedupe_key: format!("wfp_drop:{}:{remote}:{}", drop_ev.filter_id, drop_ev.remote_port),
                hit_count: 1,
                details: serde_json::to_value(&drop_ev).unwrap_or_default(),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
            }
        }
    }

    fn resolve_pid_name_and_exe(&self, pid: u32) -> (String, String) {
        if let Ok(s) = self.last_sample.read() {
            if let Some(p) = s.processes.iter().find(|p| p.pid == pid) {
                return (p.name.clone(), p.exe.clone());
            }
        }
        if let Some(exe) = crate::engine::process_integrity::query_process_image_path(pid) {
            let name = crate::engine::process_integrity::extract_basename_lower(&exe);
            return (name, exe);
        }
        (String::new(), String::new())
    }

    fn is_own_or_internal_child(
        &self,
        pid: Option<u32>,
        parent_pid: Option<u32>,
        text_hint: &str,
    ) -> bool {
        if let Some(pp) = parent_pid {
            if pp == self.own_pid || is_internal_child_pid(pp) {
                if let Some(p) = pid {
                    register_internal_child_pid(p);
                }
                return true;
            }
        }
        if let Some(p) = pid {
            if p == self.own_pid || is_internal_child_pid(p) {
                return true;
            }
            if let Ok(s) = self.last_sample.read() {
                if s.processes
                    .iter()
                    .any(|proc| proc.pid == p && (proc.ppid == self.own_pid || is_internal_child_pid(proc.ppid)))
                {
                    register_internal_child_pid(p);
                    return true;
                }
            }
        }
        !text_hint.is_empty() && is_tracebox_internal_script(text_hint)
    }

    fn on_etw_event(self: &Arc<Self>, ev: NormalizedEtwEvent) {
        if let EtwEventPayload::ProcessStart {
            child_pid,
            parent_pid,
            command_line,
            ..
        } = &ev.payload
        {
            if self.is_own_or_internal_child(Some(*child_pid), Some(*parent_pid), command_line) {
                return;
            }
        }
        if ev.pid == self.own_pid || is_internal_child_pid(ev.pid) {
            return;
        }
        let decision = self.sensor_backend.evaluate_etw(&ev);
        if decision == FilterDecision::DropBenign {
            return;
        }
        self.provenance.ingest_etw_event(&ev);
        if decision == FilterDecision::FastPathProvenance {
            match &ev.payload {
                EtwEventPayload::ImageLoad { image_base, file_name, .. } => {
                    self.process_integrity.invalidate_pid(ev.pid);
                    if *image_base >= 0xFFFF_8000_0000_0000 {
                        self.byovd.on_etw_driver_load(*image_base, file_name, ev.pid);
                    }
                }
                EtwEventPayload::DnsEvent { query_name, query_results, .. } => {
                    self.wire_dpi.ingest_etw_dns(query_name, query_results);
                }
                EtwEventPayload::NetworkFlow { proto, daddr, dport, .. } => {
                    self.wire_dpi.ingest_etw_network_flow(ev.pid, proto, daddr, *dport);
                }
                _ => {}
            }
            return;
        }
        match &ev.payload {
            EtwEventPayload::ImageLoad { image_base, file_name, .. } => {
                self.process_integrity.invalidate_pid(ev.pid);
                if *image_base >= 0xFFFF_8000_0000_0000 {
                    self.byovd.on_etw_driver_load(*image_base, file_name, ev.pid);
                }
            }
            EtwEventPayload::DnsEvent { query_name, query_results, .. } => {
                self.wire_dpi.ingest_etw_dns(query_name, query_results);
            }
            EtwEventPayload::NetworkFlow { proto, daddr, dport, .. } => {
                self.wire_dpi.ingest_etw_network_flow(ev.pid, proto, daddr, *dport);
            }
            EtwEventPayload::MemoryOp { base_addr, region_size, protect, .. } => {
                if matches!(protect & 0xFF, 0x04 | 0x20 | 0x40) {
                    let (pname, _) = self.resolve_pid_name_and_exe(ev.pid);
                    self.anti_evasion.on_etw_memory_flip(
                        ev.pid,
                        &pname,
                        *base_addr,
                        *region_size,
                        *protect,
                        &self.yarax,
                    );
                    if !ev.stack_ips.is_empty() {
                        self.anti_evasion.validate_etw_call_stack(ev.pid, &pname, &ev.stack_ips);
                    }
                }
            }
            EtwEventPayload::ApiAudit { target_pid, desired_access, api_name } => {
                if api_name == "SetThreadContext" || api_name == "QueueApcThread" {
                    self.process_integrity.invalidate_pid(*target_pid);
                    let (pname, _) = self.resolve_pid_name_and_exe(ev.pid);
                    if !ev.stack_ips.is_empty() {
                        self.anti_evasion.validate_etw_call_stack(ev.pid, &pname, &ev.stack_ips);
                    }
                }
                if (desired_access & 0x0040) != 0 || api_name == "DuplicateHandle" {
                    let (tname, _) = self.resolve_pid_name_and_exe(*target_pid);
                    self.anti_evasion.on_etw_dup_handle(ev.pid, *target_pid, *desired_access, &tname);
                }
            }
            EtwEventPayload::Win32kApi { api_name, target_pid } => {
                let (pname, pexe) = self.resolve_pid_name_and_exe(ev.pid);
                self.surveillance_guard.on_win32k_etw_event(
                    ev.pid,
                    &pname,
                    &pexe,
                    ev.event_id,
                    api_name,
                    *target_pid,
                    None,
                );
            }
            EtwEventPayload::FileOp { op, file_path, .. } => {
                if !file_path.is_empty() && self.credential_guard.might_match_path(file_path) {
                    let eng = Arc::clone(self);
                    let pid = ev.pid;
                    let op_s = op.clone();
                    let fp = file_path.clone();
                    let work = move || {
                        let mut proc_exe = eng
                            .last_sample
                            .read()
                            .ok()
                            .and_then(|s| {
                                s.processes
                                    .iter()
                                    .find(|p| p.pid == pid)
                                    .map(|p| if p.exe.is_empty() { p.name.clone() } else { p.exe.clone() })
                            })
                            .unwrap_or_default();
                        if proc_exe.trim().is_empty() {
                            if let Some(live_exe) =
                                crate::engine::process_integrity::query_process_image_path(pid)
                            {
                                proc_exe = live_exe;
                            }
                        }
                        if let Some(alert) = eng.credential_guard.evaluate_etw_file_event(
                            pid,
                            &proc_exe,
                            &fp,
                            &op_s,
                            eng.own_pid,
                            &eng.allowlist,
                            &eng.process_integrity,
                        ) {
                            eng.on_credential_vault_alert(alert, true);
                        }
                    };
                    if let Some(rt) = self.resolve_runtime_handle() {
                        rt.spawn_blocking(work);
                    } else {
                        work();
                    }
                }
            }
            EtwEventPayload::PowerShellScript { script_block_id, script_text, path } => {
                if !script_text.is_empty()
                    && !self.is_own_or_internal_child(Some(ev.pid), None, script_text)
                {
                    let ml_res = self.ml_classifier.classify_cmdline(
                        script_text,
                        Some(ev.pid),
                        Some("powershell.exe"),
                    );
                    if ml_res.score >= 0.82 {
                        let (pname, pexe) = self.resolve_pid_name_and_exe(ev.pid);
                        let det = LiveDetection {
                            id: String::new(),
                            detection_id: String::new(),
                            ts: utc_now_iso(),
                            det_type: "ml_cmdline_classifier".into(),
                            category: "ml_cmdline_classifier".into(),
                            severity: if ml_res.score >= 0.90 { "CRITICAL" } else { "HIGH" }.into(),
                            title: format!(
                                "Inline ML Script Alert (score={:.2}): {}",
                                ml_res.score,
                                if pname.is_empty() { "PowerShell" } else { &pname }
                            ),
                            summary: format!(
                                "INT8 classifier flagged obfuscated PowerShell block (layers={:?}).",
                                ml_res.deobfuscation.obfuscation_layers
                            ),
                            source: "ml_classifier".into(),
                            subject_type: "process".into(),
                            subject_id: ev.pid.to_string(),
                            risk_score: (ml_res.score as f64 * 100.0).clamp(50.0, 100.0),
                            action: "ALERT".into(),
                            status: "open".into(),
                            pid: Some(ev.pid),
                            process_name: if pname.is_empty() { None } else { Some(pname) },
                            ip: None,
                            remote_ip: None,
                            file_path: if pexe.is_empty() { None } else { Some(pexe) },
                            policy_id: None,
                            mitre_hint: Some("T1059.001".into()),
                            mitre_techniques: vec!["T1059.001".into(), "T1027".into()],
                            audit_hash: None,
                            dedupe_key: format!("ml_ps:{}:{}", ev.pid, script_block_id),
                            hit_count: 1,
                            details: json!({
                                "score": ml_res.score,
                                "layers": ml_res.deobfuscation.obfuscation_layers,
                                "latency_ms": ml_res.latency_ms,
                            }),
                        };
                        if !self.allowlist.is_detection_suppressed(&det) {
                            let (stored, is_new) = self.store.record_detection(det);
                            if is_new {
                                self.broadcast(
                                    "live_detection",
                                    serde_json::to_value(&stored).unwrap_or_default(),
                                );
                            }
                        }
                    }
                    let hits = self.sigma.evaluate_events(
                        &[json!({
                            "id": format!("etw_ps_{}_{}", ev.pid, script_block_id),
                            "event_id": 4104,
                            "ScriptBlockText": script_text,
                            "Path": path,
                            "pid": ev.pid,
                        })],
                        "powershell",
                    );
                    self.record_sigma_hits(&hits, true);
                }
            }
            EtwEventPayload::AmsiScan {
                app_name,
                content_preview,
                ..
            } if !content_preview.is_empty()
                && !self.is_own_or_internal_child(Some(ev.pid), None, content_preview) =>
            {
                let _ = self.ml_classifier.classify_cmdline(
                    content_preview,
                    Some(ev.pid),
                    Some(app_name),
                );
            }
            _ => {}
        }
    }

    // ========================================================================
    // Real-Time Push & Watchdog Callbacks
    // ========================================================================

    fn on_canary_trip(self: &Arc<Self>, trip: CanaryTrip) {
        let active_procs = self.get_enriched_processes();
        let top_proc = trip.recent_active_processes.first();

        let audit = self.store.append_audit(
            "canary_trip",
            "canary_watcher",
            &trip.file_path,
            &format!(
                "Real ReadDirectoryChangesW canary trip ({}) on {}",
                trip.event_type, trip.file_name
            ),
            serde_json::to_value(&trip).unwrap_or_default(),
        );
        self.store.increment_policy_hit("pol_canary_auto_alert");

        let det = LiveDetection {
            id: String::new(),
            detection_id: String::new(),
            ts: trip.ts.clone(),
            det_type: "canary_trip".into(),
            category: "canary_trip".into(),
            severity: "CRITICAL".into(),
            title: format!(
                "Canary Vault Trip ({}): {}",
                trip.event_type.to_uppercase(),
                trip.file_name
            ),
            summary: format!(
                "Native Win32 ReadDirectoryChangesW caught {} on monitored canary artifact {}.",
                trip.event_type, trip.file_path
            ),
            source: "canary_watcher".into(),
            subject_type: "detection".into(),
            subject_id: trip.id.clone(),
            risk_score: 98.0,
            action: "ALERT_CRITICAL".into(),
            status: "open".into(),
            pid: top_proc.map(|p| p.pid),
            process_name: top_proc.map(|p| p.name.clone()),
            ip: None,
            remote_ip: None,
            file_path: Some(trip.file_path.clone()),
            policy_id: Some("pol_canary_auto_alert".into()),
            mitre_hint: Some("T1005".into()),
            mitre_techniques: vec!["T1005".into(), "T1083".into()],
            audit_hash: Some(audit.entry_hash.clone()),
            dedupe_key: format!("canary:{}:{}", trip.file_name, trip.event_type),
            hit_count: 1,
            details: json!({
                "trip": trip,
                "active_process_count": active_procs.len(),
                "audit_hash": audit.entry_hash,
            }),
        };

        let (stored, _is_new) = self.store.record_detection(det);
        self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
        self.dispatch_alert_if_critical(&stored, true);
    }

    fn on_credential_vault_alert(
        self: &Arc<Self>,
        alert: CredentialVaultAlert,
        dispatch_alerts: bool,
    ) {
        let audit = self.store.append_audit(
            "infostealer_vault_access",
            "credential_vault_guard",
            &alert.file_path,
            &format!(
                "Credential-Vault Guard ({}) alert on {} by {} (auto_suspended={})",
                alert.source, alert.vault_name, alert.process_name, alert.auto_suspended
            ),
            serde_json::to_value(&alert).unwrap_or_default(),
        );
        self.broadcast(
            "credential_vault_alert",
            serde_json::to_value(&alert).unwrap_or_default(),
        );

        let sev = if alert.source == "sacl_4663" || alert.risk_score >= 90.0 {
            "CRITICAL"
        } else {
            "HIGH"
        };
        let det = LiveDetection {
            id: String::new(),
            detection_id: String::new(),
            ts: alert.ts.clone(),
            det_type: "infostealer_vault_access".into(),
            category: "infostealer_vault_access".into(),
            severity: sev.into(),
            title: format!(
                "Credential Vault Guard ({}): {} <- {}",
                alert.vault_category.to_ascii_uppercase(),
                alert.vault_name,
                alert.process_name
            ),
            summary: alert.action_detail.clone(),
            source: format!("credential_guard_{}", alert.source),
            subject_type: if alert.pid.is_some() { "process" } else { "detection" }.into(),
            subject_id: alert
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| alert.id.clone()),
            risk_score: alert.risk_score,
            action: if alert.auto_suspended {
                "AUTO_SUSPENDED"
            } else {
                "ALERT_CRITICAL"
            }
            .into(),
            status: "open".into(),
            pid: alert.pid,
            process_name: Some(alert.process_name.clone()),
            ip: None,
            remote_ip: None,
            file_path: Some(alert.file_path.clone()),
            policy_id: Some("pol_credential_vault_guard".into()),
            mitre_hint: Some(alert.mitre.clone()),
            mitre_techniques: vec![alert.mitre.clone(), "T1005".into()],
            audit_hash: Some(audit.entry_hash.clone()),
            dedupe_key: format!(
                "vault_guard:{}:{}:{}",
                alert.source,
                alert.vault_name,
                alert.pid.unwrap_or(0)
            ),
            hit_count: 1,
            details: serde_json::to_value(&alert).unwrap_or_default(),
        };

        let (stored, _is_new) = self.store.record_detection(det);
        self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
        self.dispatch_alert_if_critical(&stored, dispatch_alerts);
    }

    fn on_sysmon_push_event(self: &Arc<Self>, ev: SysmonEvent) {
        if self.is_own_or_internal_child(ev.pid, ev.parent_pid, &ev.command_line) {
            return;
        }
        // Prepend to cached Sysmon ring (max 120)
        if let Ok(mut guard) = self.cached_sysmon.write() {
            guard.insert(0, ev.clone());
            guard.truncate(120);
        }
        // Feed directly into Provenance, Archive & Sigma in <1ms!
        self.provenance.ingest_sysmon_events(std::slice::from_ref(&ev));
        self.archive_sysmon_to_store(std::slice::from_ref(&ev));
        if let Ok(val) = serde_json::to_value(&ev) {
            let hits = self.sigma.evaluate_events(&[val], "sysmon");
            self.record_sigma_hits(&hits, true);
        }
        self.record_sysmon_event_if_high_risk(&ev, true);
    }

    // ========================================================================
    // Periodic Pure-Rust Engine Cycles
    // ========================================================================

    fn enrich_process(&self, mut proc: LiveProcess) -> LiveProcess {
        let exe_l = proc.exe.trim().to_ascii_lowercase();
        if !exe_l.is_empty() {
            if let Ok(cache) = self.sig_cache.read() {
                if let Some(rec) = cache.get(&exe_l) {
                    proc.signature_status = rec.signature_status.clone();
                    proc.signer = rec.signer.clone();
                    proc.sha256 = rec.sha256.clone();
                    proc.malwarebazaar_status = rec.malwarebazaar_status.clone();
                    proc.malwarebazaar_family = rec.malwarebazaar_family.clone();
                }
            }
        }
        let (lin_score, lin_reasons, _lin_mitre) = evaluate_lineage_risk(&proc);
        proc.risk_score = proc.risk_score.max(lin_score).min(100.0);
        for r in lin_reasons {
            if !proc.risk_reasons.contains(&r) {
                proc.risk_reasons.push(r);
            }
        }
        proc
    }

    pub fn get_enriched_processes(&self) -> Vec<LiveProcess> {
        self.ensure_telemetry_seeded_for_backtest();
        let mut raw = self
            .last_sample
            .read()
            .map(|s| s.processes.clone())
            .unwrap_or_default();
        if raw.is_empty() {
            if let Ok(mut mon) = self.process_monitor.lock() {
                let sampled = mon.sample();
                raw = sampled.processes.clone();
                if !raw.is_empty() {
                    if let Ok(mut g) = self.last_sample.write() {
                        if g.processes.is_empty() {
                            *g = sampled;
                        }
                    }
                }
            }
        }
        raw.into_iter().map(|p| self.enrich_process(p)).collect()
    }

    pub fn run_watchdog_scan_sync(self: &Arc<Self>) {
        let policies = self.store.list_policies();
        let has_enforcement = policies
            .iter()
            .any(|p| p.enabled && matches!(p.action.as_str(), "BLOCK_KILL" | "SUSPEND_PID"));
        if !has_enforcement {
            return;
        }

        // Fast Win32 Toolhelp32 PID-diff gate (<0.2 ms): skip full process/cmdline/socket
        // sampling when no new PIDs spawned and the last full sweep was within 2 seconds.
        if let Some(live_pids) = snapshot_live_pid_set() {
            if let Ok(mut guard) = self.watchdog_known_pids.lock() {
                let has_new_pid = live_pids.iter().any(|pid| !guard.0.contains(pid));
                if !guard.0.is_empty() && !has_new_pid && guard.1.elapsed() < Duration::from_secs(2)
                {
                    self.watchdog_pid_diff_skips.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                guard.0 = live_pids;
                guard.1 = Instant::now();
            }
        }

        // Full process sample & policy evaluation when new PIDs appear or periodic 2s safety tick
        let procs = {
            let mut mon = match self.process_monitor.lock() {
                Ok(m) => m,
                Err(_) => return,
            };
            mon.sample().processes
        };

        let matches = evaluate_processes(&policies, &procs);
        for m in matches {
            if m.action == "BLOCK_KILL" {
                self.execute_auto_kill(m.pid, &m.process_name, &m.policy_id, &m.reason);
            } else if m.action == "SUSPEND_PID" {
                self.execute_auto_suspend(m.pid, &m.process_name, &m.policy_id, &m.reason);
            }
        }
    }

    fn execute_auto_kill(self: &Arc<Self>, pid: u32, proc_name: &str, policy_id: &str, reason: &str) {
        if is_protected_pid(pid, proc_name, "") {
            return;
        }
        match kill_pid(pid, reason) {
            Ok(proof) => {
                let lat = proof.kill_latency_ms.or(proof.latency_ms).unwrap_or(0.5);
                if let Ok(mut g) = self.enforcer_latency_sum_ms.lock() {
                    g.0 += lat;
                    g.1 += 1;
                }
                self.store.increment_policy_hit(policy_id);
                let audit = self.store.append_audit(
                    "auto_kill",
                    "rust_100ms_watchdog",
                    &pid.to_string(),
                    &format!("Auto-killed {} (PID {}) via {} in {:.2}ms", proc_name, pid, policy_id, lat),
                    serde_json::to_value(&proof).unwrap_or_default(),
                );
                let det = LiveDetection {
                    id: String::new(),
                    detection_id: String::new(),
                    ts: utc_now_iso(),
                    det_type: "process_blocked".into(),
                    category: "process_blocked".into(),
                    severity: "CRITICAL".into(),
                    title: format!("Auto-Killed Process: {} (PID {})", proc_name, pid),
                    summary: format!("100ms Pure-Rust Watchdog matched {} and terminated PID {} in {:.2} ms.", policy_id, pid, lat),
                    source: "rust_watchdog".into(),
                    subject_type: "process".into(),
                    subject_id: pid.to_string(),
                    risk_score: 96.0,
                    action: "BLOCK_KILL".into(),
                    status: "contained".into(),
                    pid: Some(pid),
                    process_name: Some(proc_name.to_string()),
                    ip: None,
                    remote_ip: None,
                    file_path: None,
                    policy_id: Some(policy_id.to_string()),
                    mitre_hint: Some("T1059".into()),
                    mitre_techniques: vec!["T1059".into()],
                    audit_hash: Some(audit.entry_hash.clone()),
                    dedupe_key: format!("autokill:{}:{}", pid, policy_id),
                    hit_count: 1,
                    details: json!({ "proof": proof, "audit_hash": audit.entry_hash }),
                };
                let (stored, _) = self.store.record_detection(det);
                self.broadcast("enforcement_executed", json!({ "action": "kill", "pid": pid, "process_name": proc_name, "policy_id": policy_id, "audit_hash": audit.entry_hash, "latency_ms": lat }));
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, true);
            }
            Err(e) => warn!("Auto-kill PID {} skipped/failed: {}", pid, e),
        }
    }

    fn execute_auto_suspend(self: &Arc<Self>, pid: u32, proc_name: &str, policy_id: &str, reason: &str) {
        if is_protected_pid(pid, proc_name, "") {
            return;
        }
        if let Ok(proof) = suspend_pid(pid, reason) {
            let lat = proof.latency_ms.unwrap_or(0.5);
            if let Ok(mut g) = self.enforcer_latency_sum_ms.lock() {
                g.0 += lat;
                g.1 += 1;
            }
            self.store.increment_policy_hit(policy_id);
            let audit = self.store.append_audit(
                "auto_suspend",
                "rust_100ms_watchdog",
                &pid.to_string(),
                &format!("Auto-suspended {} (PID {}) via {}", proc_name, pid, policy_id),
                serde_json::to_value(&proof).unwrap_or_default(),
            );
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "process_blocked".into(),
                category: "process_blocked".into(),
                severity: "HIGH".into(),
                title: format!("Auto-Suspended Process: {} (PID {})", proc_name, pid),
                summary: format!("100ms Pure-Rust Watchdog matched {} and suspended PID {} in {:.2} ms.", policy_id, pid, lat),
                source: "rust_watchdog".into(),
                subject_type: "process".into(),
                subject_id: pid.to_string(),
                risk_score: 84.0,
                action: "SUSPEND_PID".into(),
                status: "contained".into(),
                pid: Some(pid),
                process_name: Some(proc_name.to_string()),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: Some(policy_id.to_string()),
                mitre_hint: Some("T1059".into()),
                mitre_techniques: vec!["T1059".into()],
                audit_hash: Some(audit.entry_hash.clone()),
                dedupe_key: format!("autosuspend:{}:{}", pid, policy_id),
                hit_count: 1,
                details: json!({ "proof": proof, "audit_hash": audit.entry_hash }),
            };
            let (stored, _) = self.store.record_detection(det);
            self.broadcast("enforcement_executed", json!({ "action": "suspend", "pid": pid, "process_name": proc_name, "policy_id": policy_id, "audit_hash": audit.entry_hash }));
            self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
        }
    }

    pub fn run_sensor_sample_sync(self: &Arc<Self>, dispatch_alerts: bool) {
        let sample = {
            let mut mon = match self.process_monitor.lock() {
                Ok(m) => m,
                Err(_) => return,
            };
            mon.sample()
        };

        let enriched: Vec<LiveProcess> = sample
            .processes
            .iter()
            .cloned()
            .map(|p| self.enrich_process(p))
            .collect();

        // Update live snapshot
        if let Ok(mut guard) = self.last_sample.write() {
            *guard = sample.clone();
        }

        // Update timeseries ring buffer
        let max_risk = enriched
            .iter()
            .map(|p| p.risk_score)
            .fold(0.0_f64, f64::max);
        let pt = TimeseriesPoint {
            ts: utc_now_iso(),
            net_tx_kbps: (sample.net_tx_bps / 1024.0).max(0.0),
            net_rx_kbps: (sample.net_rx_bps / 1024.0).max(0.0),
            disk_read_mbps: (sample.disk_read_bps / (1024.0 * 1024.0)).max(0.0),
            disk_write_mbps: (sample.disk_write_bps / (1024.0 * 1024.0)).max(0.0),
            active_sockets: sample.active_sockets,
            anomaly_score: max_risk,
        };
        if let Ok(mut ts_q) = self.timeseries.write() {
            if ts_q.len() >= 60 {
                ts_q.pop_front();
            }
            ts_q.push_back(pt);
        }

        // Feed Provenance Graph + Sensor Pre-Filter + Archive + Inline ML + newly observed processes into Sigma
        self.sensor_backend.evaluate_polling_batch(&enriched);
        self.provenance.ingest_live_processes(&enriched);
        self.archive_processes_to_store(&enriched);

        let mut ml_candidates: Vec<(u32, String, String)> = Vec::new();
        if let Ok(mut seen_ml) = self.seen_ml_procs.lock() {
            for p in &enriched {
                if p.pid <= 4
                    || p.cmdline.trim().is_empty()
                    || self.is_own_or_internal_child(Some(p.pid), Some(p.ppid), &p.cmdline)
                {
                    continue;
                }
                let key = (p.pid, p.cmdline.chars().take(180).collect::<String>());
                if seen_ml.insert(key) {
                    ml_candidates.push((p.pid, p.name.clone(), p.cmdline.clone()));
                }
            }
            if seen_ml.len() > 4000 {
                let live_pids: HashSet<u32> = enriched.iter().map(|p| p.pid).collect();
                seen_ml.retain(|k| live_pids.contains(&k.0));
            }
        }
        for (pid, pname, cmdline) in ml_candidates {
            if is_tracebox_internal_script(&cmdline) {
                continue;
            }
            let res = self
                .ml_classifier
                .classify_cmdline(&cmdline, Some(pid), Some(&pname));
            if res.score >= 0.82 {
                let det = LiveDetection {
                    id: String::new(),
                    detection_id: String::new(),
                    ts: utc_now_iso(),
                    det_type: "ml_cmdline_classifier".into(),
                    category: "ml_cmdline_classifier".into(),
                    severity: if res.score >= 0.90 { "CRITICAL" } else { "HIGH" }.into(),
                    title: format!("Inline ML Cmdline Alert (score={:.2}): {}", res.score, pname),
                    summary: format!(
                        "Pure-Rust INT8 classifier flagged process {} (PID {}, layers={:?}).",
                        pname, pid, res.deobfuscation.obfuscation_layers
                    ),
                    source: "ml_classifier".into(),
                    subject_type: "process".into(),
                    subject_id: pid.to_string(),
                    risk_score: (res.score as f64 * 100.0).clamp(50.0, 100.0),
                    action: "ALERT".into(),
                    status: "open".into(),
                    pid: Some(pid),
                    process_name: Some(pname.clone()),
                    ip: None,
                    remote_ip: None,
                    file_path: None,
                    policy_id: None,
                    mitre_hint: Some("T1059".into()),
                    mitre_techniques: vec!["T1059".into(), "T1027".into()],
                    audit_hash: None,
                    dedupe_key: format!("ml_cmd:{}:{}", pid, pname),
                    hit_count: 1,
                    details: json!({
                        "score": res.score,
                        "layers": res.deobfuscation.obfuscation_layers,
                        "latency_ms": res.latency_ms,
                    }),
                };
                if !self.allowlist.is_detection_suppressed(&det) {
                    let (stored, is_new) = self.store.record_detection(det);
                    if is_new {
                        self.broadcast(
                            "live_detection",
                            serde_json::to_value(&stored).unwrap_or_default(),
                        );
                    }
                }
            }
        }

        let mut new_sigma_procs = Vec::new();
        if let Ok(mut seen) = self.seen_sigma_procs.lock() {
            for p in &enriched {
                if p.pid <= 4
                    || self.is_own_or_internal_child(Some(p.pid), Some(p.ppid), &p.cmdline)
                {
                    continue;
                }
                let key = (p.pid, p.cmdline.chars().take(180).collect::<String>());
                if seen.insert(key) {
                    if let Ok(val) = serde_json::to_value(p) {
                        new_sigma_procs.push(val);
                    }
                }
            }
            if seen.len() > 4000 {
                let live_pids: HashSet<u32> = enriched.iter().map(|p| p.pid).collect();
                seen.retain(|k| live_pids.contains(&k.0));
            }
        }
        if !new_sigma_procs.is_empty() {
            let hits = self.sigma.evaluate_events(&new_sigma_procs, "process");
            self.record_sigma_hits(&hits, dispatch_alerts);
        }

        // Evaluate live process policies (excluding Tracebox's own PID and internal telemetry children)
        let policies = self.store.list_policies();
        let policy_procs: Vec<LiveProcess> = enriched
            .iter()
            .filter(|p| !self.is_own_or_internal_child(Some(p.pid), Some(p.ppid), &p.cmdline))
            .cloned()
            .collect();
        let proc_matches = evaluate_processes(&policies, &policy_procs);
        for m in proc_matches {
            if m.action == "BLOCK_KILL" {
                self.execute_auto_kill(m.pid, &m.process_name, &m.policy_id, &m.reason);
            } else if m.action == "SUSPEND_PID" {
                self.execute_auto_suspend(m.pid, &m.process_name, &m.policy_id, &m.reason);
            } else {
                self.store.increment_policy_hit(&m.policy_id);
                let cat = if m.policy_id == "pol_lolbin_office_lineage" {
                    "lineage_risk"
                } else if !m.remote_ips.is_empty() {
                    "os_exec"
                } else {
                    "io_spike"
                };
                let sev = m.severity.clone();
                let det = LiveDetection {
                    id: String::new(),
                    detection_id: String::new(),
                    ts: utc_now_iso(),
                    det_type: cat.into(),
                    category: cat.into(),
                    severity: sev.clone(),
                    title: format!("{}: {} (PID {})", m.policy_name, m.process_name, m.pid),
                    summary: m.reason.clone(),
                    source: "rust_watchdog".into(),
                    subject_type: "process".into(),
                    subject_id: m.pid.to_string(),
                    risk_score: if sev == "CRITICAL" { 92.0 } else { 70.0 },
                    action: m.action.clone(),
                    status: "open".into(),
                    pid: Some(m.pid),
                    process_name: Some(m.process_name.clone()),
                    ip: m.remote_ips.first().cloned(),
                    remote_ip: m.remote_ips.first().cloned(),
                    file_path: None,
                    policy_id: Some(m.policy_id.clone()),
                    mitre_hint: Some(if cat == "lineage_risk" { "T1204 / T1059" } else { "T1059" }.into()),
                    mitre_techniques: vec!["T1059".into(), "T1071".into()],
                    audit_hash: None,
                    dedupe_key: format!("proc_rule:{}:{}", m.policy_id, m.pid),
                    hit_count: 1,
                    details: json!({
                        "pid": m.pid,
                        "process_name": m.process_name,
                        "policy_id": m.policy_id,
                        "reason": m.reason,
                        "remote_ips": m.remote_ips,
                    }),
                };
                if self.allowlist.is_detection_suppressed(&det) {
                    continue;
                }
                let (stored, is_new) = self.store.record_detection(det);
                if is_new {
                    self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                    self.dispatch_alert_if_critical(&stored, dispatch_alerts);
                }
            }
        }

        // Exposed listening ports
        for (port, addr, sev, pid, pname, rec, rscore) in evaluate_listening_ports(&sample.listening_ports) {
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "port_exposure".into(),
                category: "port_exposure".into(),
                severity: sev,
                title: format!("Exposed Listener: TCP :{} on {} ({})", port, addr, pname),
                summary: rec,
                source: "port_audit".into(),
                subject_type: "detection".into(),
                subject_id: format!("port:{}:{}", addr, port),
                risk_score: rscore,
                action: "ALERT".into(),
                status: "open".into(),
                pid,
                process_name: Some(pname),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: Some("pol_exposed_ports".into()),
                mitre_hint: Some("T1021".into()),
                mitre_techniques: vec!["T1021".into(), "T1133".into()],
                audit_hash: None,
                dedupe_key: format!("port_exposure:{}:{}", addr, port),
                hit_count: 1,
                details: json!({ "port": port, "address": addr }),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
            }
        }

        self.drain_wave2_detections(true);
    }

    pub fn run_kernel_intel_cycle_sync(
        self: &Arc<Self>,
        max_new_binaries: usize,
        dispatch_alerts: bool,
    ) -> Vec<(String, String, LiveProcess)> {
        let mut procs = self
            .last_sample
            .read()
            .map(|s| s.processes.clone())
            .unwrap_or_default();

        // Prioritize risky / networked / non-Windows binaries for Authenticode batch
        procs.sort_by_key(|p| {
            (
                if p.risk_score > 0.0 { 0 } else { 1 },
                if p.external_socket_count > 0 { 0 } else { 1 },
                if !p.exe.to_ascii_lowercase().starts_with(r"c:\windows\") { 0 } else { 1 },
            )
        });

        let mut seen = HashSet::new();
        let mut paths = Vec::new();
        for p in &procs {
            let ex = p.exe.trim();
            if !ex.is_empty() && seen.insert(ex.to_ascii_lowercase()) {
                paths.push(ex.to_string());
            }
        }

        let inspected = inspect_binaries_batch(&self.store, &paths, max_new_binaries);
        if !inspected.is_empty() {
            if let Ok(mut cache) = self.sig_cache.write() {
                for (k, v) in inspected {
                    if let Some(prev) = cache.get(&k) {
                        if (prev.malwarebazaar_status == "CLEAN" || prev.malwarebazaar_status == "MALICIOUS")
                            && v.malwarebazaar_status == "UNCHECKED"
                            && prev.sha256 == v.sha256
                        {
                            let mut merged = v;
                            merged.malwarebazaar_status = prev.malwarebazaar_status.clone();
                            merged.malwarebazaar_family = prev.malwarebazaar_family.clone();
                            cache.insert(k, merged);
                            continue;
                        }
                    }
                    cache.insert(k, v);
                }
            }
        }

        let enriched: Vec<LiveProcess> = procs.into_iter().map(|p| self.enrich_process(p)).collect();
        self.provenance.ingest_live_processes(&enriched);
        let prov_vecs = self.provenance.extract_ml_feature_vectors(32);
        let _ = self.ml_classifier.score_provenance_vectors(&prov_vecs);

        // Collect MalwareBazaar candidates (unsigned + networked/risky + unchecked)
        let mut mb_candidates = Vec::new();
        let mut seen_sha = HashSet::new();
        let mut unsigned_count = 0usize;
        for ep in &enriched {
            if ep.signature_status.eq_ignore_ascii_case("UNSIGNED") {
                unsigned_count += 1;
                if (ep.external_socket_count > 0 || ep.risk_score >= 45.0)
                    && ep.sha256.len() == 64
                    && ep.malwarebazaar_status.eq_ignore_ascii_case("UNCHECKED")
                    && seen_sha.insert(ep.sha256.clone())
                {
                    mb_candidates.push((ep.sha256.clone(), ep.exe.to_ascii_lowercase(), ep.clone()));
                }
            }
        }

        // Sysmon query (fills history + acts as fallback alongside real-time EvtSubscribe push)
        let (_sysmon_ok, raw_sysmon_events) = query_sysmon_events(None, 80);
        let sysmon_events: Vec<SysmonEvent> = raw_sysmon_events
            .into_iter()
            .filter(|ev| !self.is_own_or_internal_child(ev.pid, ev.parent_pid, &ev.command_line))
            .collect();
        if !sysmon_events.is_empty() {
            self.provenance.ingest_sysmon_events(&sysmon_events);
            self.archive_sysmon_to_store(&sysmon_events);
            let mut new_sigma_batch = Vec::new();
            for ev in &sysmon_events {
                let is_fresh = self
                    .seen_sysmon_ids
                    .lock()
                    .map(|mut s| s.insert(ev.id.clone()))
                    .unwrap_or(false);
                if is_fresh {
                    if let Ok(val) = serde_json::to_value(ev) {
                        new_sigma_batch.push(val);
                    }
                    self.record_sysmon_event_if_high_risk(ev, dispatch_alerts);
                }
            }
            if !new_sigma_batch.is_empty() {
                let hits = self.sigma.evaluate_events(&new_sigma_batch, "sysmon");
                self.record_sigma_hits(&hits, dispatch_alerts);
            }
            if let Ok(mut guard) = self.cached_sysmon.write() {
                *guard = sysmon_events;
            }
        }

        // Security SACL 4663 / 4625 / 4698 tail
        let (_sacl_ok, sacl_events) =
            read_security_sacl_tail(&self.project_root, 60, Some(self.own_pid));
        if !sacl_events.is_empty() {
            self.provenance.ingest_sacl_events(&sacl_events, self.own_pid);
            let mut new_sacl_sigma = Vec::new();
            for ev in &sacl_events {
                let is_fresh = self
                    .seen_sacl_ids
                    .lock()
                    .map(|mut s| s.insert(ev.id.clone()))
                    .unwrap_or(false);
                if is_fresh {
                    if let Ok(val) = serde_json::to_value(ev) {
                        new_sacl_sigma.push(val);
                    }
                    self.record_sacl_event(ev, dispatch_alerts);
                }
            }
            if !new_sacl_sigma.is_empty() {
                let hits = self.sigma.evaluate_events(&new_sacl_sigma, "security");
                self.record_sigma_hits(&hits, dispatch_alerts);
            }
            if let Ok(mut guard) = self.cached_sacl.write() {
                *guard = sacl_events;
            }
        }

        // Kernel posture refresh (<5ms native Win32 SCM + winreg)
        self.sync_hardening_sacl_status();
        let cap_mode = self
            .cached_capture_mode
            .read()
            .ok()
            .and_then(|c| c.clone())
            .or_else(|| self.netpulse.get_capture_mode());
        let wire_raw = self.wire_dpi.is_raw_active();
        let netpulse_raw = wire_raw
            || cap_mode
                .as_deref()
                .map(|m| m.to_ascii_lowercase().contains("raw"))
                .unwrap_or(false);
        let alerting_cfg = self.alerting.get_config();
        let posture = collect_kernel_posture(
            &self.project_root,
            netpulse_raw,
            alerting_cfg.configured && alerting_cfg.enabled,
            unsigned_count,
        );
        if let Ok(mut guard) = self.cached_posture.write() {
            *guard = posture;
        }

        // Multi-hop tainted provenance kill-chains
        self.record_provenance_chain_alerts(dispatch_alerts);

        mb_candidates
    }

    async fn check_malwarebazaar_for_proc(
        self: &Arc<Self>,
        sha256: String,
        exe_l: String,
        proc_info: LiveProcess,
    ) {
        let (status, family) = check_malwarebazaar_hash(&self.http_client, &sha256).await;
        if let Ok(mut cache) = self.sig_cache.write() {
            if let Some(rec) = cache.get_mut(&exe_l) {
                rec.malwarebazaar_status = status.clone();
                rec.malwarebazaar_family = family.clone();
                self.store.put_binary_intel(rec);
            }
        }
        if status == "MALICIOUS" {
            let fam = family.unwrap_or_else(|| "KnownMalware".into());
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "malwarebazaar_hit".into(),
                category: "malwarebazaar_hit".into(),
                severity: "CRITICAL".into(),
                title: format!(
                    "MalwareBazaar Threat Hit ({}): {} (PID {})",
                    fam, proc_info.name, proc_info.pid
                ),
                summary: format!(
                    "Confirmed malicious SHA-256 ({}) matched Abuse.ch MalwareBazaar family {}.",
                    sha256, fam
                ),
                source: "binary_intel".into(),
                subject_type: "process".into(),
                subject_id: proc_info.pid.to_string(),
                risk_score: 100.0,
                action: "ALERT_CRITICAL".into(),
                status: "open".into(),
                pid: Some(proc_info.pid),
                process_name: Some(proc_info.name.clone()),
                ip: proc_info.remote_ips.first().cloned(),
                remote_ip: proc_info.remote_ips.first().cloned(),
                file_path: Some(proc_info.exe.clone()),
                policy_id: Some("pol_lolbin_office_lineage".into()),
                mitre_hint: Some("T1204 / T1105".into()),
                mitre_techniques: vec!["T1204".into(), "T1105".into()],
                audit_hash: None,
                dedupe_key: format!("malwarebazaar:{}:{}", sha256, proc_info.pid),
                hit_count: 1,
                details: json!({ "sha256": sha256, "family": fam, "exe": proc_info.exe }),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, true);
            }
        }
    }

    pub fn refresh_slow_sensors_sync(self: &Arc<Self>, dispatch_alerts: bool) {
        // 1. DNS Cache Entropy
        let dns = collect_dns_cache(200);
        for df in evaluate_dns_entries(&dns) {
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "dns_entropy".into(),
                category: "dns_entropy".into(),
                severity: if df.risk_score >= 85.0 { "CRITICAL" } else { "HIGH" }.into(),
                title: format!(
                    "High-Entropy DNS Cache: {}",
                    df.domain.chars().take(48).collect::<String>()
                ),
                summary: df.reason.clone(),
                source: "dns_monitor".into(),
                subject_type: "detection".into(),
                subject_id: df.domain.clone(),
                risk_score: df.risk_score,
                action: "ALERT".into(),
                status: "open".into(),
                pid: None,
                process_name: None,
                ip: df.resolved_ips.first().cloned(),
                remote_ip: df.resolved_ips.first().cloned(),
                file_path: None,
                policy_id: Some("pol_dns_entropy".into()),
                mitre_hint: Some("T1071.004".into()),
                mitre_techniques: vec!["T1071.004".into(), "T1568.002".into()],
                audit_hash: None,
                dedupe_key: format!("dns_entropy:{}", df.domain),
                hit_count: 1,
                details: serde_json::to_value(&df).unwrap_or_default(),
            };
            if self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
        if let Ok(mut guard) = self.cached_dns.write() {
            *guard = dns;
        }

        // 2. Native Win32 Windows Event Logs (PowerShell / Defender / System)
        let logs = collect_windows_event_logs("all", 80);
        let mut ps_sigma = Vec::new();
        let mut def_sigma = Vec::new();
        for ev in &logs {
            let src_low = ev.source.to_ascii_lowercase();
            if src_low.contains("powershell") && is_tracebox_internal_script(&ev.message) {
                continue;
            }
            let is_fresh = self
                .seen_eventlog_ids
                .lock()
                .map(|mut s| s.insert(ev.id.clone()))
                .unwrap_or(false);
            if is_fresh {
                if let Ok(val) = serde_json::to_value(ev) {
                    if src_low.contains("powershell") {
                        ps_sigma.push(val);
                    } else if src_low.contains("defender") {
                        def_sigma.push(val);
                    }
                }
            }
            if ev.risk_score >= 40.0 {
                let cat = if src_low.contains("defender") {
                    "defender_log"
                } else {
                    "powershell_log"
                };
                let sev = if ev.risk_score >= 80.0 {
                    "CRITICAL"
                } else if ev.risk_score >= 60.0 {
                    "HIGH"
                } else {
                    "MEDIUM"
                };
                let det = LiveDetection {
                    id: String::new(),
                    detection_id: String::new(),
                    ts: ev.timestamp.clone(),
                    det_type: cat.into(),
                    category: cat.into(),
                    severity: sev.into(),
                    title: format!("Windows {} Event {}", ev.source, ev.event_id),
                    summary: ev.message.chars().take(240).collect(),
                    source: "eventlog".into(),
                    subject_type: "eventlog".into(),
                    subject_id: ev.id.clone(),
                    risk_score: ev.risk_score,
                    action: "ALERT".into(),
                    status: "open".into(),
                    pid: None,
                    process_name: None,
                    ip: None,
                    remote_ip: None,
                    file_path: None,
                    policy_id: None,
                    mitre_hint: ev.mitre_hint.clone().or_else(|| Some("T1059.001".into())),
                    mitre_techniques: vec![ev
                        .mitre_hint
                        .clone()
                        .unwrap_or_else(|| "T1059.001".into())],
                    audit_hash: None,
                    dedupe_key: format!("winlog:{}", ev.id),
                    hit_count: 1,
                    details: serde_json::to_value(ev).unwrap_or_default(),
                };
                let (stored, is_new) = self.store.record_detection(det);
                if is_new {
                    self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                }
            }
        }
        if !ps_sigma.is_empty() {
            let hits = self.sigma.evaluate_events(&ps_sigma, "powershell");
            self.record_sigma_hits(&hits, dispatch_alerts);
        }
        if !def_sigma.is_empty() {
            let hits = self.sigma.evaluate_events(&def_sigma, "defender");
            self.record_sigma_hits(&hits, dispatch_alerts);
        }
        if let Ok(mut guard) = self.cached_eventlogs.write() {
            *guard = logs;
        }

        // 3. NetPulse 3D Live Snapshot & Read-Only SQLite Forensic Vault
        let (live_eps, lan_devs, np_alerts, cap_mode) = self.netpulse.read_live_snapshot();
        if let Ok(mut g) = self.cached_live_endpoints.write() {
            *g = live_eps;
        }
        if let Ok(mut g) = self.cached_lan_devices.write() {
            *g = lan_devs;
        }
        if let Ok(mut g) = self.cached_capture_mode.write() {
            *g = cap_mode;
        }
        for alert in np_alerts.into_iter().take(25) {
            let title = alert
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("NetPulse Live Network Alert")
                .to_string();
            let detail = alert
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let target_id = alert
                .get("target_id")
                .and_then(Value::as_str)
                .unwrap_or(&title)
                .to_string();
            let remote_ip = target_id
                .split_once("remote:")
                .map(|(_, ip)| ip.to_string());
            let sev_raw = alert
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("watch")
                .to_ascii_lowercase();
            let sev = if sev_raw == "critical" || sev_raw == "threat" {
                "CRITICAL"
            } else if sev_raw == "anomaly" {
                "HIGH"
            } else {
                "MEDIUM"
            };
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "netpulse_alert".into(),
                category: "netpulse_alert".into(),
                severity: sev.into(),
                title: title.clone(),
                summary: if detail.is_empty() { title.clone() } else { detail },
                source: "netpulse".into(),
                subject_type: if remote_ip.is_some() { "ip" } else { "detection" }.into(),
                subject_id: remote_ip.clone().unwrap_or_else(|| target_id.clone()),
                risk_score: if sev == "CRITICAL" { 90.0 } else if sev == "HIGH" { 76.0 } else { 48.0 },
                action: "ALERT".into(),
                status: "open".into(),
                pid: None,
                process_name: None,
                ip: remote_ip.clone(),
                remote_ip,
                file_path: None,
                policy_id: None,
                mitre_hint: Some("T1071".into()),
                mitre_techniques: vec!["T1071".into(), "T1041".into()],
                audit_hash: None,
                dedupe_key: format!("netpulse:{}:{}", target_id, title),
                hit_count: 1,
                details: alert,
            };
            if self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
            }
        }
        let vault_len = self.netpulse.read_vault_endpoints(2000).len();
        if let Ok(mut g) = self.cached_vault_count.write() {
            *g = vault_len;
        }
    }

    pub fn run_memory_and_ram_yara_sweep_sync(
        self: &Arc<Self>,
        max_procs: usize,
        dispatch_alerts: bool,
    ) -> MemoryOverview {
        self.run_memory_and_ram_yara_sweep_with_cache(max_procs, dispatch_alerts, false)
    }

    pub fn run_memory_and_ram_yara_sweep_with_cache(
        self: &Arc<Self>,
        max_procs: usize,
        dispatch_alerts: bool,
        use_dirty_cache: bool,
    ) -> MemoryOverview {
        let procs = self.get_enriched_processes();
        let overview = if use_dirty_cache {
            let now = Instant::now();
            let mut dirty_procs: Vec<LiveProcess> = Vec::with_capacity(procs.len());
            let mut reused_findings: Vec<MemoryScanResult> = Vec::new();
            let live_pid_set: HashSet<u32> = procs.iter().map(|p| p.pid).collect();

            if let Ok(mut cache) = self.memory_dirty_cache.lock() {
                cache.retain(|pid, _| live_pid_set.contains(pid));
                for p in &procs {
                    let mem_bucket = (p.memory_mb * 2.0).round().max(0.0) as u64;
                    if let Some((prev_bucket, ts, cached)) = cache.get(&p.pid) {
                        let clean_cached = cached.error.is_none()
                            && !cached.reflective_pe_detected
                            && cached.unbacked_rwx_regions == 0
                            && cached.suspicious_regions.is_empty();
                        if clean_cached
                            && *prev_bucket == mem_bucket
                            && now.duration_since(*ts) < Duration::from_secs(90)
                        {
                            self.memory_dirty_hits.fetch_add(1, Ordering::Relaxed);
                            reused_findings.push(cached.clone());
                            continue;
                        }
                    }
                    self.memory_dirty_misses.fetch_add(1, Ordering::Relaxed);
                    dirty_procs.push(p.clone());
                }
            } else {
                dirty_procs = procs.clone();
            }

            let mut fresh = scan_priority_processes_with_gpu(
                &dirty_procs,
                max_procs,
                Some(&self.yarax),
                Some(&self.gpu_compute),
            );
            if let Ok(mut cache) = self.memory_dirty_cache.lock() {
                let mem_lookup: HashMap<u32, u64> = dirty_procs
                    .iter()
                    .map(|p| (p.pid, (p.memory_mb * 2.0).round().max(0.0) as u64))
                    .collect();
                for f in &fresh.findings {
                    if let Some(&bucket) = mem_lookup.get(&f.pid) {
                        cache.insert(f.pid, (bucket, now, f.clone()));
                    }
                }
            }
            for r in reused_findings {
                if fresh.findings.len() < max_procs.clamp(1, 64) {
                    fresh.findings.push(r);
                }
            }
            fresh.scanned_processes = fresh.findings.len();
            fresh
        } else {
            scan_priority_processes_with_gpu(
                &procs,
                max_procs,
                Some(&self.yarax),
                Some(&self.gpu_compute),
            )
        };
        self.provenance.ingest_memory_findings(&overview);

        for f in &overview.findings {
            if f.error.is_some() {
                continue;
            }
            let has_ram_yara = f
                .suspicious_regions
                .iter()
                .any(|r| !r.yara_ram_matches.is_empty());
            if !f.reflective_pe_detected && !has_ram_yara && !(f.unbacked_rwx_regions > 0 && !f.is_jit_process) {
                continue;
            }
            let sev = if f.reflective_pe_detected || has_ram_yara || f.risk_score >= 90.0 {
                "CRITICAL"
            } else {
                "HIGH"
            };
            let title = if has_ram_yara {
                format!("In-RAM YARA-X Malware Match: {} (PID {})", f.process_name, f.pid)
            } else if f.reflective_pe_detected {
                format!("Reflective PE Memory Injection: {} (PID {})", f.process_name, f.pid)
            } else {
                format!("Unbacked Non-JIT RWX Violation: {} (PID {})", f.process_name, f.pid)
            };
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "memory_injection".into(),
                category: "memory_injection".into(),
                severity: sev.into(),
                title,
                summary: f.risk_reasons.join("; "),
                source: "rust_memory_yarax".into(),
                subject_type: "process".into(),
                subject_id: f.pid.to_string(),
                risk_score: f.risk_score,
                action: "ALERT_CRITICAL".into(),
                status: "open".into(),
                pid: Some(f.pid),
                process_name: Some(f.process_name.clone()),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: None,
                mitre_hint: Some(if f.reflective_pe_detected { "T1620" } else { "T1055" }.into()),
                mitre_techniques: vec!["T1055".into(), "T1620".into()],
                audit_hash: None,
                dedupe_key: format!("memory:{}:{}", f.pid, if f.reflective_pe_detected { "pe" } else { "rwx" }),
                hit_count: 1,
                details: serde_json::to_value(f).unwrap_or_default(),
            };
            if !f.reflective_pe_detected && !has_ram_yara && self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }

        self.record_provenance_chain_alerts(dispatch_alerts);
        if let Ok(mut guard) = self.cached_memory.write() {
            *guard = overview.clone();
        }
        let _ = self.anti_evasion.scan_processes(&procs, 12);
        let _ = self.byovd.scan_live();
        self.drain_wave2_detections(dispatch_alerts);
        overview
    }

    pub fn run_yarax_unsigned_scan_sync(self: &Arc<Self>, max_files: usize, dispatch_alerts: bool) {
        let procs = self.get_enriched_processes();
        let mut scanned = 0usize;
        for p in procs {
            if scanned >= max_files {
                break;
            }
            if !p.signature_status.eq_ignore_ascii_case("UNSIGNED") {
                continue;
            }
            let exe = p.exe.trim();
            if exe.is_empty() {
                continue;
            }
            let exe_l = exe.to_ascii_lowercase();
            // Self-exclude our own binary which embeds UI Sigma/YARA templates
            if exe_l.ends_with("tracebox.exe") {
                continue;
            }
            let fresh = self
                .seen_yarax_paths
                .lock()
                .map(|mut s| s.insert(exe_l.clone()))
                .unwrap_or(false);
            if !fresh {
                continue;
            }
            let res = self
                .yarax
                .scan_file_with_gpu(Path::new(exe), Some(p.pid), Some(&self.gpu_compute));
            scanned += res.scanned_files;
            self.record_yarax_matches(&res.matches, Some(p.pid), Some(&p.name), dispatch_alerts);
        }
    }

    pub fn run_persistence_scan_sync(
        self: &Arc<Self>,
        force: bool,
        dispatch_alerts: bool,
    ) -> PersistenceResponse {
        let posture = self.cached_posture.read().ok().map(|p| p.clone());
        let res = self.persistence.scan(force, posture.as_ref());
        for entry in &res.entries {
            if !entry.is_new_drift {
                continue;
            }
            let sev = if entry.risk_score >= 85.0 { "CRITICAL" } else { "HIGH" };
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "persistence_drift".into(),
                category: "persistence_drift".into(),
                severity: sev.into(),
                title: format!("Persistence Drift ({}): {}", entry.category, entry.name),
                summary: if entry.risk_reasons.is_empty() {
                    format!("New autostart entry at {}: {}", entry.location, entry.command)
                } else {
                    entry.risk_reasons.join("; ")
                },
                source: "persistence_hunter".into(),
                subject_type: "detection".into(),
                subject_id: entry.id.clone(),
                risk_score: entry.risk_score.max(65.0),
                action: "ALERT".into(),
                status: "open".into(),
                pid: None,
                process_name: None,
                ip: None,
                remote_ip: None,
                file_path: Some(entry.location.clone()),
                policy_id: None,
                mitre_hint: Some(entry.mitre.clone()),
                mitre_techniques: vec![entry.mitre.clone()],
                audit_hash: None,
                dedupe_key: format!("persist_drift:{}", entry.id),
                hit_count: 1,
                details: serde_json::to_value(entry).unwrap_or_default(),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
        if let Ok(mut guard) = self.cached_persistence.write() {
            *guard = Some(res.clone());
        }
        res
    }

    // ========================================================================
    // Shared Detection Recorders (Smart Deduplication)
    // ========================================================================

    fn record_sigma_hits(self: &Arc<Self>, hits: &[SigmaHit], dispatch_alerts: bool) {
        for hit in hits {
            let lvl = hit.level.to_ascii_lowercase();
            if lvl != "high" && lvl != "critical" {
                continue;
            }
            let sev = if lvl == "critical" { "CRITICAL" } else { "HIGH" };
            let actor = hit
                .pid
                .map(|p| p.to_string())
                .or_else(|| hit.process_name.clone())
                .unwrap_or_else(|| hit.source_type.clone())
                .to_ascii_lowercase();
            let target_basis = format!("{}:{}", hit.summary, hit.rule_id).to_ascii_lowercase();
            let mut hasher = Sha256::new();
            hasher.update(target_basis.as_bytes());
            let hash_short = &hex::encode(hasher.finalize())[..12];

            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: hit.ts.clone(),
                det_type: "sigma_hit".into(),
                category: "sigma_hit".into(),
                severity: sev.into(),
                title: format!("Sigma [{}]: {}", sev, hit.rule_title),
                summary: hit.summary.chars().take(300).collect(),
                source: "sigma_engine".into(),
                subject_type: if hit.pid.is_some() { "process" } else { "eventlog" }.into(),
                subject_id: hit.pid.map(|p| p.to_string()).unwrap_or_else(|| hit.id.clone()),
                risk_score: if sev == "CRITICAL" { 92.0 } else { 76.0 },
                action: "ALERT".into(),
                status: "open".into(),
                pid: hit.pid,
                process_name: hit.process_name.clone(),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: Some(hit.rule_id.clone()),
                mitre_hint: hit.mitre.first().cloned(),
                mitre_techniques: hit.mitre.clone(),
                audit_hash: None,
                dedupe_key: format!("sigma:{}:{}:{}", hit.rule_id, actor, hash_short),
                hit_count: 1,
                details: serde_json::to_value(hit).unwrap_or_default(),
            };
            if self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
    }

    fn record_yarax_matches(
        self: &Arc<Self>,
        matches: &[YaraXMatch],
        pid: Option<u32>,
        process_name: Option<&str>,
        dispatch_alerts: bool,
    ) {
        for m in matches {
            let sev = match m.severity.to_ascii_uppercase().as_str() {
                "CRITICAL" => "CRITICAL",
                "HIGH" => "HIGH",
                _ => "MEDIUM",
            };
            let fname = Path::new(&m.file_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&m.file_path);
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: m.ts.clone(),
                det_type: "yarax_match".into(),
                category: "yarax_match".into(),
                severity: sev.into(),
                title: format!("YARA-X Match ({}): {}", m.rule, fname),
                summary: m
                    .meta
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("Native Rust YARA-X signature matched target.")
                    .to_string(),
                source: "yarax_scanner".into(),
                subject_type: if pid.is_some() { "process" } else { "detection" }.into(),
                subject_id: pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| format!("yarax:{}:{}", m.rule, fname)),
                risk_score: if sev == "CRITICAL" { 96.0 } else { 82.0 },
                action: "ALERT_CRITICAL".into(),
                status: "open".into(),
                pid,
                process_name: process_name.map(str::to_string),
                ip: None,
                remote_ip: None,
                file_path: Some(m.file_path.clone()),
                policy_id: Some(m.rule.clone()),
                mitre_hint: Some(m.mitre.clone()),
                mitre_techniques: vec![m.mitre.clone()],
                audit_hash: None,
                dedupe_key: format!("yarax:{}:{}", m.rule, m.file_path.to_ascii_lowercase()),
                hit_count: 1,
                details: serde_json::to_value(m).unwrap_or_default(),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
    }

    fn record_sysmon_event_if_high_risk(self: &Arc<Self>, ev: &SysmonEvent, dispatch_alerts: bool) {
        if ev.risk_score < 65.0 {
            return;
        }
        let (cat, title) = if ev.event_id == 11
            && ev.target_filename.to_ascii_lowercase().contains("tracebox-canary")
        {
            (
                "sysmon_canary",
                format!("Sysmon ID 11 Canary FileCreate: {} -> {}", ev.process_name, ev.target_filename),
            )
        } else if ev.event_id == 22 {
            (
                "sysmon_dns",
                format!("Sysmon ID 22 Suspicious DNS: {} -> {}", ev.process_name, ev.query_name),
            )
        } else if ev.event_id == 3 {
            (
                "sysmon_net",
                format!("Sysmon ID 3 NetworkConnect: {} -> {}", ev.process_name, ev.destination_ip),
            )
        } else {
            (
                "sysmon_kernel",
                format!(
                    "Sysmon ID {} {}: {} -> {}",
                    ev.event_id, ev.event_name, ev.parent_name, ev.process_name
                ),
            )
        };
        let sev = if ev.risk_score >= 85.0 { "CRITICAL" } else { "HIGH" };
        let det = LiveDetection {
            id: String::new(),
            detection_id: String::new(),
            ts: ev.timestamp.clone(),
            det_type: cat.into(),
            category: cat.into(),
            severity: sev.into(),
            title,
            summary: if ev.risk_reasons.is_empty() {
                ev.command_line.chars().take(260).collect()
            } else {
                ev.risk_reasons.join("; ")
            },
            source: "sysmon_kernel".into(),
            subject_type: "eventlog".into(),
            subject_id: ev.id.clone(),
            risk_score: ev.risk_score,
            action: "ALERT".into(),
            status: "open".into(),
            pid: ev.pid,
            process_name: Some(ev.process_name.clone()),
            ip: if ev.destination_ip.is_empty() { None } else { Some(ev.destination_ip.clone()) },
            remote_ip: if ev.destination_ip.is_empty() { None } else { Some(ev.destination_ip.clone()) },
            file_path: if !ev.target_filename.is_empty() {
                Some(ev.target_filename.clone())
            } else if !ev.image.is_empty() {
                Some(ev.image.clone())
            } else {
                None
            },
            policy_id: None,
            mitre_hint: ev.mitre_hint.clone(),
            mitre_techniques: ev.mitre_hint.clone().into_iter().collect(),
            audit_hash: None,
            dedupe_key: format!("sysmon:{}", ev.id),
            hit_count: 1,
            details: serde_json::to_value(ev).unwrap_or_default(),
        };
        if self.allowlist.is_detection_suppressed(&det) {
            return;
        }
        let (stored, is_new) = self.store.record_detection(det);
        if is_new {
            self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
            self.dispatch_alert_if_critical(&stored, dispatch_alerts);
        }
    }

    fn record_sacl_event(self: &Arc<Self>, ev: &SecuritySaclEvent, dispatch_alerts: bool) {
        if ev.event_id == 4663 && ev.pid == Some(self.own_pid) {
            return;
        }
        if ev.event_id == 4663 {
            let is_canary = ev.object_name.to_ascii_lowercase().contains("tracebox-canary");
            if !is_canary {
                // Route non-canary 4663 object access strictly through Infostealer Credential-Vault Guard
                let procs = self.get_enriched_processes();
                let lookup = |pid: u32| -> (String, String) {
                    procs
                        .iter()
                        .find(|p| p.pid == pid)
                        .map(|p| (p.signature_status.clone(), p.signer.clone()))
                        .unwrap_or_else(|| ("UNKNOWN".to_string(), String::new()))
                };
                if let Some(alert) = self.credential_guard.evaluate_sacl_event_with_gate(
                    ev,
                    self.own_pid,
                    &self.allowlist,
                    &lookup,
                    Some(&self.process_integrity),
                ) {
                    self.on_credential_vault_alert(alert, dispatch_alerts);
                }
                return;
            }
        }
        let (cat, sev, rscore, title) = match ev.event_id {
            4663 => {
                let is_canary = ev.object_name.to_ascii_lowercase().contains("tracebox-canary");
                let base = Path::new(&ev.process_name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&ev.process_name);
                let obj = Path::new(&ev.object_name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&ev.object_name);
                (
                    "sacl_canary_read",
                    if is_canary || ev.risk_score >= 85.0 { "CRITICAL" } else { "HIGH" },
                    ev.risk_score.max(if is_canary { 98.0 } else { 72.0 }),
                    format!("Kernel SACL 4663 Access: {} (PID {:?}) -> {}", base, ev.pid.unwrap_or(0), obj),
                )
            }
            4625 => (
                "security_logon_fail",
                if ev.risk_score >= 85.0 { "CRITICAL" } else { "HIGH" },
                ev.risk_score.max(75.0),
                format!("Security 4625 Failed Logon: {} ({})", ev.user, ev.source_ip),
            ),
            4698 | 4720 | 4732 => (
                "security_audit",
                if ev.risk_score >= 80.0 { "CRITICAL" } else { "HIGH" },
                ev.risk_score.max(70.0),
                format!("Security Event {}: {}", ev.event_id, ev.user),
            ),
            _ => return,
        };
        let det = LiveDetection {
            id: String::new(),
            detection_id: String::new(),
            ts: ev.timestamp.clone(),
            det_type: cat.into(),
            category: cat.into(),
            severity: sev.into(),
            title,
            summary: ev.message.chars().take(300).collect(),
            source: "security_sacl".into(),
            subject_type: "eventlog".into(),
            subject_id: ev.id.clone(),
            risk_score: rscore,
            action: "ALERT".into(),
            status: "open".into(),
            pid: ev.pid,
            process_name: Some(ev.process_name.clone()),
            ip: if ev.source_ip.is_empty() { None } else { Some(ev.source_ip.clone()) },
            remote_ip: if ev.source_ip.is_empty() { None } else { Some(ev.source_ip.clone()) },
            file_path: if ev.object_name.is_empty() { None } else { Some(ev.object_name.clone()) },
            policy_id: if ev.event_id == 4663 { Some("pol_canary_auto_alert".into()) } else { None },
            mitre_hint: ev.mitre_hint.clone().or_else(|| Some("T1005".into())),
            mitre_techniques: vec![ev.mitre_hint.clone().unwrap_or_else(|| "T1005".into())],
            audit_hash: None,
            dedupe_key: format!("sacl:{}", ev.id),
            hit_count: 1,
            details: serde_json::to_value(ev).unwrap_or_default(),
        };
        if self.allowlist.is_detection_suppressed(&det) {
            return;
        }
        let (stored, is_new) = self.store.record_detection(det);
        if is_new {
            self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
            self.dispatch_alert_if_critical(&stored, dispatch_alerts);
        }
    }

    fn record_provenance_chain_alerts(self: &Arc<Self>, dispatch_alerts: bool) {
        let graph = self.provenance.get_graph(10);
        for chain in graph.tainted_chains {
            if chain.hop_count < 2 || chain.risk_score < 75.0 {
                continue;
            }
            let sev = if chain.risk_score >= 88.0 { "CRITICAL" } else { "HIGH" };
            let preview = chain.taints.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: "provenance_chain".into(),
                category: "provenance_chain".into(),
                severity: sev.into(),
                title: format!(
                    "Multi-Hop Tainted Chain ({} Hops): {} [{}]",
                    chain.hop_count, chain.root_process, preview
                ),
                summary: chain.summary.chars().take(300).collect(),
                source: "provenance_graph".into(),
                subject_type: "detection".into(),
                subject_id: chain.chain_id.clone(),
                risk_score: chain.risk_score,
                action: "ALERT".into(),
                status: "open".into(),
                pid: None,
                process_name: Some(chain.root_process.clone()),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: None,
                mitre_hint: chain.mitre_techniques.first().cloned(),
                mitre_techniques: chain.mitre_techniques.clone(),
                audit_hash: None,
                dedupe_key: format!("prov_chain:{}", chain.chain_id),
                hit_count: 1,
                details: serde_json::to_value(&chain).unwrap_or_default(),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
    }

    // ========================================================================
    // High-Level REST API Methods (Called Directly by Axum in `server.rs`)
    // ========================================================================

    pub fn get_wire_dpi_snapshot(&self) -> WireDpiSnapshot {
        self.wire_dpi.snapshot()
    }

    pub fn get_wire_status_v2(&self) -> WireStatusV2 {
        let dns_etw = self
            .etw
            .status()
            .providers_active
            .iter()
            .any(|p| p == "DNS-Client");
        self.wire_dpi.status_v2(dns_etw)
    }

    pub fn get_anti_evasion_overview(
        &self,
        limit: Option<usize>,
        pid: Option<u32>,
    ) -> AntiEvasionOverview {
        self.anti_evasion.overview(limit, pid)
    }

    pub fn get_byovd_status(
        &self,
        limit: Option<usize>,
        sha256: Option<&str>,
        driver: Option<&str>,
    ) -> ByovdStatusResponse {
        self.byovd.query_status(limit, sha256, driver)
    }

    pub fn get_surveillance_status(
        &self,
        limit: Option<usize>,
        kind: Option<&str>,
        window_secs: Option<u64>,
    ) -> SurveillanceStatus {
        self.surveillance_guard.status(limit, kind, window_secs)
    }

    pub fn get_sensor_status(&self) -> SensorStatusSnapshot {
        self.sensor_backend.status()
    }

    pub fn run_atomic_bench(
        &self,
        req: Option<&AtomicBenchRequest>,
    ) -> Result<AtomicBenchReport, (u16, String)> {
        crate::engine::bench::run_atomic_benchmark(Some(&self.sensor_backend), req)
    }

    pub fn get_edr_telemetry(&self) -> EdrTelemetryScorecard {
        crate::engine::edr_telemetry::evaluate_edr_telemetry(self)
    }

    pub fn refresh_process_integrity_cache(&self, max_procs: usize) {
        let cap = max_procs.clamp(1, 24);
        let mut procs = self
            .last_sample
            .read()
            .map(|s| s.processes.clone())
            .unwrap_or_default();
        if procs.is_empty() {
            if let Ok(mut mon) = self.process_monitor.lock() {
                let sample = mon.sample();
                procs = sample.processes.clone();
                if let Ok(mut g) = self.last_sample.write() {
                    *g = sample;
                }
            }
        }
        procs.sort_by_key(|p| {
            let nl = p.name.to_ascii_lowercase();
            let is_browser = matches!(
                nl.as_str(),
                "chrome.exe" | "brave.exe" | "msedge.exe" | "msedgewebview2.exe" | "firefox.exe"
            );
            (
                if p.pid == self.own_pid { 0 } else if is_browser { 1 } else if p.is_script_interpreter { 2 } else if p.external_socket_count > 0 { 3 } else { 4 },
                if p.pid <= 4 { 1 } else { 0 },
            )
        });
        let mut checked = 0usize;
        let mut saw_own = false;
        for p in procs {
            if p.pid <= 4 {
                continue;
            }
            if p.pid == self.own_pid {
                saw_own = true;
            }
            let _ = self.process_integrity.verify_pid(p.pid, &[]);
            checked += 1;
            if checked >= cap {
                break;
            }
        }
        if !saw_own {
            let _ = self.process_integrity.verify_pid(self.own_pid, &[]);
        }
    }

    pub fn get_sanitized_process_integrity_verdicts(&self) -> Vec<ProcessIntegrityVerdict> {
        let mut verdicts = self.process_integrity.cached_verdicts();
        if verdicts.is_empty() {
            self.refresh_process_integrity_cache(8);
            verdicts = self.process_integrity.cached_verdicts();
        }
        for v in &mut verdicts {
            v.process_name = sanitize_r5_text(&v.process_name);
            v.exe_path = sanitize_r5_text(&v.exe_path);
            v.signer_cn = sanitize_r5_text(&v.signer_cn);
            v.parent_name = sanitize_r5_text(&v.parent_name);
            v.cdp_flags_detected = v
                .cdp_flags_detected
                .iter()
                .map(|f| sanitize_r5_text(f))
                .collect();
            v.untrusted_dlls = v
                .untrusted_dlls
                .iter()
                .map(|d| sanitize_r5_text(d))
                .collect();
            v.failure_reasons = v
                .failure_reasons
                .iter()
                .map(|r| sanitize_r5_text(r))
                .collect();
        }
        verdicts
    }

    fn archive_processes_to_store(&self, procs: &[LiveProcess]) {
        if procs.is_empty() {
            return;
        }
        let now_iso = utc_now_iso();
        let now_ep = chrono::Utc::now().timestamp().max(0);
        let mut batch = Vec::with_capacity(procs.len().min(200));
        for p in procs.iter().take(200) {
            if p.pid == 0 || p.pid == self.own_pid || p.name.trim().is_empty() {
                continue;
            }
            let image = if !p.exe.trim().is_empty() {
                p.exe.trim().to_string()
            } else {
                p.name.trim().to_string()
            };
            let mut h = Sha256::new();
            h.update(
                format!(
                    "proc|{}|{}|{}|{}",
                    p.pid,
                    p.name,
                    image,
                    p.cmdline.chars().take(120).collect::<String>()
                )
                .as_bytes(),
            );
            batch.push(TelemetryArchiveEvent {
                id: 0,
                ts: now_iso.clone(),
                ts_epoch: now_ep,
                source_type: "process".to_string(),
                process_name: p.name.clone(),
                image,
                parent_image: p.parent_name.clone(),
                command_line: p.cmdline.clone(),
                target_filename: String::new(),
                query_name: String::new(),
                destination_ip: p.remote_ips.first().cloned().unwrap_or_default(),
                destination_port: None,
                event_id: Some(1),
                payload_json: "{}".to_string(),
                dedupe_hash: hex::encode(h.finalize()),
            });
        }
        if !batch.is_empty() {
            let _ = self.store.archive_telemetry_events(&batch, 24);
        }
    }

    fn archive_sysmon_to_store(&self, events: &[SysmonEvent]) {
        if events.is_empty() {
            return;
        }
        let now_ep = chrono::Utc::now().timestamp().max(0);
        let mut batch = Vec::with_capacity(events.len());
        for ev in events {
            if ev.pid == Some(self.own_pid) {
                continue;
            }
            let mut h = Sha256::new();
            h.update(
                format!(
                    "sysmon|{}|{}|{:?}|{}|{}|{}",
                    ev.id, ev.event_id, ev.pid, ev.image, ev.target_filename, ev.query_name
                )
                .as_bytes(),
            );
            batch.push(TelemetryArchiveEvent {
                id: 0,
                ts: if ev.timestamp.is_empty() {
                    utc_now_iso()
                } else {
                    ev.timestamp.clone()
                },
                ts_epoch: now_ep,
                source_type: "sysmon".to_string(),
                process_name: ev.process_name.clone(),
                image: ev.image.clone(),
                parent_image: ev.parent_image.clone(),
                command_line: ev.command_line.clone(),
                target_filename: ev.target_filename.clone(),
                query_name: ev.query_name.clone(),
                destination_ip: ev.destination_ip.clone(),
                destination_port: ev.destination_port,
                event_id: Some(ev.event_id),
                payload_json: "{}".to_string(),
                dedupe_hash: hex::encode(h.finalize()),
            });
        }
        if !batch.is_empty() {
            let _ = self.store.archive_telemetry_events(&batch, 24);
        }
    }

    pub fn ensure_telemetry_seeded_for_backtest(&self) {
        if self.store.count_telemetry_events() > 0 {
            return;
        }
        let mut procs = self
            .last_sample
            .read()
            .map(|s| s.processes.clone())
            .unwrap_or_default();
        if procs.is_empty() {
            if let Ok(mut mon) = self.process_monitor.lock() {
                let sample = mon.sample();
                procs = sample.processes.clone();
                if let Ok(mut g) = self.last_sample.write() {
                    *g = sample;
                }
            }
        }
        self.archive_processes_to_store(&procs);
    }

    pub fn get_ai_status(&self) -> AiStatusResponse {
        let prov_vecs = self.provenance.extract_ml_feature_vectors(16);
        if !prov_vecs.is_empty() {
            let _ = self.ml_classifier.score_provenance_vectors(&prov_vecs);
        } else if self.ml_classifier.provenance_mlp_summary().vectors_scored == 0 {
            // Score baseline root vector so provenance_mlp counters are active even on empty graph
            let _ = self
                .ml_classifier
                .score_provenance_vectors(&[("baseline:root".to_string(), [0.15; 8])]);
        }
        let inline = self.ml_classifier.inline_status();
        let prov_mlp = self.ml_classifier.provenance_mlp_summary();
        let llm_bridge = self
            .cached_llm_status
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| default_llm_bridge_status());
        let sigmerge = self.sigmerge.status(&self.store);
        let offline = !llm_bridge.discovered && !llm_bridge.cloud_configured;

        AiStatusResponse {
            enabled: inline.enabled,
            ready: inline.ready,
            offline,
            backend: inline.backend.clone(),
            mode: llm_bridge.mode.clone(),
            model_bytes: inline.model_bytes,
            footprint_mb: inline.footprint_mb,
            avg_latency_ms: inline.avg_latency_ms,
            last_latency_ms: inline.last_latency_ms,
            classifications_total: inline.classifications_total,
            inline_error: inline.inline_error.clone(),
            inline_classifier: inline,
            provenance_mlp: prov_mlp,
            llm_bridge,
            sigmerge,
            recent_classifications: self.ml_classifier.recent_records(12),
        }
    }

    pub async fn probe_and_get_ai_status(&self) -> AiStatusResponse {
        let discovered = crate::engine::ai_soc::discover_local_llm(&self.http_client).await;
        if let Ok(mut g) = self.cached_llm_status.write() {
            *g = discovered;
        }
        self.get_ai_status()
    }

    pub fn run_sigmerge_backtest(&self, req: &BacktestRequest) -> Result<BacktestReport, (u16, String)> {
        self.ensure_telemetry_seeded_for_backtest();
        self.sigmerge
            .backtest_and_maybe_arm(&self.store, &self.sigma, &self.yarax, req)
    }

    fn drain_wave2_detections(self: &Arc<Self>, dispatch_alerts: bool) {
        let etw_st = self.etw.status();
        let dns_etw = etw_st.providers_active.iter().any(|p| p == "DNS-Client");
        let win32k_etw = etw_st.providers_active.iter().any(|p| p == "Win32k");
        self.surveillance_guard.set_etw_win32k_active(win32k_etw);

        for wa in self.wire_dpi.evaluate_f11_and_drain_alerts(dns_etw) {
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: wa.ts.clone(),
                det_type: wa.category.clone(),
                category: wa.category.clone(),
                severity: wa.severity.clone(),
                title: wa.title.clone(),
                summary: wa.summary.clone(),
                source: "wire_dpi_v2".into(),
                subject_type: "network".into(),
                subject_id: format!("{}:{}", wa.remote_ip, wa.remote_port),
                risk_score: if wa.severity == "CRITICAL" { 94.0 } else { 78.0 },
                action: "ALERT".into(),
                status: "open".into(),
                pid: wa.pid,
                process_name: wa.process_name.clone(),
                ip: Some(wa.remote_ip.clone()),
                remote_ip: Some(wa.remote_ip.clone()),
                file_path: None,
                policy_id: None,
                mitre_hint: Some(wa.mitre.clone()),
                mitre_techniques: vec![wa.mitre.clone()],
                audit_hash: None,
                dedupe_key: format!("wire_v2:{}:{}:{}", wa.category, wa.remote_ip, wa.remote_port),
                hit_count: 1,
                details: serde_json::to_value(&wa).unwrap_or_default(),
            };
            if self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }

        for ba in self.byovd.drain_pending_alerts() {
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: ba.ts.clone(),
                det_type: "byovd_vulnerable_driver".into(),
                category: "byovd_vulnerable_driver".into(),
                severity: ba.severity.clone(),
                title: format!("BYOVD Vulnerable Driver: {} ({})", ba.driver_name, ba.cve),
                summary: ba.summary.clone(),
                source: "byovd_hunter".into(),
                subject_type: "driver".into(),
                subject_id: ba.driver_name.clone(),
                risk_score: if ba.severity == "CRITICAL" { 98.0 } else { 85.0 },
                action: "ALERT_CRITICAL".into(),
                status: "open".into(),
                pid: None,
                process_name: Some(ba.driver_name.clone()),
                ip: None,
                remote_ip: None,
                file_path: Some(ba.file_path.clone()),
                policy_id: None,
                mitre_hint: Some(ba.mitre.clone()),
                mitre_techniques: vec![ba.mitre.clone()],
                audit_hash: None,
                dedupe_key: format!("byovd:{}:{}", ba.driver_name, ba.sha256),
                hit_count: 1,
                details: serde_json::to_value(&ba).unwrap_or_default(),
            };
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }

        for sa in self.surveillance_guard.drain_pending_signals() {
            let det = LiveDetection {
                id: String::new(),
                detection_id: String::new(),
                ts: utc_now_iso(),
                det_type: sa.category.clone(),
                category: sa.category.clone(),
                severity: sa.severity.clone(),
                title: sa.title.clone(),
                summary: sa.summary.clone(),
                source: "surveillance_guard".into(),
                subject_type: "process".into(),
                subject_id: sa.pid.map(|p| p.to_string()).unwrap_or_else(|| sa.category.clone()),
                risk_score: if sa.severity == "CRITICAL" { 99.0 } else { 82.0 },
                action: "ALERT".into(),
                status: "open".into(),
                pid: sa.pid,
                process_name: sa.process_name.clone(),
                ip: None,
                remote_ip: None,
                file_path: None,
                policy_id: None,
                mitre_hint: Some(sa.mitre.clone()),
                mitre_techniques: vec![sa.mitre.clone()],
                audit_hash: None,
                dedupe_key: format!("surv:{}:{}", sa.category, sa.pid.unwrap_or(0)),
                hit_count: 1,
                details: sa.details.clone(),
            };
            if self.allowlist.is_detection_suppressed(&det) {
                continue;
            }
            let (stored, is_new) = self.store.record_detection(det);
            if is_new {
                self.broadcast("live_detection", serde_json::to_value(&stored).unwrap_or_default());
                self.dispatch_alert_if_critical(&stored, dispatch_alerts);
            }
        }
    }

    pub fn build_overview(&self) -> LiveOverviewResponse {
        let cap_mode = if self.wire_dpi.is_raw_active() {
            Some("RawPacketActive (Native Rust SIO_RCVALL)".to_string())
        } else {
            self.cached_capture_mode.read().ok().and_then(|c| c.clone())
        };
        let host = detect_host_info(self.netpulse.is_connected(), cap_mode);

        let mut sample = self.last_sample.read().map(|s| s.clone()).unwrap_or_else(|_| ProcessSample {
            processes: Vec::new(),
            listening_ports: Vec::new(),
            net_tx_bps: 0.0,
            net_rx_bps: 0.0,
            disk_read_bps: 0.0,
            disk_write_bps: 0.0,
            active_sockets: 0,
        });
        if sample.processes.is_empty() {
            if let Ok(mut mon) = self.process_monitor.lock() {
                sample = mon.sample();
            }
            if !sample.processes.is_empty() {
                if let Ok(mut g) = self.last_sample.write() {
                    if g.processes.is_empty() {
                        *g = sample.clone();
                    }
                }
            }
        }

        let dns = self.cached_dns.read().map(|d| d.clone()).unwrap_or_default();
        let high_ent_dns = dns.iter().filter(|d| d.is_high_entropy).count();
        let exposed_ports = sample
            .listening_ports
            .iter()
            .filter(|p| p.exposure == "ALL_INTERFACES")
            .count();

        let deception = self.canary.get_status();
        let live_eps = self.cached_live_endpoints.read().map(|v| v.len()).unwrap_or(0);
        let vault_eps = self.cached_vault_count.read().map(|v| *v).unwrap_or(0);
        let lan_count = self.cached_lan_devices.read().map(|v| v.len()).unwrap_or(0);

        let audit = self.store.verify_audit_chain();
        let avg_ms = self
            .enforcer_latency_sum_ms
            .lock()
            .ok()
            .map(|g| if g.1 > 0 { g.0 / g.1 as f64 } else { 0.35 })
            .unwrap_or(0.35);

        let metrics = LiveMetrics {
            net_tx_bps: sample.net_tx_bps,
            net_rx_bps: sample.net_rx_bps,
            disk_read_bps: sample.disk_read_bps,
            disk_write_bps: sample.disk_write_bps,
            total_processes: sample.processes.len(),
            networked_processes: sample
                .processes
                .iter()
                .filter(|p| p.socket_count > 0 || p.external_socket_count > 0)
                .count(),
            active_sockets: sample.active_sockets,
            external_endpoints_live: live_eps,
            external_endpoints_vault: vault_eps,
            lan_devices: lan_count,
            dns_cache_count: dns.len(),
            dns_high_entropy_count: high_ent_dns,
            exposed_ports_count: exposed_ports,
            canary_files_armed: deception.canary_files.len(),
            canary_trips: deception.trips.len(),
            active_detections: self.store.count_detections(),
            enforced_actions: self.store.count_enforced_actions(),
            avg_enforcer_ms: (avg_ms * 100.0).round() / 100.0,
            audit_chain_valid: audit.valid,
            audit_chain_length: audit.count,
        };

        let kernel_posture = self
            .cached_posture
            .read()
            .map(|p| p.clone())
            .unwrap_or_default();

        let ys = self.yarax.status();
        let ss = self.sigma.status();
        let mem = self.cached_memory.read().map(|m| m.clone()).unwrap_or_default();
        let prov = self.provenance.get_graph(8);
        let persist = self.cached_persistence.read().ok().and_then(|p| p.clone());

        let frontier_status = FrontierStatus {
            yarax_rules: ys.rules_loaded,
            yarax_matches: ys.total_matches as usize,
            sigma_rules: ss.rules_loaded,
            sigma_hits: ss.total_hits as usize,
            memory_rwx_alerts: mem.rwx_violations + mem.reflective_pe_hits,
            provenance_tainted_chains: prov.tainted_chains.len(),
            persistence_entries: persist.as_ref().map(|p| p.total_entries).unwrap_or(0),
            persistence_drift: persist.as_ref().map(|p| p.drift_count).unwrap_or(0),
            hardening_score_pct: persist.as_ref().map(|p| p.hardening.score_pct).unwrap_or(0),
        };

        let timeseries = self
            .timeseries
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();

        LiveOverviewResponse {
            host,
            metrics,
            timeseries,
            kernel_posture,
            frontier_status,
        }
    }

    pub fn build_topology(&self) -> TopologyGraph {
        let mut procs = self.get_enriched_processes();
        procs.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.external_socket_count.cmp(&a.external_socket_count))
                .then_with(|| b.socket_count.cmp(&a.socket_count))
        });

        let cap_mode = self.cached_capture_mode.read().ok().and_then(|c| c.clone());
        let host = detect_host_info(self.netpulse.is_connected(), cap_mode);
        let deception = self.canary.get_status();

        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        let host_id = "host:local".to_string();
        nodes.push(TopologyNode {
            id: host_id.clone(),
            stage: 1,
            node_type: "host".into(),
            label: host.hostname.clone(),
            sublabel: Some(format!(
                "{} · {}",
                host.local_ip,
                host.tailscale_ip.as_deref().unwrap_or("LOCAL")
            )),
            risk: Some(0.0),
            status: Some("PROTECTED".into()),
            details: Some(serde_json::to_value(&host).unwrap_or_default()),
        });

        let canary_id = "canary:vault".to_string();
        let tripped = !deception.trips.is_empty();
        nodes.push(TopologyNode {
            id: canary_id.clone(),
            stage: 1,
            node_type: "canary".into(),
            label: "Tracebox-Canary".into(),
            sublabel: Some(format!(
                "{} decoys · {} trips",
                deception.canary_files.len(),
                deception.trips.len()
            )),
            risk: Some(if tripped { 95.0 } else { 0.0 }),
            status: Some(if tripped { "TRIPPED" } else { "ARMED" }.into()),
            details: Some(json!({ "watched_dirs": deception.watched_dirs })),
        });
        edges.push(TopologyEdge {
            id: Some("edge:host-canary".into()),
            source: host_id.clone(),
            target: canary_id,
            label: Some(if tripped { "TRIPPED" } else { "SACL 4663" }.into()),
            severity: Some(if tripped { "critical" } else { "nominal" }.into()),
        });

        for p in procs.into_iter().take(8) {
            let pid_node = format!("proc:{}", p.pid);
            let sev = if p.risk_score >= 75.0 {
                "critical"
            } else if p.risk_score >= 35.0 {
                "warn"
            } else {
                "nominal"
            };
            nodes.push(TopologyNode {
                id: pid_node.clone(),
                stage: 0,
                node_type: "process".into(),
                label: p.name.clone(),
                sublabel: Some(format!(
                    "PID {} · {} ext / {} sock",
                    p.pid, p.external_socket_count, p.socket_count
                )),
                risk: Some(p.risk_score),
                status: Some(if p.risk_score >= 50.0 { "ALERT" } else { "ACTIVE" }.into()),
                details: Some(serde_json::to_value(&p).unwrap_or_default()),
            });
            edges.push(TopologyEdge {
                id: Some(format!("edge:{}-host", pid_node)),
                source: pid_node,
                target: host_id.clone(),
                label: Some(format!("{} EXT", p.external_socket_count)),
                severity: Some(sev.into()),
            });
        }

        let mut eps = self
            .cached_live_endpoints
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        eps.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for ep in eps.into_iter().take(8) {
            let ep_id = format!("ep:{}", ep.ip);
            let port_str = ep
                .ports
                .first()
                .map(|p| format!(":{}", p))
                .unwrap_or_default();
            let sev = if ep.score >= 60.0 {
                "critical"
            } else if ep.score >= 30.0 {
                "warn"
            } else {
                "nominal"
            };
            nodes.push(TopologyNode {
                id: ep_id.clone(),
                stage: 2,
                node_type: "endpoint".into(),
                label: ep.ip.clone(),
                sublabel: Some(format!(
                    "{} · {}{}",
                    ep.cloud_provider
                        .as_deref()
                        .or(ep.org.as_deref())
                        .unwrap_or("External"),
                    ep.country_code.as_deref().unwrap_or("??"),
                    port_str
                )),
                risk: Some(ep.score),
                status: Some(ep.severity.to_ascii_uppercase()),
                details: Some(serde_json::to_value(&ep).unwrap_or_default()),
            });
            edges.push(TopologyEdge {
                id: Some(format!("edge:host-{}", ep_id)),
                source: host_id.clone(),
                target: ep_id,
                label: Some(format!("TCP{}", port_str)),
                severity: Some(sev.into()),
            });
        }

        TopologyGraph { nodes, edges }
    }

    pub fn build_network(&self, limit: usize) -> LiveNetworkResponse {
        let mut live_endpoints = self
            .cached_live_endpoints
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        let wire_domains = self.wire_dpi.ip_to_domain_map();
        let wire_ja4s = self.wire_dpi.ip_to_ja4_map();
        for ep in &mut live_endpoints {
            if ep.domain.as_deref().map(str::trim).unwrap_or("").is_empty() {
                if let Some(dom) = wire_domains.get(&ep.ip) {
                    ep.domain = Some(dom.clone());
                }
            }
            if let Some(ja4) = wire_ja4s.get(&ep.ip) {
                let tag = format!("JA4: {ja4}");
                if !ep.reasons.iter().any(|r| r.contains(ja4)) {
                    ep.reasons.push(tag);
                }
            }
        }
        let vault_endpoints = self.netpulse.read_vault_endpoints(limit.max(50));
        let lan_devices = self
            .cached_lan_devices
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        let dns_cache = self
            .cached_dns
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        let listening_ports = self
            .last_sample
            .read()
            .map(|s| s.listening_ports.clone())
            .unwrap_or_default();
        let history = self.netpulse.read_throughput_history(120);
        let analytics = NetPulseVaultReader::compute_analytics(&vault_endpoints, history);

        LiveNetworkResponse {
            live_endpoints,
            vault_endpoints,
            lan_devices,
            dns_cache,
            listening_ports,
            analytics,
        }
    }

    pub fn get_sysmon(&self, event_id: Option<u32>, limit: usize) -> SysmonEventsResponse {
        let cached = self
            .cached_sysmon
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        let (active, mut events) = if cached.is_empty() || event_id.is_some() {
            query_sysmon_events(event_id, limit)
        } else {
            (true, cached)
        };
        events.truncate(limit);
        let count = events.len();
        SysmonEventsResponse {
            active: active || self.sysmon_push_active.load(Ordering::Relaxed),
            events,
            count,
        }
    }

    pub fn get_security_sacl(&self, limit: usize, exclude_self: bool) -> SecuritySaclResponse {
        let (active, events) = read_security_sacl_tail(
            &self.project_root,
            limit,
            if exclude_self { Some(self.own_pid) } else { None },
        );
        let count = events.len();
        SecuritySaclResponse {
            active,
            events,
            count,
        }
    }

    pub fn get_memory_overview(&self) -> MemoryOverview {
        self.cached_memory
            .read()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    pub fn scan_pid_memory(self: &Arc<Self>, pid: u32) -> MemoryScanResult {
        let proc_name = self
            .get_enriched_processes()
            .into_iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name)
            .unwrap_or_else(|| format!("PID {}", pid));
        let res = scan_process_memory_with_gpu(
            pid,
            &proc_name,
            Some(&self.yarax),
            Some(&self.gpu_compute),
        );
        let single_ov = MemoryOverview {
            scanned_processes: 1,
            findings: vec![res.clone()],
            rwx_violations: usize::from(res.unbacked_rwx_regions > 0 && !res.is_jit_process),
            reflective_pe_hits: usize::from(res.reflective_pe_detected),
            last_scan_ts: utc_now_iso(),
        };
        self.provenance.ingest_memory_findings(&single_ov);
        res
    }

    pub fn run_yarax_scan_target(
        self: &Arc<Self>,
        target_type: &str,
        target: &str,
    ) -> YaraXScanResult {
        let expanded_target = expand_windows_env_vars(target);
        let res = match target_type.to_ascii_lowercase().as_str() {
            "directory" | "dir" => self.yarax.scan_directory(Path::new(&expanded_target)),
            "pid" => {
                if let Ok(pid) = expanded_target.trim().parse::<u32>() {
                    let proc_opt = self
                        .get_enriched_processes()
                        .into_iter()
                        .find(|p| p.pid == pid);
                    let (exe, cmd) = proc_opt
                        .map(|p| (p.exe, p.cmdline))
                        .unwrap_or_default();
                    self.yarax.scan_pid_exe_and_ram(pid, &exe, &cmd)
                } else {
                    YaraXScanResult {
                        target: expanded_target.clone(),
                        target_type: "pid".into(),
                        scanned_files: 0,
                        matches: Vec::new(),
                        scan_ms: 0.0,
                        error: Some(format!("Invalid PID: {}", expanded_target)),
                    }
                }
            }
            _ => self.yarax.scan_file(Path::new(&expanded_target), None),
        };
        if !res.matches.is_empty() {
            let pid_opt = if target_type.eq_ignore_ascii_case("pid") {
                expanded_target.trim().parse::<u32>().ok()
            } else {
                None
            };
            self.record_yarax_matches(&res.matches, pid_opt, None, true);
        }
        res
    }

    pub fn get_persistence(&self) -> PersistenceResponse {
        if let Ok(guard) = self.cached_persistence.read() {
            if let Some(ref p) = *guard {
                return p.clone();
            }
        }
        let posture = self.cached_posture.read().ok().map(|p| p.clone());
        let res = self.persistence.scan(false, posture.as_ref());
        if let Ok(mut guard) = self.cached_persistence.write() {
            *guard = Some(res.clone());
        }
        res
    }

    pub fn lock_persistence_baseline(&self) -> Result<PersistenceBaselineResult, String> {
        let mut res = self.persistence.lock_baseline()?;
        if let Ok(mut guard) = self.cached_persistence.write() {
            *guard = None;
        }
        let audit = self.store.append_audit(
            "persistence_baseline_lock",
            "operator",
            "windows_asep",
            &format!("Locked Windows ASEP persistence baseline ({} entries)", res.locked_entries),
            serde_json::to_value(&res).unwrap_or_default(),
        );
        res.audit_hash = audit.entry_hash;
        Ok(res)
    }

    pub fn handle_process_control(
        &self,
        pid: u32,
        op: &str,
        reason: &str,
    ) -> Result<ProcessControlResult, String> {
        let mut res = match op {
            "suspend" => suspend_pid(pid, reason)?,
            "resume" => resume_pid(pid, reason)?,
            "kill" => kill_pid(pid, reason)?,
            other => return Err(format!("Unknown operation: {}", other)),
        };
        let audit = self.store.append_audit(
            &format!("process_{}", op),
            "operator",
            &pid.to_string(),
            &format!("Executed OS {} on PID {} ({})", op, pid, reason),
            serde_json::to_value(&res).unwrap_or_default(),
        );
        res.audit_hash = Some(audit.entry_hash);
        self.broadcast("enforcement_executed", serde_json::to_value(&res).unwrap_or_default());
        Ok(res)
    }

    pub fn handle_firewall(&self, ip: &str, action: &str) -> Result<FirewallRuleResult, String> {
        self.handle_firewall_v2(Some(ip), None, None, None, action)
    }

    pub fn handle_firewall_v2(
        &self,
        ip: Option<&str>,
        remote_port: Option<u16>,
        protocol: Option<&str>,
        app_path: Option<&str>,
        action: &str,
    ) -> Result<FirewallRuleResult, String> {
        let mut res = handle_firewall_rule_with_wfp(
            &self.wfp,
            ip,
            remote_port,
            protocol,
            app_path,
            action,
        )?;
        if let Some(lat) = res.latency_ms {
            if let Ok(mut g) = self.enforcer_latency_sum_ms.lock() {
                g.0 += lat;
                g.1 += 1;
            }
        }
        let subject = if !res.ip.is_empty() {
            res.ip.clone()
        } else {
            res.rule_name.clone()
        };
        let audit = self.store.append_audit(
            "firewall_rule",
            "operator",
            &subject,
            &format!("WFP Firewall {} for {} (applied={})", action, subject, res.applied),
            serde_json::to_value(&res).unwrap_or_default(),
        );
        res.audit_hash = Some(audit.entry_hash);
        if res.applied {
            self.broadcast("enforcement_executed", serde_json::to_value(&res).unwrap_or_default());
        }
        Ok(res)
    }

    pub fn arm_profile99(
        &self,
        browser: &str,
        custom_dir: Option<&str>,
    ) -> Result<Profile99Status, String> {
        let (norm_browser, dir) = resolve_browser_user_data_dir(browser, custom_dir)?;
        let mut st = self
            .credential_guard
            .arm_profile99_in_dir(&dir, &norm_browser)?;
        let audit = self.store.append_audit(
            "profile99_arm",
            "operator",
            &st.profile_dir,
            &format!(
                "Armed unlinked Profile 99 zero-trust honey vault ({})",
                st.browser
            ),
            serde_json::to_value(&st).unwrap_or_default(),
        );
        st.audit_hash = Some(audit.entry_hash);
        Ok(st)
    }

    pub fn trigger_canary_probe(&self) -> Result<ProbeResult, String> {
        let mut res = run_canary_touch_probe(&self.canary_dir)?;
        let audit = self.store.append_audit(
            "probe_canary_touch",
            "operator",
            res.file_path.as_deref().unwrap_or("canary"),
            "Executed live ReadDirectoryChangesW canary touch verification probe",
            serde_json::to_value(&res).unwrap_or_default(),
        );
        res.audit_hash = Some(audit.entry_hash);
        Ok(res)
    }

    pub fn trigger_unauthorized_exec_probe(self: &Arc<Self>) -> Result<ProbeResult, String> {
        let t0 = Instant::now();
        let pid = spawn_unauthorized_exec_probe_marker()?;
        // Wait up to 2.5s for our 100ms native Rust watchdog to catch & terminate it
        let mut killed = false;
        for _ in 0..50 {
            self.run_watchdog_scan_sync();
            let alive = self
                .process_monitor
                .lock()
                .ok()
                .map(|mut m| m.sample().processes.iter().any(|p| p.pid == pid))
                .unwrap_or(false);
            if !alive {
                killed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let audit = self.store.append_audit(
            "probe_unauthorized_exec",
            "operator",
            &pid.to_string(),
            &format!("Live unauthorized exec probe PID {} killed={} in {:.1}ms", pid, killed, latency_ms),
            json!({ "pid": pid, "killed": killed, "latency_ms": latency_ms }),
        );
        Ok(ProbeResult {
            status: if killed { "killed" } else { "spawned" }.into(),
            probe: "unauthorized_exec".into(),
            pid: Some(pid),
            killed: Some(killed),
            killed_pid: if killed { Some(pid) } else { None },
            file_path: None,
            canary_file: None,
            latency_ms: (latency_ms * 10.0).round() / 10.0,
            detection_id: None,
            audit_hash: Some(audit.entry_hash),
            message: if killed {
                format!("Pure-Rust 100ms Watchdog terminated probe PID {} in {:.1} ms.", pid, latency_ms)
            } else {
                format!("Probe PID {} spawned (ensure pol_unauthorized_probe_kill is armed).", pid)
            },
            details: Some(json!({ "pid": pid, "killed": killed })),
        })
    }

    pub fn get_cpu_efficiency_status(&self) -> CpuEfficiencyStatus {
        let etw_on = self.etw.status().active;
        let ws_clients = self.ws_tx.receiver_count();
        CpuEfficiencyStatus {
            eco_qos_applied: self.eco_qos_applied.load(Ordering::Relaxed),
            thread_priority_mode: if self.eco_qos_applied.load(Ordering::Relaxed) {
                "EcoQoS_ECore_BelowNormal".to_string()
            } else {
                "BelowNormal_Pending".to_string()
            },
            watchdog_mode: if etw_on {
                "etw_event_driven_plus_pid_diff".to_string()
            } else {
                "toolhelp32_pid_diff".to_string()
            },
            watchdog_interval_ms: if etw_on { 500 } else { 250 },
            watchdog_pid_diff_skips: self.watchdog_pid_diff_skips.load(Ordering::Relaxed),
            ws_active_clients: ws_clients,
            telemetry_interval_ms: if ws_clients > 0 { 1500 } else { 5000 },
            memory_dirty_cache_hits: self.memory_dirty_hits.load(Ordering::Relaxed),
            memory_dirty_cache_misses: self.memory_dirty_misses.load(Ordering::Relaxed),
        }
    }

    pub fn get_gpu_compute_status(&self) -> GpuComputeStatus {
        self.gpu_compute.status(self.get_cpu_efficiency_status())
    }

    pub fn set_gpu_compute_enabled(&self, enabled: bool) -> GpuComputeStatus {
        self.gpu_compute.set_enabled(enabled);
        self.gpu_compute.status(self.get_cpu_efficiency_status())
    }

    pub fn run_gpu_benchmark(&self, size_mb: usize) -> GpuBenchmarkResult {
        self.gpu_compute.run_benchmark(size_mb)
    }
}

/// Fast Win32 Toolhelp32 PID-set snapshot (`<0.2 ms`, zero command-line/memory/socket
/// overhead) used to skip full process enumeration when no new processes spawned.
fn snapshot_live_pid_set() -> Option<HashSet<u32>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut pids = HashSet::with_capacity(256);
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    pids.insert(entry.th32ProcessID);
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            Some(pids)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "{prefix}_{}",
                uuid::Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn regression_dispatch_alert_from_non_tokio_os_thread_no_panic() {
        let temp_root = TempDirGuard::new("tracebox_engine_os_thread_test");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build tokio runtime");

        let shutdown = Arc::new(AtomicBool::new(false));
        let engine = {
            let _guard = rt.enter();
            let eng = TraceboxEngine::new_in_dir(temp_root.0.clone(), reqwest::Client::new())
                .expect("create isolated engine");
            eng.start(Arc::clone(&shutdown));
            eng
        };

        assert!(
            engine.runtime_handle.read().ok().and_then(|g| g.clone()).is_some(),
            "TraceboxEngine::start must capture Tokio runtime handle"
        );

        let eng_thread = Arc::clone(&engine);
        let os_handle = std::thread::Builder::new()
            .name("test-os-callback-thread".into())
            .spawn(move || {
                // Confirm this OS thread has NO active Tokio reactor context
                assert!(
                    tokio::runtime::Handle::try_current().is_err(),
                    "OS callback thread must not have Tokio current runtime"
                );

                // 1. Trigger CRITICAL CredentialVaultAlert -> dispatch_alert_if_critical
                eng_thread.on_credential_vault_alert(
                    CredentialVaultAlert {
                        id: "alert-test-1".into(),
                        ts: utc_now_iso(),
                        vault_name: "Chrome Profile 99 Honey Vault (Login Data)".into(),
                        vault_category: "browser".into(),
                        file_path: r"C:\Temp\Isolated\Profile 99\Login Data".into(),
                        source: "notify_watcher".into(),
                        pid: Some(999999),
                        process_name: "evil_test.exe".into(),
                        signature_status: "Unsigned".into(),
                        auto_suspended: false,
                        action_detail: "Simulated OS callback critical alert".into(),
                        risk_score: 100.0,
                        mitre: "T1555.003".into(),
                    },
                    true,
                );

                // 2. Trigger CRITICAL CanaryTrip -> dispatch_alert_if_critical
                eng_thread.on_canary_trip(CanaryTrip {
                    id: "canary-test-1".into(),
                    ts: utc_now_iso(),
                    event_type: "modify".into(),
                    file_path: r"C:\Temp\Isolated\canary\Private_Seed_Recovery.txt".into(),
                    file_name: "Private_Seed_Recovery.txt".into(),
                    is_canary_dir: true,
                    recent_active_processes: Vec::new(),
                    audit_hash: None,
                    action_taken: None,
                });

                // 3. Call shutdown_sync from non-Tokio thread
                eng_thread.shutdown_sync();
            })
            .expect("spawn OS callback thread");

        os_handle
            .join()
            .expect("OS callback thread MUST complete with zero panics");

        let vault_dets = engine.store.list_detections(
            50,
            Some("infostealer_vault_access"),
            Some("CRITICAL"),
        );
        let canary_dets = engine
            .store
            .list_detections(50, Some("canary_trip"), Some("CRITICAL"));
        assert!(
            !vault_dets.is_empty(),
            "CRITICAL vault detection should be recorded"
        );
        assert!(
            !canary_dets.is_empty(),
            "CRITICAL canary detection should be recorded"
        );

        shutdown.store(true, Ordering::Relaxed);
        drop(engine);
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    #[test]
    fn regression_dispatch_alert_without_runtime_no_panic() {
        let temp_root = TempDirGuard::new("tracebox_engine_no_rt_test");
        let engine = TraceboxEngine::new_in_dir(temp_root.0.clone(), reqwest::Client::new())
            .expect("create isolated engine outside Tokio");

        assert!(tokio::runtime::Handle::try_current().is_err());

        engine.on_credential_vault_alert(
            CredentialVaultAlert {
                id: "alert-nort-1".into(),
                ts: utc_now_iso(),
                vault_name: "Chrome Profile 99 Honey Vault".into(),
                vault_category: "browser".into(),
                file_path: r"C:\Temp\Isolated\Profile 99\Login Data".into(),
                source: "notify_watcher".into(),
                pid: None,
                process_name: "unknown".into(),
                signature_status: "Unknown".into(),
                auto_suspended: false,
                action_detail: "No-runtime safety check".into(),
                risk_score: 100.0,
                mitre: "T1555.003".into(),
            },
            true,
        );
        engine.on_canary_trip(CanaryTrip {
            id: "canary-nort-1".into(),
            ts: utc_now_iso(),
            event_type: "modify".into(),
            file_path: r"C:\Temp\Isolated\canary\Private_Seed_Recovery.txt".into(),
            file_name: "Private_Seed_Recovery.txt".into(),
            is_canary_dir: true,
            ..Default::default()
        });
        engine.shutdown_sync();
    }

    #[test]
    fn lock_persistence_baseline_invalidates_cached_persistence() {
        let temp_root = TempDirGuard::new("tracebox_persistence_cache_test");
        let engine = TraceboxEngine::new_in_dir(temp_root.0.clone(), reqwest::Client::new())
            .expect("create isolated engine");

        if let Ok(mut guard) = engine.cached_persistence.write() {
            *guard = Some(PersistenceResponse {
                scanned_at: utc_now_iso(),
                total_entries: 1,
                drift_count: 3,
                suspicious_count: 1,
                by_category: HashMap::new(),
                entries: Vec::new(),
                hardening: HardeningPosture::default(),
            });
        }

        let res = engine
            .lock_persistence_baseline()
            .expect("lock_persistence_baseline should succeed in isolated sandbox");
        assert_eq!(res.status, "baseline_locked");
        assert!(
            engine
                .cached_persistence
                .read()
                .expect("read cached_persistence")
                .is_none(),
            "lock_persistence_baseline must invalidate cached_persistence immediately"
        );
        let after = engine.get_persistence();
        assert_eq!(
            after.drift_count, 0,
            "get_persistence immediately after lock_persistence_baseline must report drift_count == 0"
        );
        engine.shutdown_sync();
    }

    #[test]
    fn get_sanitized_process_integrity_verdicts_sanitizes_process_name_and_cdp_flags() {
        let temp_root = TempDirGuard::new("tracebox_integrity_r5_test");
        let engine = TraceboxEngine::new_in_dir(temp_root.0.clone(), reqwest::Client::new())
            .expect("create isolated engine");

        let test_sid = "S-1-5-21-100001-200002-300003-1001";
        let user_path = r"C:\Users\Alice\AppData\Local\sample_tool.exe".to_string();
        engine.process_integrity.insert_test_verdict(ProcessIntegrityVerdict {
            pid: 42424,
            create_time_100ns: 1,
            process_name: format!("sample_tool.exe ({test_sid})"),
            exe_path: user_path,
            canonical_path_ok: false,
            signature_valid: false,
            signer_cn: format!("Signer {test_sid}"),
            peb_image_base_ok: true,
            ppl_skipped: false,
            unbacked_thread_count: 0,
            untrusted_dlls: vec![r"C:\Users\Alice\sample_helper.dll".to_string()],
            cdp_flags_detected: vec![format!("--remote-debugging-port=9222 ({test_sid})")],
            cdp_loopback_ports: vec![9222],
            parent_pid: 4,
            parent_name: format!("parent.exe ({test_sid})"),
            parent_sane: false,
            trusted: false,
            failure_reasons: vec![format!("Untrusted owner {test_sid}")],
            checked_at: utc_now_iso(),
        });

        let verdicts = engine.get_sanitized_process_integrity_verdicts();
        let v = verdicts
            .iter()
            .find(|v| v.pid == 42424)
            .expect("inserted verdict must be returned");
        assert!(v.process_name.contains("S-1-5-21-REDACTED"));
        assert!(!v.exe_path.contains("Alice"));
        assert!(v.exe_path.contains("%USERPROFILE%"));
        assert!(!v.signer_cn.contains(test_sid));
        assert!(!v.parent_name.contains(test_sid));
        assert!(v
            .cdp_flags_detected
            .iter()
            .all(|f| !f.contains(test_sid)));
        assert!(v
            .untrusted_dlls
            .iter()
            .all(|d| !d.contains("Alice")));
        engine.shutdown_sync();
    }

    #[test]
    fn self_detection_filter_suppresses_own_powershell_children_but_keeps_real_threats() {
        let temp_root = TempDirGuard::new("tracebox_self_filter_test");
        let engine = TraceboxEngine::new_in_dir(temp_root.0.clone(), reqwest::Client::new())
            .expect("create isolated engine");

        // 1. Encoded toast script containing Tracebox AUMID must be recognized as internal
        let toast_script = "$appId = 'Tracebox.Security.Monitor'; [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)";
        let utf16_bytes: Vec<u8> = toast_script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in utf16_bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            let t = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            b64.push(B64[((t >> 18) & 0x3F) as usize] as char);
            b64.push(B64[((t >> 12) & 0x3F) as usize] as char);
            b64.push(if chunk.len() > 1 { B64[((t >> 6) & 0x3F) as usize] as char } else { '=' });
            b64.push(if chunk.len() > 2 { B64[(t & 0x3F) as usize] as char } else { '=' });
        }
        let encoded_toast_cmd = format!(
            "powershell -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {b64}"
        );
        assert!(
            is_tracebox_internal_script(&encoded_toast_cmd),
            "Tracebox's own encoded toast PowerShell script must be recognized as internal"
        );
        assert!(
            is_tracebox_internal_script("Get-CimInstance -ClassName 'Win32_DeviceGuard'"),
            "Tracebox's own DeviceGuard posture query must be recognized as internal"
        );

        // 2. Real malicious encoded PowerShell & canary probes MUST NOT be suppressed
        let mal_cmd = "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBlAHgAYQBtAHAAbABlAC4AaQBuAHYAYQBsAGkAZAAvAHAAYQB5AGwAbwBhAGQALgBwAHMAMQAnACkA";
        assert!(
            !is_tracebox_internal_script(mal_cmd),
            "Malicious encoded PowerShell MUST NOT be suppressed"
        );
        assert!(
            !is_tracebox_internal_script("powershell Get-Content C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\wallet.txt"),
            "Canary probe references MUST NOT be suppressed"
        );

        // 3. Direct child Sysmon Event 1 from own_pid must produce zero detections/Sigma hits
        let child_sysmon = SysmonEvent {
            id: "sysmon_self_child_1".to_string(),
            record_id: Some(999_001),
            event_id: 1,
            event_name: "ProcessCreate".to_string(),
            timestamp: utc_now_iso(),
            pid: Some(888_001),
            image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            process_name: "powershell.exe".to_string(),
            command_line: encoded_toast_cmd,
            parent_pid: Some(engine.own_pid),
            parent_image: r"C:\Program Files\tracebox\tracebox.exe".to_string(),
            parent_name: "tracebox.exe".to_string(),
            risk_score: 88.0,
            risk_reasons: vec!["Encoded PowerShell flags detected".to_string()],
            mitre_hint: Some("T1059.001".to_string()),
            ..Default::default()
        };
        let before_dets = engine.store.list_detections(100, None, None).len();
        engine.on_sysmon_push_event(child_sysmon);
        let after_dets = engine.store.list_detections(100, None, None).len();
        assert_eq!(
            before_dets, after_dets,
            "tracebox.exe own child PowerShell Sysmon event must not emit detections"
        );
        assert!(
            is_internal_child_pid(888_001),
            "child PID spawned by own_pid should be tracked as internal child"
        );

        engine.shutdown_sync();
    }
}
