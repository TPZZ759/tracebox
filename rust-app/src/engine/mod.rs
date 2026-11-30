pub mod ai_soc;
pub mod allowlist;
pub mod blocker;
pub mod canary;
pub mod credential_guard;
pub mod memory_yara;
pub mod netpulse;
pub mod persistence;
pub mod process;
pub mod provenance;
pub mod sigma;
pub mod store;
pub mod sysmon;
pub mod toast;
pub mod types;
pub mod wire_dpi;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::engine::allowlist::AllowlistEngine;
use crate::engine::blocker::{
    evaluate_dns_entries, evaluate_listening_ports, evaluate_processes, handle_firewall_rule,
    is_protected_pid, kill_pid, resume_pid, run_canary_touch_probe,
    spawn_unauthorized_exec_probe_marker, suspend_pid,
};
use crate::engine::canary::{default_canary_dir, LiveCanaryWatcher};
use crate::engine::credential_guard::CredentialVaultGuard;
use crate::engine::memory_yara::{scan_priority_processes, scan_process_memory, YaraXEngine};
use crate::engine::netpulse::{collect_dns_cache, NetPulseVaultReader};
use crate::engine::persistence::PersistenceHunter;
use crate::engine::process::{
    check_malwarebazaar_hash, detect_host_info, evaluate_lineage_risk, inspect_binaries_batch,
    LiveProcessMonitor, ProcessSample,
};
use crate::engine::provenance::CausalProvenanceGraph;
use crate::engine::sigma::LiveSigmaEngine;
use crate::engine::store::{LiveStore, OffHostAlertDispatcher};
use crate::engine::sysmon::{
    collect_kernel_posture, collect_windows_event_logs, query_sysmon_events,
    read_security_sacl_tail, start_sysmon_push_subscription,
};
use crate::engine::toast::WindowsToastNotifier;
use crate::engine::types::*;
use crate::engine::wire_dpi::WireDpiSniffer;

/// Resolves the project/data root directory so `tracebox.exe` works both
/// inside the repository tree AND when copied standalone to any directory.
pub fn resolve_project_root() -> PathBuf {
    if let Ok(env_root) = std::env::var("TRACEBOX_ROOT") {
        let p = PathBuf::from(env_root);
        if p.exists() {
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
    pub toast: Arc<WindowsToastNotifier>,
    pub wire_dpi: Arc<WireDpiSniffer>,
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

    // Deduplication trackers
    seen_sysmon_ids: Mutex<HashSet<String>>,
    seen_sacl_ids: Mutex<HashSet<String>>,
    seen_sigma_procs: Mutex<HashSet<(u32, String)>>,
    seen_yarax_paths: Mutex<HashSet<String>>,
    seen_eventlog_ids: Mutex<HashSet<String>>,
    sysmon_push_active: AtomicBool,
    enforcer_latency_sum_ms: Mutex<(f64, u64)>,
}

impl TraceboxEngine {
    pub fn new(project_root: PathBuf, http_client: reqwest::Client) -> Result<Arc<Self>, String> {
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

        let canary = Arc::new(LiveCanaryWatcher::new(default_canary_dir()));
        let netpulse = Arc::new(NetPulseVaultReader::new());
        let provenance = Arc::new(CausalProvenanceGraph::new());
        let persistence = Arc::new(PersistenceHunter::new(
            data_dir.join("persistence_baseline.json"),
        ));
        let allowlist = Arc::new(AllowlistEngine::new(data_dir.join("allowlist.json")));
        let credential_guard = Arc::new(CredentialVaultGuard::new(
            data_dir.join("credential_guard.json"),
        ));
        let toast = Arc::new(WindowsToastNotifier::new());
        let wire_dpi = WireDpiSniffer::start();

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
            own_pid: std::process::id(),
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
            toast,
            wire_dpi,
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
            seen_sysmon_ids: Mutex::new(HashSet::new()),
            seen_sacl_ids: Mutex::new(HashSet::new()),
            seen_sigma_procs: Mutex::new(HashSet::new()),
            seen_yarax_paths: Mutex::new(HashSet::new()),
            seen_eventlog_ids: Mutex::new(HashSet::new()),
            sysmon_push_active: AtomicBool::new(false),
            enforcer_latency_sum_ms: Mutex::new((0.0, 0)),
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
                "tracebox v1.0 Pure Rust Engine initialized",
                json!({
                    "version": "1.0.0",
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
        tokio::spawn(async move {
            let _ = alerting.send_alert(&title, "CRITICAL", &summary, meta).await;
        });
    }

    /// Starts all pure-Rust background loops + real-time Win32 `EvtSubscribe` push Sysmon
    /// + `notify` `ReadDirectoryChangesW` Canary Vault & Infostealer Credential-Vault watchers.
    pub fn start(self: &Arc<Self>, shutdown: Arc<AtomicBool>) {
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

        // 1b. Start v6.0 Infostealer Credential-Vault Guard (ReadDirectoryChangesW on browser/SSH/cloud vaults)
        {
            let eng = Arc::clone(self);
            let cb = Arc::new(move |alert: CredentialVaultAlert| {
                eng.on_credential_vault_alert(alert, true);
            });
            let eng_proc = Arc::clone(self);
            let owner_running = Arc::new(move |owners: &[String]| -> bool {
                eng_proc
                    .last_sample
                    .read()
                    .map(|s| {
                        s.processes.iter().any(|p| {
                            owners.iter().any(|o| p.name.eq_ignore_ascii_case(o))
                        })
                    })
                    .unwrap_or(false)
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
        {
            let alerting = Arc::clone(&self.alerting);
            tokio::spawn(async move {
                alerting.send_deadman("STARTED").await;
            });
        }

        // 4. Initial startup warmup (non-blocking; suppresses webhook storm on historical replay)
        {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                let e1 = Arc::clone(&eng);
                let _ = tokio::task::spawn_blocking(move || {
                    e1.run_sensor_sample_sync(false);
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

        // 5. 100ms Native Win32 Process Watchdog (5x faster than Python's 500ms loop!)
        {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        e.run_watchdog_scan_sync();
                    })
                    .await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }

        // 6. 1.5s Live Telemetry & WebSocket `metrics_tick` loop
        {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        e.run_sensor_sample_sync(true);
                    })
                    .await;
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
                }
            });
        }

        // 7. 5s Kernel Intel, Authenticode batching, MalwareBazaar & SACL 4663 loop
        {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                while !sd.load(Ordering::Relaxed) {
                    let e = Arc::clone(&eng);
                    let mb_candidates = tokio::task::spawn_blocking(move || {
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

        // 8. 15s Slow Sensors (DNS, EventLogs, NetPulse) + Full-Host VirtualQueryEx/In-RAM YARA-X + Unsigned YARA-X
        {
            let eng = Arc::clone(self);
            let sd = Arc::clone(&shutdown);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let mut tick: u64 = 0;
                while !sd.load(Ordering::Relaxed) {
                    tick = tick.wrapping_add(1);
                    let e = Arc::clone(&eng);
                    let _ = tokio::task::spawn_blocking(move || {
                        e.refresh_slow_sensors_sync(true);
                        e.run_memory_and_ram_yara_sweep_sync(24, true);
                        if tick % 2 == 0 {
                            e.run_yarax_unsigned_scan_sync(8, true);
                        }
                        if tick % 4 == 0 {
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
        let alerting = Arc::clone(&self.alerting);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                alerting.send_deadman("STOPPED").await;
            });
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
        if ev.pid == Some(self.own_pid) {
            return;
        }
        // Prepend to cached Sysmon ring (max 120)
        if let Ok(mut guard) = self.cached_sysmon.write() {
            guard.insert(0, ev.clone());
            guard.truncate(120);
        }
        // Feed directly into Provenance & Sigma in <1ms!
        self.provenance.ingest_sysmon_events(std::slice::from_ref(&ev));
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
        let raw = self
            .last_sample
            .read()
            .map(|s| s.processes.clone())
            .unwrap_or_default();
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

        // Fast process check against current snapshot + fresh sysinfo check for probe markers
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

        // Feed Provenance Graph + newly observed processes into Sigma
        self.provenance.ingest_live_processes(&enriched);
        let mut new_sigma_procs = Vec::new();
        if let Ok(mut seen) = self.seen_sigma_procs.lock() {
            for p in &enriched {
                if p.pid <= 4 || p.pid == self.own_pid {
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

        // Evaluate live process policies
        let policies = self.store.list_policies();
        let proc_matches = evaluate_processes(&policies, &enriched);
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
        let (_sysmon_ok, sysmon_events) = query_sysmon_events(None, 80);
        if !sysmon_events.is_empty() {
            self.provenance.ingest_sysmon_events(&sysmon_events);
            let mut new_sigma_batch = Vec::new();
            for ev in &sysmon_events {
                if ev.pid == Some(self.own_pid) {
                    continue;
                }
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
            let is_fresh = self
                .seen_eventlog_ids
                .lock()
                .map(|mut s| s.insert(ev.id.clone()))
                .unwrap_or(false);
            if is_fresh {
                let src_low = ev.source.to_ascii_lowercase();
                if let Ok(val) = serde_json::to_value(ev) {
                    if src_low.contains("powershell") {
                        ps_sigma.push(val);
                    } else if src_low.contains("defender") {
                        def_sigma.push(val);
                    }
                }
            }
            if ev.risk_score >= 40.0 {
                let src_low = ev.source.to_ascii_lowercase();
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
        let procs = self.get_enriched_processes();
        let overview = scan_priority_processes(&procs, max_procs, Some(&self.yarax));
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
            let res = self.yarax.scan_file(Path::new(exe), Some(p.pid));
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
                if let Some(alert) = self.credential_guard.evaluate_sacl_event(
                    ev,
                    self.own_pid,
                    &self.allowlist,
                    &lookup,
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

    pub fn build_overview(&self) -> LiveOverviewResponse {
        let cap_mode = if self.wire_dpi.is_raw_active() {
            Some("RawPacketActive (Native Rust SIO_RCVALL)".to_string())
        } else {
            self.cached_capture_mode.read().ok().and_then(|c| c.clone())
        };
        let host = detect_host_info(self.netpulse.is_connected(), cap_mode);

        let sample = self.last_sample.read().map(|s| s.clone()).unwrap_or_else(|_| ProcessSample {
            processes: Vec::new(),
            listening_ports: Vec::new(),
            net_tx_bps: 0.0,
            net_rx_bps: 0.0,
            disk_read_bps: 0.0,
            disk_write_bps: 0.0,
            active_sockets: 0,
        });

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
        let res = scan_process_memory(pid, &proc_name, Some(&self.yarax));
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
        let res = match target_type.to_ascii_lowercase().as_str() {
            "directory" | "dir" => self.yarax.scan_directory(Path::new(target)),
            "pid" => {
                if let Ok(pid) = target.trim().parse::<u32>() {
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
                        target: target.to_string(),
                        target_type: "pid".into(),
                        scanned_files: 0,
                        matches: Vec::new(),
                        scan_ms: 0.0,
                        error: Some(format!("Invalid PID: {}", target)),
                    }
                }
            }
            _ => self.yarax.scan_file(Path::new(target), None),
        };
        if !res.matches.is_empty() {
            let pid_opt = if target_type.eq_ignore_ascii_case("pid") {
                target.trim().parse::<u32>().ok()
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
        let mut res = handle_firewall_rule(ip, action)?;
        let audit = self.store.append_audit(
            "firewall_rule",
            "operator",
            ip,
            &format!("Firewall {} for {} (applied={})", action, ip, res.applied),
            serde_json::to_value(&res).unwrap_or_default(),
        );
        res.audit_hash = Some(audit.entry_hash);
        Ok(res)
    }

    pub fn trigger_canary_probe(&self) -> Result<ProbeResult, String> {
        let mut res = run_canary_touch_probe(&default_canary_dir())?;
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
}
