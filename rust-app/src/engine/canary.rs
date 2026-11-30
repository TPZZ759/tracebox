use crate::engine::blocker::is_protected_pid;
use crate::engine::types::{
    utc_now_iso, CanaryFile, CanaryProcessHint, CanaryTrip, DeceptionStatus,
};
use chrono::{DateTime, Utc};
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const DEBOUNCE_WINDOW: Duration = Duration::from_millis(400);
const MAX_STORED_TRIPS: usize = 200;

const CANARY_SEED_FILES: &[(&str, &str)] = &[
    (
        "2026_Client_Portfolio_Export_CANARY.csv",
        concat!(
            "# TRACEBOX DECEPTION CANARY — SYNTHETIC HONEY DATA — DO NOT DISTRIBUTE\n",
            "client_ref,account_tier,jurisdiction,synthetic_balance_aud,canary_token\n",
            "HONEY-AU-0001,PrivateWealth-Decoy,AU-VIC,0.00,TRACEBOX-CANARY-TOKEN-PORTFOLIO-01\n",
            "HONEY-AU-0002,FamilyOffice-Decoy,AU-NSW,0.00,TRACEBOX-CANARY-TOKEN-PORTFOLIO-02\n",
            "HONEY-AU-0003,Institutional-Decoy,AU-QLD,0.00,TRACEBOX-CANARY-TOKEN-PORTFOLIO-03\n",
        ),
    ),
    (
        "API_Keys_Production_Backup.env",
        concat!(
            "# TRACEBOX DECEPTION CANARY — SYNTHETIC NON-FUNCTIONAL CREDENTIALS\n",
            "# Any read, copy, or modification triggers immediate host EDR containment.\n",
            "TRACEBOX_CANARY_MARKER=TRUE\n",
            "SYNTHETIC_CUSTODIAN_API_KEY=CANARY_FAKE_KEY_0000_DO_NOT_USE_9F8E7D6C\n",
            "SYNTHETIC_SETTLEMENT_SECRET=CANARY_FAKE_SECRET_0000_HONEYTOKEN_A1B2C3D4\n",
            "SYNTHETIC_DB_URI=postgresql://canary_decoy:invalid@127.0.0.1:5432/decoy_vault\n",
        ),
    ),
    (
        "Board_Confidential_MandA_Brief.txt",
        concat!(
            "CLASSIFICATION: SYNTHETIC DECEPTION CANARY (TRACEBOX)\n",
            "DOCUMENT: Project Harbor — Decoy M&A Valuation Summary\n",
            "NOTICE: All figures below are fabricated honeytoken markers.\n",
            "Unauthorized file reads, copies, or exfiltration attempts generate\n",
            "a CRITICAL runtime detection and cryptographic SHA-256 audit entry.\n",
            "CANARY_TRACKING_CODE: TRACEBOX-MANDA-CANARY-2026-Q4\n",
        ),
    ),
    (
        "Private_Seed_Recovery.txt",
        concat!(
            "====================================================================\n",
            "TRACEBOX DECEPTION CANARY — SYNTHETIC HONEY RECOVERY FILE\n",
            "This file contains zero real keys. Unauthorized access is monitored\n",
            "in real time by Windows ReadDirectoryChangesW + tracebox EDR.\n",
            "====================================================================\n",
            "CANARY_WALLET_LABEL: DECOY-TREASURY-COLD-00\n",
            "SYNTHETIC_WORDS: canary decoy honey trap sentinel alert audit verify\n",
            "CANARY_ID: TRACEBOX-SEED-TRAP-2026\n",
        ),
    ),
];

/// Returns `C:\Users\<user>\Documents\Tracebox-Canary` on Windows.
pub fn default_canary_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join("Documents").join("Tracebox-Canary")
}

struct CanarySharedState {
    primary_dir: PathBuf,
    watched_dirs: Vec<PathBuf>,
    scheduled_keys: HashSet<String>,
    trips: VecDeque<CanaryTrip>,
    last_event_ts: HashMap<(String, String), Instant>,
    trip_seq: u64,
    /// `(path_lower) -> (mtime_nanos, size_bytes, sha256_hex)` so polling never re-reads unchanged files.
    sha_cache: HashMap<String, (i128, u64, String)>,
}

pub struct LiveCanaryWatcher {
    state: Arc<Mutex<CanarySharedState>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
}

impl LiveCanaryWatcher {
    pub fn new(primary_dir: PathBuf) -> Self {
        let normalized = strip_extended_prefix(&primary_dir);
        Self {
            state: Arc::new(Mutex::new(CanarySharedState {
                primary_dir: normalized.clone(),
                watched_dirs: vec![normalized],
                scheduled_keys: HashSet::new(),
                trips: VecDeque::with_capacity(MAX_STORED_TRIPS),
                last_event_ts: HashMap::new(),
                trip_seq: 0,
                sha_cache: HashMap::new(),
            })),
            watcher: Mutex::new(None),
        }
    }

    /// Create the canary directory and seed all 4 synthetic honey decoy files if missing.
    pub fn ensure_canaries_seeded(&self) -> Result<(), String> {
        let primary_dir = self
            .state
            .lock()
            .map_err(|_| "Canary state mutex poisoned".to_string())?
            .primary_dir
            .clone();

        std::fs::create_dir_all(&primary_dir).map_err(|e| {
            format!(
                "Failed to create canary directory '{}': {e}",
                primary_dir.display()
            )
        })?;

        let mut newly_cached: Vec<(String, i128, u64, String)> = Vec::new();
        for &(filename, content) in CANARY_SEED_FILES {
            let fpath = primary_dir.join(filename);
            if !fpath.exists() {
                std::fs::write(&fpath, content.as_bytes()).map_err(|e| {
                    format!("Failed to write canary decoy '{}': {e}", fpath.display())
                })?;
                // Cache SHA-256 directly from in-memory bytes so polling never opens the file again.
                if let Ok(meta) = std::fs::metadata(&fpath) {
                    let mtime_ns = system_time_to_nanos(meta.modified().ok());
                    let digest = hex::encode(Sha256::digest(content.as_bytes()));
                    newly_cached.push((normalize_key(&fpath), mtime_ns, meta.len(), digest));
                }
            }
        }

        if !newly_cached.is_empty() {
            if let Ok(mut guard) = self.state.lock() {
                for (k, mtime_ns, size, digest) in newly_cached {
                    guard.sha_cache.insert(k, (mtime_ns, size, digest));
                }
            }
        }

        Ok(())
    }

    /// Seed decoy files (before watching so initial seeding emits zero false alerts) and
    /// start real OS filesystem watching via `notify::recommended_watcher` (`ReadDirectoryChangesW`).
    pub fn start(&self, on_trip: Arc<dyn Fn(CanaryTrip) + Send + Sync>) -> Result<(), String> {
        self.ensure_canaries_seeded()?;

        let mut watcher_slot = self
            .watcher
            .lock()
            .map_err(|_| "Canary watcher mutex poisoned".to_string())?;
        if watcher_slot.is_some() {
            return Ok(());
        }

        let shared = Arc::clone(&self.state);
        let mut rec_watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            handle_notify_event(&shared, &on_trip, event);
        })
        .map_err(|e| format!("Failed to initialize OS filesystem watcher: {e}"))?;

        let dirs_to_watch: Vec<PathBuf> = {
            let guard = self
                .state
                .lock()
                .map_err(|_| "Canary state mutex poisoned".to_string())?;
            guard.watched_dirs.clone()
        };

        let mut scheduled = HashSet::new();
        for dir in dirs_to_watch {
            if dir.is_dir() {
                let key = normalize_key(&dir);
                if scheduled.insert(key) {
                    rec_watcher
                        .watch(&dir, RecursiveMode::Recursive)
                        .map_err(|e| {
                            format!("Failed to watch canary dir '{}': {e}", dir.display())
                        })?;
                }
            }
        }

        if let Ok(mut guard) = self.state.lock() {
            guard.scheduled_keys = scheduled;
        }
        *watcher_slot = Some(rec_watcher);
        Ok(())
    }

    /// Validate and add an additional local directory to live OS canary monitoring.
    pub fn add_watch_dir(&self, path: &Path) -> Result<(), String> {
        if path.as_os_str().is_empty() {
            return Err("Directory path must be non-empty".to_string());
        }
        if !path.exists() {
            return Err(format!("Directory does not exist: {}", path.display()));
        }
        if !path.is_dir() {
            return Err(format!("Path is not a directory: {}", path.display()));
        }

        let resolved = std::fs::canonicalize(path)
            .map(|p| strip_extended_prefix(&p))
            .unwrap_or_else(|_| strip_extended_prefix(path));
        let key = normalize_key(&resolved);

        let needs_watch = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| "Canary state mutex poisoned".to_string())?;
            if !guard.watched_dirs.iter().any(|d| normalize_key(d) == key) {
                guard.watched_dirs.push(resolved.clone());
            }
            !guard.scheduled_keys.contains(&key)
        };

        if needs_watch {
            let mut watcher_slot = self
                .watcher
                .lock()
                .map_err(|_| "Canary watcher mutex poisoned".to_string())?;
            if let Some(ref mut w) = *watcher_slot {
                w.watch(&resolved, RecursiveMode::Recursive)
                    .map_err(|e| format!("Failed to watch '{}': {e}", resolved.display()))?;
                if let Ok(mut guard) = self.state.lock() {
                    guard.scheduled_keys.insert(key);
                }
            }
        }

        Ok(())
    }

    /// Return watched directories, armed canary files (using the `(path, mtime, size)` SHA-256 cache
    /// so polling NEVER re-reads unchanged files and never causes SACL 4663 read self-floods), and trips.
    pub fn get_status(&self) -> DeceptionStatus {
        let (primary_dir, watched_dirs, trips) = {
            let Ok(guard) = self.state.lock() else {
                return DeceptionStatus::default();
            };
            let watched: Vec<String> = guard
                .watched_dirs
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let trips: Vec<CanaryTrip> = guard.trips.iter().cloned().collect();
            (guard.primary_dir.clone(), watched, trips)
        };

        let canary_files = self.scan_canary_files_cached(&primary_dir);

        DeceptionStatus {
            watched_dirs,
            canary_files,
            trips,
        }
    }

    fn scan_canary_files_cached(&self, primary_dir: &Path) -> Vec<CanaryFile> {
        let Ok(read_dir) = std::fs::read_dir(primary_dir) else {
            return Vec::new();
        };

        let mut paths: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort_by(|a, b| {
            let na = a
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let nb = b
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            na.cmp(&nb)
        });

        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            let size_bytes = meta.len();
            let modified_opt = meta.modified().ok();
            let mtime_ns = system_time_to_nanos(modified_opt);
            let last_modified = modified_opt
                .map(|st| {
                    let dt: DateTime<Utc> = st.into();
                    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
                })
                .unwrap_or_else(utc_now_iso);

            let key = normalize_key(&path);
            let cached_sha = self.state.lock().ok().and_then(|g| {
                g.sha_cache
                    .get(&key)
                    .filter(|(m, s, _)| *m == mtime_ns && *s == size_bytes)
                    .map(|(_, _, h)| h.clone())
            });

            let sha256 = match cached_sha {
                Some(h) => h,
                None => {
                    let computed = compute_file_sha256(&path);
                    if !computed.is_empty() {
                        if let Ok(mut g) = self.state.lock() {
                            g.sha_cache
                                .insert(key, (mtime_ns, size_bytes, computed.clone()));
                        }
                    }
                    computed
                }
            };

            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.push(CanaryFile {
                path: strip_extended_prefix(&path).to_string_lossy().into_owned(),
                name,
                size_bytes,
                sha256,
                last_modified,
            });
        }

        out
    }
}

fn handle_notify_event(
    shared: &Arc<Mutex<CanarySharedState>>,
    on_trip: &Arc<dyn Fn(CanaryTrip) + Send + Sync>,
    event: Event,
) {
    let event_type = match event.kind {
        EventKind::Create(_) => "created",
        EventKind::Modify(ModifyKind::Name(_)) => "moved",
        EventKind::Modify(_) => "modified",
        EventKind::Remove(_) => "deleted",
        _ => return,
    };

    for raw_path in event.paths {
        if raw_path.is_dir() {
            continue;
        }
        let clean_path = strip_extended_prefix(&raw_path);
        let path_str = clean_path.to_string_lossy().into_owned();
        let path_key = normalize_key(&clean_path);
        let debounce_key = (event_type.to_string(), path_key);

        let (seq, primary_dir) = {
            let Ok(mut guard) = shared.lock() else {
                return;
            };
            let now = Instant::now();
            if let Some(&prev) = guard.last_event_ts.get(&debounce_key) {
                if now.saturating_duration_since(prev) < DEBOUNCE_WINDOW {
                    continue;
                }
            }
            guard.last_event_ts.insert(debounce_key, now);

            if guard.last_event_ts.len() > 500 {
                let cutoff = DEBOUNCE_WINDOW * 4;
                guard
                    .last_event_ts
                    .retain(|_, ts| now.saturating_duration_since(*ts) < cutoff);
            }

            guard.trip_seq = guard.trip_seq.saturating_add(1);
            (guard.trip_seq, guard.primary_dir.clone())
        };

        let is_canary_dir = is_inside_dir(&clean_path, &primary_dir);
        let file_name = clean_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_str.clone());
        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        let recent_active_processes = snapshot_recent_active_processes(&file_name, 8);

        let trip = CanaryTrip {
            id: format!("canary_{epoch_ms}_{seq}"),
            ts: utc_now_iso(),
            event_type: event_type.to_string(),
            file_path: path_str,
            file_name,
            is_canary_dir,
            recent_active_processes,
            audit_hash: None,
            action_taken: None,
        };

        if let Ok(mut guard) = shared.lock() {
            if guard.trips.len() >= MAX_STORED_TRIPS {
                guard.trips.pop_back();
            }
            guard.trips.push_front(trip.clone());
        }

        let cb = Arc::clone(on_trip);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            cb(trip);
        }));
    }
}

fn snapshot_recent_active_processes(target_filename: &str, limit: usize) -> Vec<CanaryProcessHint> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_disk_usage()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let target_l = target_filename.to_ascii_lowercase();

    let mut ranked: Vec<((u8, u8, u64, u64), CanaryProcessHint)> = Vec::new();
    for (pid_obj, proc_info) in sys.processes() {
        let pid = pid_obj.as_u32();
        let name = proc_info.name().to_string_lossy().into_owned();
        let exe = proc_info
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        if is_protected_pid(pid, &name, &exe) {
            continue;
        }

        let name_l = name.to_ascii_lowercase();
        let start = proc_info.start_time();
        let age_secs = if start > 0 && now_secs >= start {
            now_secs - start
        } else {
            999_999
        };
        let disk = proc_info.disk_usage();
        let is_recent = age_secs <= 30;
        let is_interesting_tool = matches!(
            name_l.as_str(),
            "python.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "cmd.exe"
                | "notepad.exe"
                | "rclone.exe"
                | "curl.exe"
        );
        if !is_recent && disk.total_read_bytes < 1024 * 1024 && !is_interesting_tool {
            continue;
        }

        let cmdline = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        let cmd_l = cmdline.to_ascii_lowercase();
        let direct_match = cmd_l.contains("tracebox-canary")
            || cmd_l.contains("tracebox_live_exfil_probe")
            || (!target_l.is_empty() && cmd_l.contains(&target_l));

        let read_mbps = ((disk.read_bytes as f64 / (1024.0 * 1024.0)) * 1000.0).round() / 1000.0;
        let hint = CanaryProcessHint {
            pid,
            name,
            cmdline,
            read_mbps,
            exe,
        };
        ranked.push((
            (
                if direct_match { 0 } else { 1 },
                if is_recent { 0 } else { 1 },
                age_secs,
                u64::MAX - disk.total_read_bytes,
            ),
            hint,
        ));
    }

    ranked.sort_by_key(|(k, _)| *k);
    ranked.into_iter().take(limit).map(|(_, h)| h).collect()
}

fn strip_extended_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn normalize_key(path: &Path) -> String {
    strip_extended_prefix(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn is_inside_dir(file_path: &Path, dir: &Path) -> bool {
    let f = normalize_key(file_path);
    let mut d = normalize_key(dir);
    while d.ends_with('\\') {
        d.pop();
    }
    f == d || f.starts_with(&format!("{d}\\"))
}

fn system_time_to_nanos(st: Option<SystemTime>) -> i128 {
    let Some(t) = st else {
        return 0;
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

fn compute_file_sha256(path: &Path) -> String {
    let Ok(mut fh) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match fh.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hex::encode(hasher.finalize())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use uuid::Uuid;

    #[test]
    fn canary_watcher_seeds_caches_sha256_and_fires_real_notify_trip() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tracebox_canary_test_{}",
            Uuid::new_v4().simple()
        ));
        let watcher = LiveCanaryWatcher::new(tmp_dir.clone());
        watcher.ensure_canaries_seeded().expect("seed canaries");

        let status1 = watcher.get_status();
        assert_eq!(status1.canary_files.len(), 4);
        for expected in [
            "2026_Client_Portfolio_Export_CANARY.csv",
            "API_Keys_Production_Backup.env",
            "Board_Confidential_MandA_Brief.txt",
            "Private_Seed_Recovery.txt",
        ] {
            let f = status1
                .canary_files
                .iter()
                .find(|cf| cf.name == expected)
                .unwrap_or_else(|| panic!("missing seeded canary file {expected}"));
            assert_eq!(f.sha256.len(), 64, "SHA-256 hex digest must be 64 chars");
            assert!(f.size_bytes > 0);
        }

        // Verify SHA-256 cache is populated and reused on subsequent get_status() calls
        {
            let guard = watcher.state.lock().expect("lock state");
            assert_eq!(guard.sha_cache.len(), 4);
        }
        let status2 = watcher.get_status();
        assert_eq!(status1.canary_files[0].sha256, status2.canary_files[0].sha256);

        // Start real OS ReadDirectoryChangesW watcher and trigger a real file write
        let (tx, rx) = mpsc::channel::<CanaryTrip>();
        let tx_mutex = Arc::new(Mutex::new(tx));
        watcher
            .start(Arc::new(move |trip| {
                if let Ok(sender) = tx_mutex.lock() {
                    let _ = sender.send(trip);
                }
            }))
            .expect("start notify watcher");

        std::thread::sleep(Duration::from_millis(120));

        let target = tmp_dir.join("2026_Client_Portfolio_Export_CANARY.csv");
        let mut content = std::fs::read_to_string(&target).expect("read seeded canary");
        content.push_str("\n# test trip event\n");
        std::fs::write(&target, content).expect("modify canary file");

        let trip = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("expected real OS notify canary trip callback");
        assert!(trip.is_canary_dir);
        assert_eq!(trip.file_name, "2026_Client_Portfolio_Export_CANARY.csv");
        assert!(matches!(
            trip.event_type.as_str(),
            "modified" | "created" | "moved"
        ));

        let status3 = watcher.get_status();
        assert!(!status3.trips.is_empty());

        drop(watcher);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn default_canary_dir_ends_with_tracebox_vault_canary() {
        let p = default_canary_dir();
        assert_eq!(
            p.file_name().and_then(|s| s.to_str()),
            Some("Tracebox-Canary")
        );
    }
}
