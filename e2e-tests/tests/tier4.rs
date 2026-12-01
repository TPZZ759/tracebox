//! Tier 4 Opaque-Box Real-World Operator Scenario E2E Tests (`t4_01`..`t4_12`).
//!
//! Implements all 12 real-world operator scenarios from `TEST_INFRA.md` covering `F02`–`F24` + `R5`.
//! Strictly opaque-box, non-destructive, and sandbox-isolated.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;
use tracebox_e2e_tests::{
    assert_json_fields, assert_no_forbidden_palette_classes, assert_no_r5_leaks,
    resolve_tracebox_bin, run_cli_in_sandbox, sha256_hex, verify_forensic_zip, ChildJobGuard,
    HttpClient, HttpConnectProbe, HttpResponse, SandboxedTracebox, Socks5Probe, WsClient,
};
use zip::ZipArchive;

// ============================================================================
// Shared Read-Only Fixture (atexit-cleaned so zero child processes leak)
// ============================================================================

extern "C" {
    fn atexit(func: extern "C" fn()) -> std::os::raw::c_int;
}

static SHARED_INIT: OnceLock<Result<(), String>> = OnceLock::new();
static SHARED_SERVER: Mutex<Option<Arc<SandboxedTracebox>>> = Mutex::new(None);
static REGISTER_ATEXIT: Once = Once::new();

extern "C" fn cleanup_shared_server() {
    if let Ok(mut guard) = SHARED_SERVER.lock() {
        drop(guard.take());
    }
}

/// Shared headless `SandboxedTracebox` strictly for read-only multi-endpoint audit scenarios.
fn shared_server() -> Arc<SandboxedTracebox> {
    let init = SHARED_INIT.get_or_init(|| {
        let srv = SandboxedTracebox::start()?;
        let mut guard = SHARED_SERVER
            .lock()
            .map_err(|_| "shared server mutex poisoned".to_string())?;
        *guard = Some(Arc::new(srv));
        REGISTER_ATEXIT.call_once(|| {
            // SAFETY: `cleanup_shared_server` is a plain `extern "C" fn()` taking no args.
            unsafe {
                let _ = atexit(cleanup_shared_server);
            }
        });
        Ok(())
    });
    if let Err(err) = init {
        panic!("shared SandboxedTracebox unavailable: {err}");
    }
    let guard = SHARED_SERVER.lock().expect("shared server mutex poisoned");
    Arc::clone(
        guard
            .as_ref()
            .expect("shared SandboxedTracebox already shut down"),
    )
}

fn start_dedicated_server() -> SandboxedTracebox {
    SandboxedTracebox::start().expect("failed to start dedicated SandboxedTracebox")
}

// ============================================================================
// Pre-Seeded Sandbox Helper
// ============================================================================

struct PreseededSandbox {
    _sandbox: TempDir,
    sandbox_root: PathBuf,
    child: Option<Child>,
    job: Option<ChildJobGuard>,
    stdout_handle: Option<JoinHandle<Vec<u8>>>,
    stderr_handle: Option<JoinHandle<Vec<u8>>>,
    client: HttpClient,
}

impl PreseededSandbox {
    fn client(&self) -> &HttpClient {
        &self.client
    }

    fn sandbox_dir(&self) -> &Path {
        &self.sandbox_root
    }
}

impl Drop for PreseededSandbox {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(h) = self.stdout_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_handle.take() {
            let _ = h.join();
        }
        drop(self.job.take());
    }
}

fn spawn_drain_pipe<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = pipe {
            let _ = reader.read_to_end(&mut buf);
        }
        buf
    })
}

fn start_preseeded_server<F>(seed_fn: F) -> PreseededSandbox
where
    F: FnOnce(&Path),
{
    let sandbox = TempDir::new().expect("create preseeded sandbox TempDir");
    let base = sandbox.path().to_path_buf();
    let root = base.join("root");
    let userprofile = base.join("userprofile");
    let localappdata = base.join("localappdata");
    let appdata = base.join("appdata");
    let netpulse = base.join("netpulse");

    for dir in [
        &root,
        &root.join("data"),
        &root.join("logs"),
        &root.join("rules"),
        &userprofile,
        &userprofile.join("Documents"),
        &localappdata,
        &appdata,
        &netpulse,
    ] {
        fs::create_dir_all(dir)
            .unwrap_or_else(|e| panic!("failed to create preseeded dir '{}': {e}", dir.display()));
    }

    seed_fn(&base);

    let bin = resolve_tracebox_bin().expect("failed to resolve tracebox.exe for preseeded sandbox");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("read ephemeral port").port();
    drop(listener);
    let bind_addr = format!("127.0.0.1:{port}");
    let base_url = format!("http://{bind_addr}");

    let mut cmd = Command::new(&bin);
    cmd.current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("TRACEBOX_HEADLESS", "1")
        .env("TRACEBOX_SKIP_MUTEX", "1")
        .env("TRACEBOX_BIND_ADDR", &bind_addr)
        .env("TRACEBOX_ROOT", &root)
        .env("USERPROFILE", &userprofile)
        .env("HOME", &userprofile)
        .env("LOCALAPPDATA", &localappdata)
        .env("APPDATA", &appdata)
        .env("TRACEBOX_NETPULSE_DIR", &netpulse)
        .env("TRACEBOX_AI_MODE", "offline")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env_remove("OPENAI_API_KEY");

    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn preseeded '{}': {e}", bin.display()));
    let job = Some(
        ChildJobGuard::assign_new(&mut child)
            .expect("failed to assign ChildJobGuard to preseeded tracebox"),
    );
    let stdout_handle = Some(spawn_drain_pipe(child.stdout.take()));
    let stderr_handle = Some(spawn_drain_pipe(child.stderr.take()));

    let client = HttpClient::with_timeout(&base_url, Duration::from_secs(30));
    let mut srv = PreseededSandbox {
        _sandbox: sandbox,
        sandbox_root: base,
        child: Some(child),
        job,
        stdout_handle,
        stderr_handle,
        client,
    };

    let deadline = Instant::now() + Duration::from_secs(20);
    thread::sleep(Duration::from_millis(25));
    loop {
        if let Some(ch) = srv.child.as_mut() {
            if let Ok(Some(st)) = ch.try_wait() {
                let out = srv.stdout_handle.take().and_then(|h| h.join().ok()).unwrap_or_default();
                let err = srv.stderr_handle.take().and_then(|h| h.join().ok()).unwrap_or_default();
                srv.child = None;
                panic!(
                    "preseeded tracebox exited prematurely with {st}; stdout='{}', stderr='{}'",
                    String::from_utf8_lossy(&out).trim(),
                    String::from_utf8_lossy(&err).trim()
                );
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for preseeded {base_url}");

        let probe = HttpClient::with_timeout(&base_url, remaining.min(Duration::from_secs(2)));
        if let Ok(resp) = probe.get("/api/desktop/status") {
            if resp.status == 200 {
                if let Ok(json) = resp.json::<Value>() {
                    let rt_ok = json.get("runtime").and_then(Value::as_str) == Some("pure-rust");
                    let hp_ok = json
                        .get("engine_supervisor")
                        .and_then(|s| s.get("last_health_ok"))
                        .and_then(Value::as_bool)
                        == Some(true);
                    if rt_ok && hp_ok {
                        break;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }

    srv
}

// ============================================================================
// Shared Helpers
// ============================================================================

fn assert_resp_text_r5_clean(resp: &HttpResponse, ctx: &str) -> String {
    let text = resp
        .text()
        .unwrap_or_else(|e| panic!("{ctx}: response is not valid UTF-8: {e}"));
    assert_no_r5_leaks(&text)
        .unwrap_or_else(|e| panic!("{ctx}: R5 leak detected in response: {e}"));
    text
}

fn assert_json_ok(resp: &HttpResponse, ctx: &str) -> Value {
    assert_eq!(
        resp.status,
        200,
        "{ctx}: expected HTTP 200, got {} (body={})",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
    assert!(
        ct.contains("application/json"),
        "{ctx}: expected application/json Content-Type, got '{ct}'"
    );
    resp.json::<Value>()
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}"))
}

fn assert_json_ok_r5_clean(resp: &HttpResponse, ctx: &str) -> Value {
    let val = assert_json_ok(resp, ctx);
    let text = resp.text().unwrap_or_default();
    assert_no_r5_leaks(&text)
        .unwrap_or_else(|e| panic!("{ctx}: R5 leak detected in JSON response: {e}"));
    val
}

fn assert_json_status_in(resp: &HttpResponse, allowed: &[u16], ctx: &str) -> Value {
    assert!(
        allowed.contains(&resp.status),
        "{ctx}: expected status in {allowed:?}, got {} (body={})",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
    assert!(
        ct.contains("application/json"),
        "{ctx}: expected application/json Content-Type, got '{ct}'"
    );
    resp.json::<Value>()
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}"))
}

fn assert_json_status_in_r5_clean(resp: &HttpResponse, allowed: &[u16], ctx: &str) -> Value {
    let val = assert_json_status_in(resp, allowed, ctx);
    let text = resp.text().unwrap_or_default();
    assert_no_r5_leaks(&text)
        .unwrap_or_else(|e| panic!("{ctx}: R5 leak detected in JSON response: {e}"));
    val
}

fn assert_non_empty_json_object<'a>(
    val: &'a Value,
    min_keys: usize,
    ctx: &str,
) -> &'a serde_json::Map<String, Value> {
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("{ctx}: expected JSON object, got {val}"));
    assert!(
        obj.len() >= min_keys,
        "{ctx}: expected JSON object with >= {min_keys} keys (must not be '{{}}'), got {val}"
    );
    obj
}

fn find_val_recursive<'a>(val: &'a Value, key: &str) -> Option<&'a Value> {
    if let Some(obj) = val.as_object() {
        if let Some(found) = obj.get(key) {
            return Some(found);
        }
        for v in obj.values() {
            if let Some(found) = find_val_recursive(v, key) {
                return Some(found);
            }
        }
    } else if let Some(arr) = val.as_array() {
        for v in arr {
            if let Some(found) = find_val_recursive(v, key) {
                return Some(found);
            }
        }
    }
    None
}

fn find_num_by_keys(val: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(v) = find_val_recursive(val, k) {
            if let Some(n) = v.as_f64() {
                return Some(n);
            }
        }
    }
    None
}

fn find_u64_by_keys(val: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = find_val_recursive(val, k) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
        }
    }
    None
}

fn find_bool_by_keys(val: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        if let Some(v) = find_val_recursive(val, k) {
            if let Some(b) = v.as_bool() {
                return Some(b);
            }
        }
    }
    None
}

fn find_str_by_keys<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(v) = find_val_recursive(val, k) {
            if let Some(s) = v.as_str() {
                return Some(s);
            }
        }
    }
    None
}

fn find_array_by_keys<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a Vec<Value>> {
    for k in keys {
        if let Some(v) = find_val_recursive(val, k) {
            if let Some(arr) = v.as_array() {
                return Some(arr);
            }
        }
    }
    None
}

fn assert_all_numbers_non_negative_and_finite(val: &Value, ctx: &str) {
    match val {
        Value::Number(n) => {
            let f = n
                .as_f64()
                .unwrap_or_else(|| panic!("{ctx}: non-finite number {n}"));
            assert!(f.is_finite(), "{ctx}: non-finite float {f}");
            assert!(f >= 0.0, "{ctx}: expected non-negative number, got {f}");
        }
        Value::Array(arr) => {
            for item in arr {
                assert_all_numbers_non_negative_and_finite(item, ctx);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k == "exit_code" || k == "drift_delta" || k.contains("delta") {
                    if let Some(f) = v.as_f64() {
                        assert!(f.is_finite(), "{ctx}.{k}: non-finite float");
                    }
                    continue;
                }
                assert_all_numbers_non_negative_and_finite(v, ctx);
            }
        }
        _ => {}
    }
}

fn is_non_trivial_value(val: &Value) -> bool {
    match val {
        Value::Null => false,
        Value::Bool(_) => true,
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(_) => true,
        Value::Object(m) => !m.is_empty(),
    }
}

fn has_key_matching_with_value(val: &Value, needles: &[&str]) -> bool {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if needles.iter().any(|n| kl.contains(n)) && is_non_trivial_value(v) {
                    return true;
                }
                if has_key_matching_with_value(v, needles) {
                    return true;
                }
            }
            false
        }
        Value::Array(arr) => arr.iter().any(|v| has_key_matching_with_value(v, needles)),
        _ => false,
    }
}

fn active_provider_count(etw: &Value) -> usize {
    match etw.get("providers_active") {
        Some(Value::Array(arr)) => arr.len(),
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
        _ => 0,
    }
}

fn extract_asset_paths(html: &str, ext: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut idx = 0usize;
    while let Some(rel) = html[idx..].find("/assets/") {
        let start = idx + rel;
        let rest = &html[start..];
        let end_rel = rest.find(['"', '\'', ' ', '>', '<', ')']).unwrap_or(rest.len());
        let candidate = &rest[..end_rel];
        if candidate.ends_with(ext) {
            out.insert(candidate.to_string());
        }
        idx = start + 8;
    }
    out.into_iter().collect()
}

fn check_no_active_foxio_extended(val: &Value, path: &str) {
    const EXTENDED_SPECS: [&str; 6] = ["ja4s", "ja4t", "ja4ts", "ja4x", "ja4l", "ja4ssh"];
    match val {
        Value::Object(map) => {
            let obj_active = map.get("active").and_then(Value::as_bool).unwrap_or(false)
                || map.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                let child_path = format!("{path}.{k}");
                if kl == "foxio_extended" || kl == "foxio_extended_enabled" {
                    assert_ne!(
                        v.as_bool(),
                        Some(true),
                        "default build must not enable {child_path}"
                    );
                }
                if EXTENDED_SPECS
                    .iter()
                    .any(|spec| kl == *spec || kl.starts_with(&format!("{spec}_")))
                {
                    if let Some(b) = v.as_bool() {
                        assert!(
                            !b,
                            "default build must not enable FoxIO 1.1 extended spec at {child_path}"
                        );
                    }
                    if v.is_object() {
                        let sub_active = v.get("active").and_then(Value::as_bool).unwrap_or(false)
                            || v.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                        assert!(
                            !sub_active,
                            "default build must not activate FoxIO 1.1 extended spec at {child_path}"
                        );
                    }
                }
                if (kl.contains("active_spec")
                    || kl.contains("ja4_mode")
                    || kl.contains("enabled_specs"))
                    && v.is_string()
                {
                    let sv = v.as_str().unwrap_or("").to_ascii_lowercase();
                    for spec in EXTENDED_SPECS {
                        assert!(
                            !sv.split(|c: char| !c.is_ascii_alphanumeric())
                                .any(|tok| tok == spec),
                            "default build must not advertise active FoxIO 1.1 spec '{spec}' in {child_path}={sv}"
                        );
                    }
                }
                if obj_active && kl == "spec" {
                    if let Some(sv) = v.as_str() {
                        let sl = sv.to_ascii_lowercase();
                        assert!(
                            !EXTENDED_SPECS.contains(&sl.as_str()),
                            "default build must not have active spec '{sv}' at {child_path}"
                        );
                    }
                }
                check_no_active_foxio_extended(v, &child_path);
            }
        }
        Value::Array(arr) => {
            let is_active_list = path.to_ascii_lowercase().contains("active_specs")
                || path.to_ascii_lowercase().contains("enabled_specs")
                || path.to_ascii_lowercase().contains("active_modes");
            for (i, item) in arr.iter().enumerate() {
                if is_active_list {
                    if let Some(s) = item.as_str() {
                        let sl = s.to_ascii_lowercase();
                        assert!(
                            !EXTENDED_SPECS.contains(&sl.as_str()),
                            "default build must not activate '{s}' in {path}[{i}]"
                        );
                    }
                }
                check_no_active_foxio_extended(item, &format!("{path}[{i}]"));
            }
        }
        _ => {}
    }
}

fn normalized_edr_status(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "yes" {
        Some("Yes")
    } else if lower.contains("enablingtelemetry")
        || lower.contains("enabling_telemetry")
        || lower.contains("via enabling")
    {
        Some("Via EnablingTelemetry")
    } else if lower == "partial" {
        Some("Partial")
    } else if lower == "no" {
        Some("No")
    } else {
        None
    }
}

fn collect_edr_categories(val: &Value) -> Vec<Value> {
    if let Some(arr) = find_array_by_keys(
        val,
        &[
            "categories",
            "subcategories",
            "sub_categories",
            "matrix",
            "items",
            "entries",
        ],
    ) {
        if !arr.is_empty() {
            return arr.clone();
        }
    }
    for container_key in ["categories", "subcategories", "sub_categories", "matrix"] {
        if let Some(Value::Object(map)) = find_val_recursive(val, container_key) {
            if !map.is_empty() {
                return map.values().cloned().collect();
            }
        }
    }
    Vec::new()
}

fn minimal_sqlite_header_bytes() -> Vec<u8> {
    let mut bytes = b"SQLite format 3\0".to_vec();
    bytes.resize(100, 0);
    bytes
}

fn extract_host_port_from_url(url: &str) -> u16 {
    let trimmed = url.trim_end_matches('/');
    let port_str = trimmed.rsplit(':').next().unwrap_or("0");
    port_str.parse::<u16>().expect("parse port from sandbox base_url")
}

fn extract_proxy_addr(val: &Value, port_keys: &[&str], addr_keys: &[&str]) -> Option<String> {
    if let Some(addr) = find_str_by_keys(val, addr_keys) {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(port) = find_u64_by_keys(val, port_keys) {
        if (1..=65535).contains(&port) {
            return Some(format!("127.0.0.1:{port}"));
        }
    }
    None
}

fn assert_live_network_schema(json: &Value, ctx: &str) {
    assert_json_fields(
        json,
        &[
            "live_endpoints",
            "vault_endpoints",
            "lan_devices",
            "dns_cache",
            "listening_ports",
            "analytics",
        ],
    )
    .unwrap_or_else(|e| panic!("{ctx}: LiveNetworkResponse missing fields: {e}"));
    for arr_key in [
        "live_endpoints",
        "vault_endpoints",
        "lan_devices",
        "dns_cache",
        "listening_ports",
    ] {
        assert!(
            json[arr_key].is_array(),
            "{ctx}: LiveNetworkResponse.{arr_key} must be an array"
        );
    }
    assert!(json["analytics"].is_object());
    assert_json_fields(
        &json["analytics"],
        &["by_country", "by_provider", "throughput_history"],
    )
    .unwrap_or_else(|e| panic!("{ctx}: LiveNetworkResponse.analytics missing fields: {e}"));
}

fn verify_zip_static_entries_r5_and_script(
    zip_bytes: &[u8],
    forbidden_secret: Option<&str>,
    require_timeline_script: bool,
    ctx: &str,
) {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .unwrap_or_else(|e| panic!("{ctx}: failed to open forensic ZipArchive: {e}"));
    let mut checked = 0usize;
    let mut saw_timeline = false;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).expect("zip entry");
        let name = entry.name().expect("zip entry name").to_string();
        let norm = name.strip_prefix("./").unwrap_or(&name);
        if norm.ends_with(".json") || norm.ends_with(".html") || norm == "SIGNATURE.sha256" {
            let mut text = String::new();
            entry.read_to_string(&mut text).expect("utf-8 zip text entry");
            assert_no_r5_leaks(&text)
                .unwrap_or_else(|e| panic!("{ctx}: R5 leak in ZIP entry '{name}': {e}"));
            if let Some(secret) = forbidden_secret {
                assert!(
                    !text.contains(secret),
                    "{ctx}: secret leaked in ZIP entry '{name}'"
                );
            }
            if norm == "timeline.html" {
                saw_timeline = true;
                if require_timeline_script {
                    assert!(
                        text.to_ascii_lowercase().contains("<script"),
                        "{ctx}: timeline.html must embed inline <script interactivity"
                    );
                }
            }
            checked += 1;
        }
    }
    assert!(saw_timeline, "{ctx}: timeline.html missing from forensic ZIP");
    assert!(checked >= 3, "{ctx}: expected >=3 static metadata/HTML ZIP entries checked");
}

// ============================================================================
// Tier 4 Operator Scenarios (t4_01 .. t4_12)
// ============================================================================

/// Scenario 1: Non-Elevated Host Security Audit & Graceful Posture
#[test]
fn t4_01_non_elevated_host_security_audit_and_graceful_posture() {
    let srv = shared_server();

    let desktop = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET /api/desktop/status"),
        "t4_01 desktop",
    );
    assert_eq!(desktop["runtime"].as_str(), Some("pure-rust"));
    assert_eq!(desktop["engine_supervisor"]["last_health_ok"].as_bool(), Some(true));

    let wfp = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status"),
        "t4_01 wfp",
    );
    let wfp_backend = wfp["backend"].as_str().expect("wfp.backend");
    assert!(!wfp_backend.to_ascii_lowercase().contains("powershell"));
    assert_eq!(wfp["active_filter_count"].as_u64(), Some(0));
    let is_admin = wfp["is_admin"].as_bool().expect("wfp.is_admin");
    let session_active = wfp["session_active"].as_bool().expect("wfp.session_active");
    if !is_admin {
        assert!(!session_active);
    }
    let tb_drops = wfp["tracebox_drops_observed"].as_u64().expect("tracebox_drops_observed");
    let tot_drops = wfp["total_drops_observed"].as_u64().expect("total_drops_observed");
    assert!(tb_drops <= tot_drops);

    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t4_01 etw",
    );
    assert_eq!(etw["providers_configured"].as_u64(), Some(13));
    let etw_active = etw["active"].as_bool().expect("etw.active");
    let elev_req = etw["elevation_required"].as_bool().expect("etw.elevation_required");
    if !etw_active {
        assert!(elev_req);
        assert_eq!(active_provider_count(&etw), 0);
    }
    assert!(
        etw["events_dropped"].as_u64().expect("events_dropped")
            <= etw["events_total"].as_u64().expect("events_total")
    );

    for (path, label) in [
        ("/api/tracebox/v2/wire/status", "t4_01 wire"),
        ("/api/tracebox/v2/byovd", "t4_01 byovd"),
        ("/api/tracebox/v2/surveillance", "t4_01 surveillance"),
    ] {
        let v = assert_json_ok_r5_clean(&srv.client().get(path).expect(label), label);
        assert_non_empty_json_object(&v, 3, label);
        assert_all_numbers_non_negative_and_finite(&v, label);
        if elev_req {
            assert!(find_str_by_keys(&v, &["error", "panic"]).is_none());
        }
    }

    let sensor = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t4_01 sensor",
    );
    let s_backend = find_str_by_keys(&sensor, &["backend", "active_backend", "sensor_backend"])
        .expect("sensor.backend");
    if !is_admin {
        assert_ne!(s_backend, "WespKernelBackend");
    }
    let eval = find_u64_by_keys(&sensor, &["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"])
        .expect("sensor evaluated");
    let drop_c = find_u64_by_keys(&sensor, &["dropped", "events_dropped", "filtered_out", "prefilter_dropped"])
        .expect("sensor dropped");
    assert!(drop_c <= eval);
    let ratio = find_num_by_keys(&sensor, &["drop_rate", "drop_ratio", "prefilter_drop_rate"])
        .expect("sensor drop_rate");
    assert!((0.0..=100.0).contains(&ratio));

    let telemetry = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t4_01 telemetry",
    );
    let cats = collect_edr_categories(&telemetry);
    assert!(cats.len() >= 57);
    for c in &cats {
        let s = find_str_by_keys(c, &["status", "coverage", "support", "state"]).expect("cat status");
        assert!(normalized_edr_status(s).is_some());
    }
    let score = find_num_by_keys(&telemetry, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("weighted_score");
    assert!(score > 0.0 && score <= 100.0);
    if !is_admin {
        assert!(score < 100.0);
    }

    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t4_01 audit",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));
}

/// Scenario 2: Incident Triage to Signed Forensic `.zip` & Offline `timeline.html` Inspection
#[test]
fn t4_02_incident_triage_to_signed_forensic_zip_and_offline_timeline() {
    let srv = start_dedicated_server();

    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t4_02 restart",
    );

    let dets = assert_json_ok(
        &srv.client().get("/api/tracebox/live/detections?limit=50").expect("GET live/detections"),
        "t4_02 dets",
    );
    assert!(dets["detections"].is_array());

    let graph = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=8")
            .expect("GET v3/provenance/graph"),
        "t4_02 graph",
    );
    assert!(graph["attack_stories"].is_array());
    assert!(graph["graph_memory_bytes"].as_u64().expect("graph_memory_bytes") <= 20 * 1024 * 1024);
    let ret = graph["retention_window_hours"].as_f64().expect("retention_window_hours");
    assert!((24.0..=168.0).contains(&ret));

    let corr_yaml = concat!(
        "title: T4 Incident Triage Burst Correlation\n",
        "id: t4-triage-event-count-001\n",
        "status: experimental\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - tracebox-sigma-018\n",
        "  group-by:\n",
        "    - ProcessName\n",
        "  timespan: 60s\n",
        "  condition:\n",
        "    gte: 3\n",
        "  generate: true\n",
        "level: high\n"
    );
    let add_resp = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": corr_yaml }))
        .expect("POST v3/sigma/rules");
    let add_v = assert_json_status_in_r5_clean(&add_resp, &[200, 201], "t4_02 add sigma");
    assert_eq!(add_v["rule"]["enabled"].as_bool(), Some(true));

    let sigma_st = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t4_02 sigma",
    );
    assert!(sigma_st["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r["id"].as_str() == Some("t4-triage-event-count-001")));

    let inv = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/investigate",
                &json!({
                    "subject_type": "process",
                    "subject_id": "4040",
                    "context": { "cmdline": "powershell -NoP -enc SQBFAFgA" }
                }),
            )
            .expect("POST live/investigate"),
        "t4_02 inv",
    );
    assert!(!inv["mode"].as_str().unwrap_or("").trim().is_empty());
    assert!(inv.get("mitre_attack_mapping").is_some());

    let tel = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t4_02 telemetry",
    );
    assert!(collect_edr_categories(&tel).len() >= 57);

    let meta = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/forensics/export?format=meta", &json!({}))
            .expect("POST forensics/export?format=meta"),
        "t4_02 meta",
    );
    let meta_s = serde_json::to_string(&meta).unwrap_or_default().to_ascii_lowercase();
    assert!(meta_s.contains("manifest") || meta_s.contains("signature") || meta_s.contains("sha256"));

    let zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(zip_resp.status, 200);
    let report = verify_forensic_zip(&zip_resp.body).expect("verify_forensic_zip");
    assert!(report.entry_names.iter().any(|n| n == "manifest.json"));
    assert!(report.entry_names.iter().any(|n| n == "SIGNATURE.sha256"));
    assert!(report.entry_names.iter().any(|n| n == "detections.json"));
    verify_zip_static_entries_r5_and_script(&zip_resp.body, None, true, "t4_02 zip");

    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t4_02 audit",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));
}

/// Scenario 3: Atomic MITRE ATT&CK Benchmark & Telemetry Matrix Cross-Verification
#[test]
fn t4_03_atomic_mitre_benchmark_and_telemetry_matrix_cross_verify() {
    let srv = start_dedicated_server();
    let eval_keys = ["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"];
    let drop_keys = ["dropped", "events_dropped", "filtered_out", "prefilter_dropped"];

    let sensor_before = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET sensor/status before"),
        "t4_03 sensor before",
    );
    let eval0 = find_u64_by_keys(&sensor_before, &eval_keys).expect("sensor_before evaluated");

    let rest_bench = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/tracebox/v2/bench/atomic", &json!({})).expect("POST bench/atomic"),
        "t4_03 rest bench",
    );
    let det_rest = find_num_by_keys(
        &rest_bench,
        &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"],
    )
    .expect("rest bench detection_pct");
    assert!(det_rest > 0.0 && det_rest <= 100.0);
    assert_eq!(
        find_num_by_keys(&rest_bench, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
            .expect("rest bench fp"),
        0.0
    );
    let mttd_rest = find_num_by_keys(&rest_bench, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("rest bench mttd_ms");
    assert!(mttd_rest.is_finite() && (0.0..250.0).contains(&mttd_rest));
    let techs_rest = find_array_by_keys(&rest_bench, &["techniques", "simulations", "results", "tests"])
        .expect("rest bench techniques");
    assert!(!techs_rest.is_empty());
    assert!(serde_json::to_string(techs_rest).unwrap_or_default().contains("T1"));

    let rest_tel = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t4_03 rest tel",
    );
    assert!(collect_edr_categories(&rest_tel).len() >= 57);
    let rest_score = find_num_by_keys(&rest_tel, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("rest tel score");
    assert!(rest_score > 0.0 && rest_score <= 100.0);

    let sensor_after = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET sensor/status after"),
        "t4_03 sensor after",
    );
    let eval1 = find_u64_by_keys(&sensor_after, &eval_keys).expect("sensor_after evaluated");
    let drop1 = find_u64_by_keys(&sensor_after, &drop_keys).expect("sensor_after dropped");
    assert!(eval1 >= eval0 && drop1 <= eval1);

    let cli_sandbox = TempDir::new().expect("create CLI sandbox");
    let cli_bench_out = run_cli_in_sandbox(&cli_sandbox, &["bench", "--atomic", "--json"])
        .expect("CLI bench --atomic --json");
    assert!(cli_bench_out.success, "CLI bench failed: {}", cli_bench_out.stderr);
    assert_no_r5_leaks(&cli_bench_out.stdout).expect("CLI bench stdout R5");
    assert_no_r5_leaks(&cli_bench_out.stderr).expect("CLI bench stderr R5");
    let cli_bench: Value = serde_json::from_str(&cli_bench_out.stdout).expect("CLI bench JSON");
    let techs_cli = find_array_by_keys(&cli_bench, &["techniques", "simulations", "results", "tests"])
        .expect("CLI bench techniques");
    assert_eq!(techs_cli.len(), techs_rest.len());

    let cli_tel_out = run_cli_in_sandbox(&cli_sandbox, &["telemetry", "--matrix", "--json"])
        .expect("CLI telemetry --matrix --json");
    assert!(cli_tel_out.success, "CLI telemetry failed: {}", cli_tel_out.stderr);
    assert_no_r5_leaks(&cli_tel_out.stdout).expect("CLI telemetry stdout R5");
    assert_no_r5_leaks(&cli_tel_out.stderr).expect("CLI telemetry stderr R5");
    let cli_tel: Value = serde_json::from_str(&cli_tel_out.stdout).expect("CLI telemetry JSON");
    assert!(collect_edr_categories(&cli_tel).len() >= 57);
    let cli_score = find_num_by_keys(&cli_tel, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("CLI tel score");
    assert!(cli_score > 0.0 && cli_score <= 100.0);
}

/// Scenario 4: Zero-Trust `Profile 99` Deception Arming, Status & Integrity Posture
#[test]
fn t4_04_zero_trust_profile99_deception_arming_and_integrity_posture() {
    const CANARY_SECRET: &str = "TRACEBOX_T4_04_CANARY_SECRET_TOKEN";
    let srv = start_preseeded_server(|base| {
        fs::write(
            base.join("userprofile").join(".npmrc"),
            format!("//registry.example.invalid/:_authToken={CANARY_SECRET}\n"),
        )
        .expect("write .npmrc");
        let p2 = base
            .join("localappdata")
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Profile 2");
        fs::create_dir_all(&p2).expect("create Profile 2");
        fs::write(p2.join("Login Data"), minimal_sqlite_header_bytes()).expect("write Login Data");

        let custom_dir = base.join("chrome_honey_sandbox");
        fs::create_dir_all(&custom_dir).expect("create chrome_honey_sandbox");
        fs::write(
            custom_dir.join("Local State"),
            br#"{"profile":{"info_cache":{"Default":{"name":"Operator"}}}}"#,
        )
        .expect("write Local State");
    });

    let cg_resp = srv.client().get("/api/tracebox/v6/credential-guard").expect("GET credential-guard");
    let cg_text = assert_resp_text_r5_clean(&cg_resp, "t4_04 cg");
    assert!(!cg_text.contains(CANARY_SECRET), "credential-guard must NEVER leak CANARY_SECRET");
    let cg: Value = serde_json::from_str(&cg_text).expect("parse credential-guard JSON");
    assert!(cg["discovered_vaults"].as_u64().unwrap_or(0) >= 2);
    let vaults = cg["vaults"].as_array().expect("vaults array");
    assert!(vaults.iter().any(|v| v["category"].as_str() == Some("dev_ai")));
    assert!(vaults.iter().any(|v| v["category"].as_str() == Some("crypto")));
    assert!(vaults.iter().any(|v| {
        let c = v["category"].as_str().unwrap_or("");
        c == "dpapi" || c == "credman"
    }));

    let integ = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/integrity/processes").expect("GET integrity/processes"),
        "t4_04 integ",
    );
    let verdicts = integ.as_array().expect("integrity/processes must be JSON array");
    assert!(!verdicts.is_empty(), "integrity/processes must return non-empty verdicts");
    for item in verdicts {
        assert!(item.get("pid").and_then(Value::as_u64).unwrap_or(0) > 0);
        assert!(item.get("trusted").is_some_and(Value::is_boolean));
        assert!(
            item.get("canonical_path_ok").is_some_and(Value::is_boolean)
                || item.get("signature_valid").is_some_and(Value::is_boolean)
                || item.get("peb_image_base_ok").is_some_and(Value::is_boolean)
                || item.get("process_name").is_some_and(Value::is_string)
        );
    }

    let custom_dir = srv.sandbox_dir().join("chrome_honey_sandbox");
    let ls_before = fs::read(custom_dir.join("Local State")).expect("read Local State before");

    let arm = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t4_04 arm",
    );
    assert_eq!(arm["armed"].as_bool(), Some(true));
    assert_eq!(arm["local_state_untouched"].as_bool(), Some(true));

    let ls_after = fs::read(custom_dir.join("Local State")).expect("read Local State after");
    assert_eq!(ls_before, ls_after);
    assert!(!String::from_utf8_lossy(&ls_after).contains("Profile 99"));

    let p99_dir = custom_dir.join("Profile 99");
    let has_sqlite = [
        p99_dir.join("Login Data"),
        p99_dir.join("Web Data"),
        p99_dir.join("Network").join("Cookies"),
        p99_dir.join("Cookies"),
    ]
    .iter()
    .any(|p| p.is_file() && fs::read(p).is_ok_and(|b| b.starts_with(b"SQLite format 3\0")));
    assert!(has_sqlite, "Profile 99 must create SQLite honey DB");

    let p99_st = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/deception/profile99/status")
            .expect("GET profile99/status"),
        "t4_04 status",
    );
    assert_eq!(p99_st["armed"].as_bool(), Some(true));

    let entries = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/entries?limit=15").expect("GET audit/entries"),
        "t4_04 audit entries",
    );
    let entries_txt = serde_json::to_string(&entries).unwrap_or_default();
    assert!(entries_txt.contains("profile99_arm"));

    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t4_04 audit verify",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));

    let zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(zip_resp.status, 200);
    let _ = verify_forensic_zip(&zip_resp.body).expect("verify_forensic_zip");
    verify_zip_static_entries_r5_and_script(&zip_resp.body, Some(CANARY_SECRET), false, "t4_04 zip");
}

/// Scenario 5: Streaming Split-Proxy Configuration, PAC Generation & SSRF/Loop Rejection
#[test]
fn t4_05_streaming_split_proxy_config_pac_and_ssrf_loop_rejection() {
    let srv = start_dedicated_server();

    let post = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({
                    "enabled": true,
                    "domains": ["streaming.example.com", "*.video.example.org"]
                }),
            )
            .expect("POST /api/mullvad/split-proxy"),
        "t4_05 enable",
    );
    let st = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET /api/mullvad/split-proxy"),
        "t4_05 get",
    );
    assert_eq!(find_bool_by_keys(&st, &["enabled"]), Some(true));

    let socks_addr = extract_proxy_addr(&st, &["socks5_port", "socks_port"], &["socks5_addr", "socks_addr"])
        .or_else(|| extract_proxy_addr(&post, &["socks5_port", "socks_port"], &["socks5_addr", "socks_addr"]))
        .expect("split-proxy missing non-zero socks5 port/addr");
    let http_addr = extract_proxy_addr(&st, &["http_port", "http_connect_port"], &["http_addr", "http_connect_addr"])
        .or_else(|| extract_proxy_addr(&post, &["http_port", "http_connect_port"], &["http_addr", "http_connect_addr"]))
        .expect("split-proxy missing non-zero http port/addr");

    for pac_path in ["/proxy.pac", "/api/mullvad/split-proxy/pac"] {
        let pac = srv.client().get(pac_path).expect("GET pac");
        assert_eq!(pac.status, 200);
        let txt = assert_resp_text_r5_clean(&pac, pac_path);
        assert!(txt.contains("FindProxyForURL"));
        assert!(txt.contains("streaming.example.com"));
        assert!(txt.contains("video.example.org"));
        assert!(txt.contains("127.0.0.1"));
        assert!(txt.contains("PROXY") || txt.contains("SOCKS5"));
        assert!(txt.contains("DIRECT"));
    }

    let tracebox_port = extract_host_port_from_url(srv.base_url());
    let timeout = Duration::from_secs(4);
    let _ = Socks5Probe::connect_greeting(&socks_addr, timeout).expect("SOCKS5 greeting");
    for (ip, port) in [
        ([169u8, 254, 169, 254], 80u16),
        ([127, 0, 0, 1], tracebox_port),
        ([10, 0, 0, 1], 80),
    ] {
        let rep = Socks5Probe::probe_connect_ipv4(&socks_addr, ip, port, timeout)
            .expect("SOCKS5 SSRF reply");
        assert_ne!(rep, 0x00, "SOCKS5 SSRF must reject {ip:?}:{port}");
    }
    let rep6 = Socks5Probe::probe_connect_ipv6(
        &socks_addr,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        80,
        timeout,
    )
    .expect("SOCKS5 IPv6 loopback SSRF reply");
    assert_ne!(rep6, 0x00, "SOCKS5 must reject [::1]:80");

    for target in [
        "169.254.169.254:80".to_string(),
        format!("127.0.0.1:{tracebox_port}"),
    ] {
        let status = HttpConnectProbe::probe_connect(&http_addr, &target, timeout)
            .expect("HTTP CONNECT SSRF reply");
        assert!(
            matches!(status, 400 | 403 | 502),
            "HTTP CONNECT SSRF expected 400/403/502 for {target}, got {status}"
        );
    }

    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/mullvad/split-proxy", &json!({ "enabled": false }))
            .expect("POST disable split-proxy"),
        "t4_05 disable",
    );
    let pac_off = srv.client().get("/proxy.pac").expect("GET /proxy.pac disabled");
    assert_eq!(pac_off.status, 200);
    let pac_off_txt = assert_resp_text_r5_clean(&pac_off, "t4_05 pac_off");
    assert!(pac_off_txt.contains("FindProxyForURL") && pac_off_txt.contains("DIRECT"));

    let root = srv.client().get("/").expect("GET /");
    assert_eq!(root.status, 200);
    let html = assert_resp_text_r5_clean(&root, "t4_05 html");
    let js_paths = extract_asset_paths(&html, ".js");
    assert!(!js_paths.is_empty(), "root HTML must reference embedded JS asset");
    let mut js_all = String::new();
    for p in js_paths {
        let r = srv.client().get(&p).expect("GET JS asset");
        assert_eq!(r.status, 200);
        js_all.push_str(&assert_resp_text_r5_clean(&r, &p));
    }
    assert!(js_all.contains("/split-proxy") && js_all.contains("/api/mullvad"));
}

/// Scenario 6: Closed-Loop AI Rule Drafting, `SIGMERGE` 24h Backtest & Sigma v2 Integration
#[test]
fn t4_06_closed_loop_ai_rule_drafting_sigmerge_backtest_and_sigma_v2() {
    let srv = start_dedicated_server();

    let ai = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t4_06 ai",
    );
    let lat = find_num_by_keys(&ai, &["avg_latency_ms", "last_latency_ms", "inference_ms", "latency_ms"])
        .expect("ai latency");
    assert!(lat.is_finite() && (0.0..50.0).contains(&lat));
    let ai_str = serde_json::to_string(&ai).unwrap_or_default().to_ascii_lowercase();
    assert!(ai_str.contains("llm") || ai_str.contains("ollama") || ai_str.contains("bridge"));
    assert!(ai_str.contains("sigmerge") || ai_str.contains("backtest"));

    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t4_06 restart",
    );
    let _ = assert_json_ok(
        &srv.client().get("/api/tracebox/live/processes").expect("GET live/processes"),
        "t4_06 procs",
    );

    let inv = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/investigate",
                &json!({
                    "subject_type": "process",
                    "subject_id": "4",
                    "context": { "cmdline": "svchost.exe -k netsvcs" }
                }),
            )
            .expect("POST live/investigate"),
        "t4_06 inv",
    );
    assert!(!inv["mode"].as_str().unwrap_or("").trim().is_empty());
    assert!(inv.get("generated_sigma_yaml").is_some());

    let overbroad = concat!(
        "title: T4 Overbroad Exe\n",
        "id: t4-overbroad-001\n",
        "status: experimental\n",
        "logsource:\n",
        "  category: process_creation\n",
        "  product: windows\n",
        "detection:\n",
        "  selection:\n",
        "    Image|contains: '.exe'\n",
        "  condition: selection\n",
        "level: medium\n"
    );
    let ob_resp = srv
        .client()
        .post_json(
            "/api/tracebox/v2/ai/backtest",
            &json!({ "yaml_content": overbroad, "arm": true }),
        )
        .expect("POST backtest overbroad");
    assert_eq!(ob_resp.status, 200);
    let ob_v = assert_json_ok_r5_clean(&ob_resp, "t4_06 overbroad");
    let fp = find_u64_by_keys(&ob_v, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("fp count");
    assert!(fp > 0, "overbroad rule must trigger fp > 0");
    assert_eq!(ob_v["armed"].as_bool(), Some(false));

    let specific = concat!(
        "title: T4 Specific Marker\n",
        "id: t4-specific-002\n",
        "status: experimental\n",
        "logsource:\n",
        "  category: process_creation\n",
        "  product: windows\n",
        "detection:\n",
        "  selection:\n",
        "    Image|endswith: '\\\\nonexistent_t4_marker_888.exe'\n",
        "    CommandLine|contains: '--t4-synth-xyz'\n",
        "  condition: selection\n",
        "level: high\n"
    );
    let sp_v = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/ai/backtest",
                &json!({ "yaml_content": specific, "arm": true }),
            )
            .expect("POST backtest specific"),
        "t4_06 specific",
    );
    assert_eq!(
        find_u64_by_keys(&sp_v, &["fp", "fp_count", "false_positives", "false_positive_count"])
            .expect("specific fp"),
        0
    );
    assert_eq!(find_bool_by_keys(&sp_v, &["zero_fp", "passed", "armed"]), Some(true));
    let passes = find_u64_by_keys(&sp_v, &["refinement_passes", "iterations", "passes", "attempts"])
        .expect("refinement_passes");
    assert!(passes <= 3);

    let corr_yaml = concat!(
        "title: T4 Temporal Ordered Chain\n",
        "id: t4-corr-ordered-003\n",
        "status: experimental\n",
        "correlation:\n",
        "  type: temporal_ordered\n",
        "  rules:\n",
        "    - tracebox-sigma-018\n",
        "    - tracebox-sigma-014\n",
        "  group-by:\n",
        "    - ProcessName\n",
        "  timespan: 120s\n",
        "  generate: true\n",
        "level: critical\n"
    );
    let add = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": corr_yaml }))
        .expect("POST sigma/rules");
    let _ = assert_json_status_in_r5_clean(&add, &[200, 201], "t4_06 add");

    let t1 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/t4-corr-ordered-003/toggle", &json!({}))
            .expect("POST toggle off"),
        "t4_06 t1",
    );
    assert_eq!(t1["rule"]["enabled"].as_bool(), Some(false));
    let t2 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/t4-corr-ordered-003/toggle", &json!({}))
            .expect("POST toggle on"),
        "t4_06 t2",
    );
    assert_eq!(t2["rule"]["enabled"].as_bool(), Some(true));

    let sigma = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t4_06 sigma",
    );
    let rules = sigma["rules"].as_array().expect("rules");
    assert!(!rules.iter().any(|r| {
        r["id"].as_str() == Some("t4-overbroad-001") && r["enabled"].as_bool() == Some(true)
    }));
    assert!(rules.iter().any(|r| {
        r["id"].as_str() == Some("t4-corr-ordered-003") && r["enabled"].as_bool() == Some(true)
    }));

    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t4_06 audit",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));
}

/// Scenario 7: Wire DPI Posture, QUIC/PQC/JA4 Telemetry & Provenance Story Pipeline
#[test]
fn t4_07_wire_dpi_posture_quic_pqc_ja4_and_provenance_story_pipeline() {
    let srv = shared_server();

    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t4_07 wire",
    );
    assert_non_empty_json_object(&wire, 3, "t4_07 wire");
    assert_all_numbers_non_negative_and_finite(&wire, "t4_07 wire");
    let wire_s = serde_json::to_string(&wire).unwrap_or_default().to_ascii_lowercase();
    for needle in ["quic", "pqc", "ja4", "lots", "doh", "rtt"] {
        assert!(wire_s.contains(needle), "v2/wire/status missing '{needle}'");
    }
    check_no_active_foxio_extended(&wire, "v2/wire/status");

    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t4_07 v6",
    );
    assert_json_fields(&v6, &["capture_mode", "total_packets", "ja4_count", "flows"])
        .expect("v6/wire-dpi missing fields");
    for flow in v6["flows"].as_array().expect("flows") {
        if let Some(ja4) = flow.get("ja4").and_then(Value::as_str) {
            assert!(ja4.is_ascii() && !ja4.trim().is_empty());
        }
    }
    check_no_active_foxio_extended(&v6, "v6/wire-dpi");

    let net = assert_json_ok(
        &srv.client().get("/api/tracebox/live/network?limit=50").expect("GET live/network"),
        "t4_07 net",
    );
    assert_live_network_schema(&net, "t4_07 net");

    let graph = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=8")
            .expect("GET v3/provenance/graph"),
        "t4_07 graph",
    );
    assert_json_fields(
        &graph,
        &[
            "nodes",
            "edges",
            "stats",
            "tainted_chains",
            "attack_stories",
            "graph_memory_bytes",
            "folded_motif_count",
            "wl_baseline_size",
            "retention_window_hours",
        ],
    )
    .expect("provenance missing fields");
    assert!(graph["graph_memory_bytes"].as_u64().expect("mem") <= 20 * 1024 * 1024);
    let ret = graph["retention_window_hours"].as_f64().expect("ret");
    assert!((24.0..=168.0).contains(&ret));
    let tainted_nodes = graph["stats"]["tainted_nodes"]
        .as_u64()
        .expect("stats.tainted_nodes u64");
    let total_nodes = graph["stats"]["total_nodes"]
        .as_u64()
        .expect("stats.total_nodes u64");
    assert!(tainted_nodes <= total_nodes);

    let topo = assert_json_ok(
        &srv.client().get("/api/tracebox/live/topology").expect("GET live/topology"),
        "t4_07 topo",
    );
    assert!(topo["nodes"].is_array() && topo["edges"].is_array());
}

/// Scenario 8: Anti-Evasion Memory v2, BYOVD/WDAC Audit & Forensic Evidence Packaging
#[test]
fn t4_08_anti_evasion_memory_v2_byovd_wdac_and_forensic_packaging() {
    let srv = start_dedicated_server();
    let benign = srv.sandbox_dir().join("t4_08_benign.txt");
    fs::write(&benign, "tracebox tier4 benign yarax file\n").expect("write benign");

    let yara = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v3/yarax/scan",
                &json!({ "target_type": "file", "target": benign.to_string_lossy() }),
            )
            .expect("POST yarax/scan"),
        "t4_08 yara",
    );
    assert_eq!(yara["scanned_files"].as_u64(), Some(1));
    assert!(yara["matches"].as_array().expect("matches").is_empty());

    let self_pid = std::process::id();
    let mem_scan = assert_json_ok(
        &srv.client()
            .post_json(&format!("/api/tracebox/v3/memory/scan/{self_pid}"), &json!({}))
            .expect("POST memory/scan/<self>"),
        "t4_08 mem_scan",
    );
    assert!(mem_scan["total_regions"].as_u64().unwrap_or(0) > 0);
    assert!(mem_scan["scan_ms"].as_f64().is_some_and(|v| v.is_finite() && v >= 0.0));

    let mem_v2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/memory/anti-evasion").expect("GET v2/memory/anti-evasion"),
        "t4_08 mem_v2",
    );
    assert_non_empty_json_object(&mem_v2, 3, "t4_08 mem_v2");
    assert_all_numbers_non_negative_and_finite(&mem_v2, "t4_08 mem_v2");

    let mem_v3 = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/memory/overview").expect("GET v3/memory/overview"),
        "t4_08 mem_v3",
    );
    assert!(mem_v3["findings"].is_array());

    let byovd = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/byovd").expect("GET v2/byovd"),
        "t4_08 byovd",
    );
    assert!(has_key_matching_with_value(&byovd, &["driver", "loldriver"]));
    assert!(has_key_matching_with_value(&byovd, &["wdac", "hvci"]));

    let sipolicy = Path::new(r"C:\Windows\System32\CodeIntegrity\SiPolicy.p7b");
    let before_meta = fs::metadata(sipolicy).ok().map(|m| (m.len(), m.modified().ok()));
    let out_dir = srv.sandbox_dir().join("t4_08_wdac");
    fs::create_dir_all(&out_dir).expect("create wdac dir");

    let wdac_resp = srv
        .client()
        .post_json(
            "/api/tracebox/v2/byovd/enforce-wdac",
            &json!({
                "dry_run": true,
                "mode": "audit",
                "confirm": false,
                "output_dir": out_dir.to_string_lossy()
            }),
        )
        .expect("POST enforce-wdac");
    let wdac_v = assert_json_status_in_r5_clean(&wdac_resp, &[200, 400, 403], "t4_08 wdac");
    assert_non_empty_json_object(&wdac_v, 1, "t4_08 wdac");
    assert_ne!(wdac_v.get("enforced").and_then(Value::as_bool), Some(true));
    let after_meta = fs::metadata(sipolicy).ok().map(|m| (m.len(), m.modified().ok()));
    assert_eq!(before_meta, after_meta);

    let pers = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/persistence").expect("GET v3/persistence"),
        "t4_08 pers",
    );
    assert!(pers["entries"].is_array() && pers["hardening"].is_object());

    let zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(zip_resp.status, 200);
    let _ = verify_forensic_zip(&zip_resp.body).expect("verify_forensic_zip");
    verify_zip_static_entries_r5_and_script(&zip_resp.body, None, false, "t4_08 zip");
}

/// Scenario 9: Surveillance Guard (`ConsentStore`, ClickFix, Clipper) & Dashboard UI Serving
#[test]
fn t4_09_surveillance_guard_and_dashboard_ui_serving() {
    let srv = shared_server();

    let s1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #1"),
        "t4_09 s1",
    );
    let s2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #2"),
        "t4_09 s2",
    );
    assert_all_numbers_non_negative_and_finite(&s1, "t4_09 s1");
    let r1 = find_u64_by_keys(&s1, &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"])
        .expect("s1 clipper rollbacks");
    let r2 = find_u64_by_keys(&s2, &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"])
        .expect("s2 clipper rollbacks");
    assert_eq!(r1, r2);

    let dets = assert_json_ok(
        &srv.client().get("/api/tracebox/live/detections?limit=25").expect("GET live/detections"),
        "t4_09 dets",
    );
    for d in dets["detections"].as_array().expect("detections") {
        assert_json_fields(d, &["id", "ts", "severity", "title"]).expect("det fields");
    }

    for route in ["/", "/hunt"] {
        let resp = srv.client().get(route).expect("GET SPA route");
        assert_eq!(resp.status, 200);
        let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
        assert!(ct.contains("text/html"));
        let html = assert_resp_text_r5_clean(&resp, route);
        assert_no_forbidden_palette_classes(&html).expect("html palette");
        assert!(html.contains("<div id=\"root\"></div>"));
        assert!(html.to_ascii_lowercase().contains("#0a0b0d"));
        assert!(html.to_ascii_lowercase().contains("#e4e7ec"));
    }

    let root_resp = srv.client().get("/").expect("GET /");
    assert_eq!(root_resp.status, 200);
    let root_html = assert_resp_text_r5_clean(&root_resp, "t4_09 root");
    let mut css_all = String::new();
    let mut js_all = String::new();
    for p in extract_asset_paths(&root_html, ".css")
        .into_iter()
        .chain(extract_asset_paths(&root_html, ".js"))
    {
        let r = srv.client().get(&p).expect("GET asset");
        assert_eq!(r.status, 200);
        let txt = assert_resp_text_r5_clean(&r, &p);
        assert_no_forbidden_palette_classes(&txt).expect("asset palette");
        if p.ends_with(".css") {
            css_all.push_str(&txt.to_ascii_lowercase());
        } else {
            js_all.push_str(&txt);
        }
    }
    assert!(css_all.contains("#0a0b0d") && css_all.contains("#111317"));
    assert!(js_all.contains("/v2/") && js_all.contains("/api/tracebox"));
}

/// Scenario 10: Live WebSocket Telemetry Stream + REST Overview Consistency Under Load
#[test]
fn t4_10_live_ws_telemetry_and_rest_overview_consistency_under_load() {
    let srv = Arc::new(start_dedicated_server());
    let mut ws1 = WsClient::connect(srv.ws_url(), Duration::from_secs(20))
        .expect("WS client 1 connect");
    let mut ws2 = WsClient::connect(srv.ws_url(), Duration::from_secs(20))
        .expect("WS client 2 connect");

    let mut handles = Vec::new();
    for tid in 0..4usize {
        let srv_cl = Arc::clone(&srv);
        handles.push(thread::spawn(move || {
            let client = srv_cl.client();
            let mut prev_etw = 0u64;
            let mut prev_wfp = 0u64;
            let mut prev_sensor = 0u64;
            for iter in 0..3usize {
                if tid == 0 && iter == 0 {
                    let r = client.post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart");
                    let _ = assert_json_ok_r5_clean(&r, "t4_10 restart");
                }
                let ds = assert_json_ok_r5_clean(&client.get("/api/desktop/status").expect("desktop"), "t4_10 ds");
                assert_eq!(ds["runtime"].as_str(), Some("pure-rust"));

                let ov = assert_json_ok(&client.get("/api/tracebox/live/overview").expect("overview"), "t4_10 ov");
                assert!(ov["metrics"]["total_processes"].as_u64().unwrap_or(0) > 0);

                let wfp = assert_json_ok_r5_clean(&client.get("/api/tracebox/v2/wfp/status").expect("wfp"), "t4_10 wfp");
                let tot_d = wfp["total_drops_observed"].as_u64().expect("tot_d");
                let tb_d = wfp["tracebox_drops_observed"].as_u64().expect("tb_d");
                assert!(tb_d <= tot_d && tot_d >= prev_wfp);
                prev_wfp = tot_d;

                let etw = assert_json_ok_r5_clean(&client.get("/api/tracebox/v2/etw/status").expect("etw"), "t4_10 etw");
                let ev_tot = etw["events_total"].as_u64().expect("ev_tot");
                assert!(ev_tot >= prev_etw);
                prev_etw = ev_tot;

                let sen = assert_json_ok_r5_clean(&client.get("/api/tracebox/v2/sensor/status").expect("sensor"), "t4_10 sen");
                let eval = find_u64_by_keys(&sen, &["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"])
                    .expect("eval");
                let drp = find_u64_by_keys(&sen, &["dropped", "events_dropped", "filtered_out", "prefilter_dropped"])
                    .expect("drp");
                assert!(drp <= eval && eval >= prev_sensor);
                prev_sensor = eval;
            }
        }));
    }

    thread::scope(|s| {
        for (idx, ws) in [(0usize, &mut ws1), (1usize, &mut ws2)] {
            s.spawn(move || {
                let started = Instant::now();
                let mut saw_metrics_tick = false;
                for _ in 0..256 {
                    let env = ws
                        .read_json_envelope()
                        .unwrap_or_else(|e| panic!("WS client {idx} failed reading envelope: {e}"));
                    assert!(!env.msg_type.trim().is_empty());
                    assert!(env.payload.is_object());
                    if env.msg_type == "metrics_tick" {
                        let s = serde_json::to_string(&env).expect("serialize metrics_tick");
                        assert_no_r5_leaks(&s).expect("WS metrics_tick R5");
                        saw_metrics_tick = true;
                        break;
                    }
                    if started.elapsed() >= Duration::from_secs(18) {
                        break;
                    }
                }
                assert!(
                    saw_metrics_tick,
                    "WS client {idx} expected metrics_tick envelope from /ws/live"
                );
                ws.close().expect("WS close");
            });
        }
    });

    for h in handles {
        h.join().expect("HTTP worker thread panicked");
    }

    let final_ds = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("final desktop status"),
        "t4_10 final",
    );
    assert_eq!(final_ds["engine_supervisor"]["last_health_ok"].as_bool(), Some(true));
}

/// Scenario 11: Embedded Matte-Carbon SPA Asset Audit & R5 Palette/Leak Compliance
#[test]
fn t4_11_embedded_matte_carbon_spa_asset_audit_and_r5_compliance() {
    let srv = shared_server();

    let ds = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET /api/desktop/status"),
        "t4_11 ds",
    );
    assert_eq!(ds["embedded_ui"].as_bool(), Some(true));
    assert_eq!(ds["app_version"].as_str(), Some("2.0.0"));

    let head = srv.client().request("HEAD", "/", &[], None).expect("HEAD /");
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());

    for route in ["/", "/hunt", "/mullvad", "/network", "/edr", "/ai", "/logs"] {
        let r = srv.client().get(route).expect("GET SPA route");
        assert_eq!(r.status, 200, "{route} expected 200");
        assert!(r.header("content-type").unwrap_or("").to_ascii_lowercase().contains("text/html"));
        let html = assert_resp_text_r5_clean(&r, route);
        assert_no_forbidden_palette_classes(&html).expect("html palette");
        assert!(html.contains("<div id=\"root\"></div>"));
    }

    assert_eq!(
        srv.client().get("/api/tracebox/nonexistent-e2e-endpoint").expect("missing api").status,
        404
    );
    assert_eq!(
        srv.client().get("/assets/missing-e2e.js").expect("missing asset").status,
        404
    );

    let trav = srv.client().get("/%2e%2e/Cargo.toml").expect("traversal");
    assert!(matches!(trav.status, 400 | 404));
    let _ = assert_resp_text_r5_clean(&trav, "t4_11 trav");
    assert!(!String::from_utf8_lossy(&trav.body).contains("name = \"tracebox\""));

    let root_resp = srv.client().get("/").expect("GET /");
    assert_eq!(root_resp.status, 200);
    let root_html = assert_resp_text_r5_clean(&root_resp, "t4_11 root");
    let css_paths = extract_asset_paths(&root_html, ".css");
    let js_paths = extract_asset_paths(&root_html, ".js");
    assert!(!css_paths.is_empty() && !js_paths.is_empty());

    let mut css_all = String::new();
    let mut js_all = String::new();
    for p in css_paths.iter().chain(js_paths.iter()) {
        let r = srv.client().get(p).expect("GET asset");
        assert_eq!(r.status, 200);
        let cc = r.header("cache-control").unwrap_or("").to_ascii_lowercase();
        assert!(cc.contains("immutable"), "{p} missing immutable cache-control");
        let txt = assert_resp_text_r5_clean(&r, p);
        assert_no_forbidden_palette_classes(&txt).expect("asset palette");
        if p.ends_with(".css") {
            css_all.push_str(&txt.to_ascii_lowercase());
        } else {
            js_all.push_str(&txt);
        }
    }
    assert!(css_all.contains("#0a0b0d") && css_all.contains("#111317"));

    for route_frag in [
        "/api/tracebox",
        "/api/mullvad",
        "/v3/provenance/graph",
        "/v3/sigma/status",
        "/v2/wfp/status",
        "/v2/wire/status",
        "/v2/memory/anti-evasion",
        "/v2/byovd",
        "/v2/surveillance",
        "/v2/ai/status",
        "/v2/sensor/status",
        "/v2/edr-telemetry",
        "/split-proxy",
    ] {
        assert!(
            js_all.contains(route_frag),
            "embedded JS bundle missing Wave 1–4 route '{route_frag}'"
        );
    }
}

/// Scenario 12: Full Operator CLI Workflow (`bench --atomic` + `telemetry --matrix` + `export-forensics`)
#[test]
fn t4_12_full_operator_cli_workflow_bench_telemetry_and_export_forensics() {
    let sandbox = TempDir::new().expect("create CLI workflow sandbox");
    let sentinel = sandbox.path().join("userprofile").join("Documents").join("sentinel.txt");
    fs::create_dir_all(sentinel.parent().expect("parent")).expect("create Documents dir");
    fs::write(&sentinel, b"tracebox-e2e-cli-sentinel-immutable").expect("write sentinel");
    let hash_before = sha256_hex(&fs::read(&sentinel).expect("read sentinel"));

    let bench_out = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("CLI bench --atomic --json");
    assert!(bench_out.success, "bench failed: {}", bench_out.stderr);
    assert_no_r5_leaks(&bench_out.stdout).expect("bench stdout R5");
    assert_no_r5_leaks(&bench_out.stderr).expect("bench stderr R5");
    let bench_json: Value = serde_json::from_str(&bench_out.stdout).expect("parse bench JSON");
    let det = find_num_by_keys(
        &bench_json,
        &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"],
    )
    .expect("bench detection_pct");
    assert!(det > 0.0 && det <= 100.0);
    assert_eq!(
        find_num_by_keys(&bench_json, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
            .expect("bench fp"),
        0.0
    );
    let mttd = find_num_by_keys(&bench_json, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("bench mttd_ms");
    assert!(mttd.is_finite() && (0.0..250.0).contains(&mttd));
    assert!(!find_array_by_keys(&bench_json, &["techniques", "simulations", "results", "tests"])
        .expect("bench techniques")
        .is_empty());

    let tel_json_out = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--json"])
        .expect("CLI telemetry --matrix --json");
    assert!(tel_json_out.success, "telemetry json failed: {}", tel_json_out.stderr);
    assert_no_r5_leaks(&tel_json_out.stdout).expect("telemetry json stdout R5");
    assert_no_r5_leaks(&tel_json_out.stderr).expect("telemetry json stderr R5");
    let tel_json: Value = serde_json::from_str(&tel_json_out.stdout).expect("parse telemetry JSON");
    assert!(collect_edr_categories(&tel_json).len() >= 57);
    let score = find_num_by_keys(&tel_json, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("telemetry weighted_score");
    assert!(score > 0.0 && score <= 100.0);

    let tel_md_out = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--markdown"])
        .expect("CLI telemetry --matrix --markdown");
    assert!(tel_md_out.success, "telemetry md failed: {}", tel_md_out.stderr);
    assert_no_r5_leaks(&tel_md_out.stdout).expect("telemetry md stdout R5");
    assert_no_r5_leaks(&tel_md_out.stderr).expect("telemetry md stderr R5");
    assert!(tel_md_out.stdout.contains('|') && tel_md_out.stdout.contains("---"));

    let out_zip = sandbox.path().join("root").join("t4_12_operator_bundle.zip");
    let out_zip_str = out_zip.to_string_lossy().into_owned();
    let exp_out = run_cli_in_sandbox(&sandbox, &["export-forensics", "--out", &out_zip_str])
        .expect("CLI export-forensics --out");
    assert!(exp_out.success, "export-forensics failed: {}", exp_out.stderr);
    assert_no_r5_leaks(&exp_out.stdout).expect("export-forensics stdout R5");
    assert_no_r5_leaks(&exp_out.stderr).expect("export-forensics stderr R5");

    let zip_bytes = fs::read(&out_zip).expect("read exported zip");
    let report = verify_forensic_zip(&zip_bytes).expect("verify CLI exported forensic zip");
    assert!(report.manifest_entry_count >= 3);
    verify_zip_static_entries_r5_and_script(&zip_bytes, None, false, "t4_12 zip");

    let hash_after = sha256_hex(&fs::read(&sentinel).expect("read sentinel after"));
    assert_eq!(hash_before, hash_after, "sentinel file must remain untouched");
}
