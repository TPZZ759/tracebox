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
    resolve_tracebox_bin, run_cli_in_sandbox, verify_forensic_zip, ChildJobGuard, HttpClient,
    HttpConnectProbe, HttpResponse, SandboxedTracebox, Socks5Probe, WsClient,
};
use zip::ZipArchive;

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

fn shared_server() -> Arc<SandboxedTracebox> {
    let init = SHARED_INIT.get_or_init(|| {
        let srv = SandboxedTracebox::start()?;
        let mut guard = SHARED_SERVER
            .lock()
            .map_err(|_| "shared server mutex poisoned".to_string())?;
        *guard = Some(Arc::new(srv));
        REGISTER_ATEXIT.call_once(|| {
            // SAFETY: `cleanup_shared_server` is a plain `extern "C" fn()` taking no arguments;
            // the C runtime invokes it at test-binary exit so the shared child process and TempDir
            // are dropped deterministically with zero orphaned processes.
            unsafe {
                let _ = atexit(cleanup_shared_server);
            }
        });
        Ok(())
    });
    if let Err(err) = init {
        panic!("shared SandboxedTracebox unavailable: {err}");
    }
    let guard = SHARED_SERVER
        .lock()
        .expect("shared server mutex poisoned");
    Arc::clone(
        guard
            .as_ref()
            .expect("shared SandboxedTracebox already shut down"),
    )
}

fn start_dedicated_server() -> SandboxedTracebox {
    SandboxedTracebox::start().expect("failed to start dedicated SandboxedTracebox")
}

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
    let text = resp
        .text()
        .unwrap_or_else(|e| panic!("{ctx}: response is not valid UTF-8: {e}"));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}; text={text}"))
}

fn assert_json_ok_r5_clean(resp: &HttpResponse, ctx: &str) -> Value {
    assert_eq!(
        resp.status,
        200,
        "{ctx}: expected HTTP 200, got {} (body={})",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let text = assert_resp_text_r5_clean(resp, ctx);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}; text={text}"))
}

#[allow(dead_code)]
fn assert_json_status_in(resp: &HttpResponse, allowed: &[u16], ctx: &str) -> Value {
    assert!(
        allowed.contains(&resp.status),
        "{ctx}: expected status in {allowed:?}, got {} (body={})",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let text = resp
        .text()
        .unwrap_or_else(|e| panic!("{ctx}: response is not valid UTF-8: {e}"));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}; text={text}"))
}

fn assert_json_status_in_r5_clean(resp: &HttpResponse, allowed: &[u16], ctx: &str) -> Value {
    assert!(
        allowed.contains(&resp.status),
        "{ctx}: expected status in {allowed:?}, got {} (body={})",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let text = assert_resp_text_r5_clean(resp, ctx);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON body: {e}; text={text}"))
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

fn active_provider_count(etw: &Value) -> usize {
    match etw.get("providers_active") {
        Some(Value::Array(arr)) => arr.len(),
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as usize,
        _ => 0,
    }
}

fn extract_asset_paths(html: &str, ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while let Some(rel) = html[idx..].find("/assets/") {
        let start = idx + rel;
        let rest = &html[start..];
        let end_rel = rest
            .find(['"', '\'', ' ', '>', ')'])
            .unwrap_or(rest.len());
        let candidate = &rest[..end_rel];
        if candidate.ends_with(ext) && !out.iter().any(|p| p == candidate) {
            out.push(candidate.to_string());
        }
        idx = start + 8;
    }
    out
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
                if EXTENDED_SPECS.iter().any(|spec| kl == *spec || kl.starts_with(&format!("{spec}_"))) {
                    if let Some(b) = v.as_bool() {
                        assert!(!b, "default build must not enable FoxIO 1.1 extended spec at {child_path}");
                    }
                    if v.is_object() {
                        let sub_active = v.get("active").and_then(Value::as_bool).unwrap_or(false)
                            || v.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                        assert!(!sub_active, "default build must not activate FoxIO 1.1 extended spec at {child_path}");
                    }
                }
                if (kl.contains("active_spec") || kl.contains("ja4_mode") || kl.contains("enabled_specs"))
                    && v.is_string()
                {
                    let sv = v.as_str().unwrap_or("").to_ascii_lowercase();
                    for spec in EXTENDED_SPECS {
                        assert!(
                            !sv.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| tok == spec),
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

fn normalized_edr_status(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "yes" {
        Some("Yes")
    } else if lower.contains("enablingtelemetry") || lower.contains("enabling_telemetry") || lower.contains("via enabling") {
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
        &["categories", "subcategories", "sub_categories", "matrix", "items", "entries"],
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

fn contains_finite_non_neg_number(val: &Value) -> bool {
    match val {
        Value::Number(n) => n.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0),
        Value::Object(map) => map.values().any(contains_finite_non_neg_number),
        Value::Array(arr) => arr.iter().any(contains_finite_non_neg_number),
        _ => false,
    }
}

fn has_numeric_key_matching(val: &Value, needles: &[&str]) -> bool {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if needles.iter().any(|n| kl.contains(n)) && contains_finite_non_neg_number(v) {
                    return true;
                }
                if has_numeric_key_matching(v, needles) {
                    return true;
                }
            }
            false
        }
        Value::Array(arr) => arr.iter().any(|v| has_numeric_key_matching(v, needles)),
        _ => false,
    }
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
    assert!(
        json["analytics"].is_object(),
        "{ctx}: LiveNetworkResponse.analytics must be an object"
    );
    assert_json_fields(
        &json["analytics"],
        &["by_country", "by_provider", "throughput_history"],
    )
    .unwrap_or_else(|e| panic!("{ctx}: LiveNetworkResponse.analytics missing fields: {e}"));
}

struct PreseededSandbox {
    _sandbox: TempDir,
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
    let base = sandbox.path();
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

    seed_fn(base);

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
// F02 â€” W1-01 Native Win32 WFP Firewall (`wfp` + `blocker`)
// ============================================================================

#[test]
fn t1_f02_01_wfp_status_returns_valid_schema_and_non_elevated_posture() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f02_01");
    assert_json_fields(
        &json,
        &["backend", "session_active", "is_admin", "active_filter_count"],
    )
    .expect("wfp/status missing required schema fields");
    let active_filters = json["active_filter_count"]
        .as_u64()
        .expect("wfp/status.active_filter_count must be u64");
    assert_eq!(active_filters, 0, "read-only sandbox should have 0 active WFP filters");
    let is_admin = json["is_admin"].as_bool().expect("wfp/status.is_admin must be bool");
    let session_active = json["session_active"]
        .as_bool()
        .expect("wfp/status.session_active must be bool");
    if !is_admin {
        assert!(
            !session_active,
            "non-elevated WFP posture should degrade gracefully without active kernel session"
        );
    }
}

#[test]
fn t1_f02_02_wfp_status_exposes_latency_and_backend_fields() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f02_02");
    let avg_ms = find_num_by_keys(&json, &["avg_enforcement_ms"])
        .expect("wfp/status must expose avg_enforcement_ms");
    assert!(avg_ms.is_finite() && avg_ms >= 0.0, "avg_enforcement_ms must be finite >= 0");
    if let Some(last_ms) = json.get("last_enforcement_ms").and_then(Value::as_f64) {
        assert!(last_ms.is_finite() && last_ms >= 0.0, "last_enforcement_ms must be finite >= 0");
    }
    let backend = json["backend"]
        .as_str()
        .expect("wfp/status must expose string 'backend'");
    assert!(!backend.trim().is_empty(), "wfp backend must be non-empty");
    assert!(
        !backend.to_ascii_lowercase().contains("powershell"),
        "Wave 1 WFP backend must replace PowerShell, got '{backend}'"
    );
}

#[test]
fn t1_f02_03_firewall_rule_preview_by_ip_and_port_is_non_destructive() {
    let srv = start_dedicated_server();
    let body = json!({
        "ip": "198.51.100.42",
        "remote_port": 443,
        "protocol": "TCP",
        "action": "preview"
    });
    let post_resp = srv
        .client()
        .post_json("/api/tracebox/live/network/firewall-rule", &body)
        .expect("POST firewall-rule preview");
    let post_json = assert_json_ok_r5_clean(&post_resp, "t1_f02_03 post");
    assert_json_fields(&post_json, &["status", "applied", "action"])
        .expect("firewall-rule preview missing contract fields");
    assert_eq!(
        post_json["applied"].as_bool(),
        Some(false),
        "preview action must report applied == false and not apply live WFP filter"
    );

    let status_resp = srv.client().get("/api/tracebox/v2/wfp/status").expect("GET wfp/status");
    let status_json = assert_json_ok_r5_clean(&status_resp, "t1_f02_03 wfp/status");
    assert_eq!(
        status_json.get("active_filter_count").and_then(Value::as_u64),
        Some(0),
        "preview must leave active_filter_count == 0"
    );
}

#[test]
fn t1_f02_04_firewall_rule_preview_by_app_path_validates_target() {
    let srv = start_dedicated_server();
    let app_path = r"C:\ProgramData\TraceboxE2E\e2e_dummy_client.exe";
    let body = json!({
        "app_path": app_path,
        "protocol": "TCP",
        "action": "preview"
    });
    let post_resp = srv
        .client()
        .post_json("/api/tracebox/live/network/firewall-rule", &body)
        .expect("POST firewall-rule app_path preview");
    let post_json = assert_json_ok_r5_clean(&post_resp, "t1_f02_04 post");
    assert_json_fields(&post_json, &["status", "applied", "action"])
        .expect("firewall-rule preview missing contract fields");
    assert_eq!(
        post_json["applied"].as_bool(),
        Some(false),
        "app_path preview must report applied == false and not mutate live WFP"
    );

    let status_resp = srv.client().get("/api/tracebox/v2/wfp/status").expect("GET wfp/status");
    let status_json = assert_json_ok_r5_clean(&status_resp, "t1_f02_04 wfp/status");
    assert_eq!(status_json.get("active_filter_count").and_then(Value::as_u64), Some(0));
}

#[test]
fn t1_f02_05_wfp_network_overview_and_audit_chain_remain_consistent() {
    let srv = shared_server();
    let net_resp = srv
        .client()
        .get("/api/tracebox/live/network?limit=50")
        .expect("GET live/network");
    let net_json = assert_json_ok(&net_resp, "t1_f02_05 network");
    assert_live_network_schema(&net_json, "t1_f02_05 network");

    let audit_resp = srv
        .client()
        .get("/api/tracebox/audit/verify")
        .expect("GET audit/verify");
    let audit_json = assert_json_ok_r5_clean(&audit_resp, "t1_f02_05 audit");
    assert_eq!(audit_json.get("valid").and_then(Value::as_bool), Some(true));
}

// ============================================================================
// F03 â€” W1-02 WFP Live Drop Telemetry (`FwpmNetEventSubscribe4`)
// ============================================================================

#[test]
fn t1_f03_01_wfp_status_exposes_drop_telemetry_fields() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f03_01");
    assert_json_fields(
        &json,
        &[
            "active_filter_count",
            "total_drops_observed",
            "tracebox_drops_observed",
            "recent_drops",
        ],
    )
    .expect("wfp/status missing drop telemetry fields");
    assert!(json["recent_drops"].is_array(), "recent_drops must be an array");
    let total_drops = json["total_drops_observed"].as_u64().expect("total_drops_observed u64");
    let tb_drops = json["tracebox_drops_observed"]
        .as_u64()
        .expect("tracebox_drops_observed u64");
    assert!(tb_drops <= total_drops, "tracebox drops cannot exceed total drops");
}

#[test]
fn t1_f03_02_live_detections_wfp_category_query_returns_valid_list() {
    let srv = shared_server();
    let resp = srv
        .client()
        .get("/api/tracebox/live/detections?category=wfp&limit=50")
        .expect("GET live/detections?category=wfp");
    let json = assert_json_ok(&resp, "t1_f03_02");
    let dets = json["detections"].as_array().expect("detections must be array");
    let count = json["count"].as_u64().expect("count must be u64") as usize;
    assert_eq!(dets.len(), count);
}

#[test]
fn t1_f03_03_live_overview_metrics_include_system_and_sensor_posture() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/live/overview").expect("GET live/overview");
    let json = assert_json_ok(&resp, "t1_f03_03");
    assert_json_fields(&json, &["host", "metrics", "kernel_posture", "frontier_status"])
        .expect("overview missing core fields");
    let total_procs = json["metrics"]["total_processes"]
        .as_u64()
        .expect("overview.metrics.total_processes must be u64");
    assert!(total_procs > 0, "live overview must observe >0 host processes");
}

#[test]
fn t1_f03_04_ws_live_accepts_rfc6455_connection_and_emits_envelopes() {
    let srv = start_dedicated_server();
    let mut ws = WsClient::connect(srv.ws_url(), Duration::from_secs(10))
        .expect("WsClient::connect to /ws/live must succeed");

    let refresh_resp = srv
        .client()
        .post_json("/api/desktop/restart-engine", &json!({}))
        .expect("POST /api/desktop/restart-engine");
    let refresh_json = assert_json_ok_r5_clean(&refresh_resp, "t1_f03_04 restart-engine");
    assert_eq!(refresh_json["runtime"].as_str(), Some("pure-rust"));

    let started = Instant::now();
    let mut saw_metrics_tick = false;
    for _ in 0..256 {
        let env = ws
            .read_json_envelope()
            .expect("WsClient must receive a valid WsEnvelope");
        assert!(!env.msg_type.trim().is_empty(), "WsEnvelope.msg_type must be non-empty");
        assert!(env.payload.is_object(), "WsEnvelope.payload must be a JSON object");
        if env.msg_type == "metrics_tick" {
            let encoded = serde_json::to_string(&env).expect("serialize WsEnvelope");
            assert_no_r5_leaks(&encoded).expect("WsEnvelope metrics_tick must contain zero R5 leaks");
            saw_metrics_tick = true;
            break;
        }
        if started.elapsed() >= Duration::from_secs(6) {
            break;
        }
    }
    assert!(saw_metrics_tick, "expected metrics_tick envelope from /ws/live");
    ws.close().expect("WsClient close should succeed");
}

#[test]
fn t1_f03_05_wfp_drop_telemetry_is_monotonic_across_polls() {
    let srv = shared_server();
    let p1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET wfp/status #1"),
        "t1_f03_05 #1",
    );
    thread::sleep(Duration::from_millis(100));
    let p2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET wfp/status #2"),
        "t1_f03_05 #2",
    );
    let f1 = p1["active_filter_count"]
        .as_u64()
        .expect("wfp/status #1 missing active_filter_count");
    let f2 = p2["active_filter_count"]
        .as_u64()
        .expect("wfp/status #2 missing active_filter_count");
    assert_eq!(f1, f2);
    let d1 = p1["total_drops_observed"]
        .as_u64()
        .expect("wfp/status #1 missing total_drops_observed");
    let d2 = p2["total_drops_observed"]
        .as_u64()
        .expect("wfp/status #2 missing total_drops_observed");
    assert!(d2 >= d1, "total_drops_observed regressed: {d1} -> {d2}");
}

// ============================================================================
// F04 â€” W1-03 Unified Native Rust ETW Spine (`etw.rs`)
// ============================================================================

#[test]
fn t1_f04_01_etw_status_reports_13_configured_providers() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f04_01");
    assert_eq!(
        json.get("providers_configured").and_then(Value::as_u64),
        Some(13),
        "ETW spine must configure all 13 Wave 1 providers"
    );
}

#[test]
fn t1_f04_02_etw_status_contains_core_spine_contract_fields() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f04_02");
    assert_json_fields(
        &json,
        &[
            "active",
            "elevation_required",
            "providers_active",
            "events_total",
            "events_dropped",
            "stack_walk_enabled",
        ],
    )
    .expect("etw/status missing contract fields");
    assert!(json["active"].is_boolean());
    assert!(json["elevation_required"].is_boolean());
    assert!(json["stack_walk_enabled"].is_boolean());
    assert!(json["events_total"].is_u64());
    assert!(json["events_dropped"].is_u64());
}

#[test]
fn t1_f04_03_etw_non_elevated_fallback_invariant_holds() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f04_03");
    let active = json["active"].as_bool().expect("active bool");
    let elev_req = json["elevation_required"].as_bool().expect("elevation_required bool");
    let prov_cnt = active_provider_count(&json);
    if active {
        assert!(prov_cnt > 0, "active ETW spine must have >0 active providers");
    } else {
        assert!(elev_req, "inactive ETW spine must report elevation_required=true");
        assert_eq!(prov_cnt, 0, "inactive ETW spine should have 0 active providers");
    }
    let total = json["events_total"].as_u64().expect("events_total u64");
    let dropped = json["events_dropped"].as_u64().expect("events_dropped u64");
    assert!(dropped <= total, "events_dropped ({dropped}) cannot exceed events_total ({total})");
}

#[test]
fn t1_f04_04_etw_eventlogs_endpoint_coexists_with_spine_status() {
    let srv = shared_server();
    let etw_resp = srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status");
    let etw_json = assert_json_ok_r5_clean(&etw_resp, "t1_f04_04 etw");
    assert_eq!(etw_json["providers_configured"].as_u64(), Some(13));
    assert!(etw_json["active"].is_boolean());

    let ev_resp = srv
        .client()
        .get("/api/tracebox/live/eventlogs?source=all&limit=20")
        .expect("GET live/eventlogs");
    let ev_json = assert_json_ok(&ev_resp, "t1_f04_04 eventlogs");
    let events = ev_json["events"].as_array().expect("events must be array");
    let count = ev_json["count"].as_u64().expect("count u64") as usize;
    assert!(events.len() <= 20, "eventlogs limit=20 violated");
    assert_eq!(events.len(), count);
}

#[test]
fn t1_f04_05_etw_events_total_is_monotonic_across_engine_refresh() {
    let srv = start_dedicated_server();
    let t0 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET etw/status t0"),
        "t1_f04_05 t0",
    );
    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t1_f04_05 refresh",
    );
    let t1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET etw/status t1"),
        "t1_f04_05 t1",
    );
    let e0 = t0["events_total"].as_u64().expect("t0.events_total u64");
    let e1 = t1["events_total"].as_u64().expect("t1.events_total u64");
    assert!(e1 >= e0, "events_total regressed: {e0} -> {e1}");
    assert_eq!(t1["providers_configured"].as_u64(), Some(13));
}

// ============================================================================
// F05 â€” W1-04 Trusted-Owner Process Integrity Gate (`process_integrity.rs`)
// ============================================================================

#[test]
fn t1_f05_01_integrity_processes_returns_json_array() {
    let srv = shared_server();
    let resp = srv
        .client()
        .get("/api/tracebox/v2/integrity/processes")
        .expect("GET v2/integrity/processes");
    let json = assert_json_ok_r5_clean(&resp, "t1_f05_01");
    assert!(json.is_array(), "integrity/processes must return a JSON array");
}

#[test]
fn t1_f05_02_integrity_verdicts_have_valid_pid_and_verdict_shape() {
    let srv = start_dedicated_server();
    let refresh = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t1_f05_02 refresh",
    );
    assert_eq!(refresh["runtime"].as_str(), Some("pure-rust"));
    let resp = srv
        .client()
        .get("/api/tracebox/v2/integrity/processes")
        .expect("GET v2/integrity/processes");
    let json = assert_json_ok_r5_clean(&resp, "t1_f05_02");
    let arr = json.as_array().expect("integrity/processes must be array");
    assert!(
        !arr.is_empty(),
        "integrity/processes must return non-empty verdicts after POST /api/desktop/restart-engine"
    );
    for item in arr {
        assert!(
            item.get("pid").and_then(Value::as_u64).unwrap_or(0) > 0,
            "integrity verdict must have pid > 0: {item}"
        );
        assert!(
            item.get("trusted").is_some_and(Value::is_boolean),
            "integrity verdict must have boolean 'trusted': {item}"
        );
        assert!(
            item.get("process_name").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                || item.get("exe_path").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
                || item.get("failure_reasons").is_some_and(Value::is_array),
            "integrity verdict must include process/verdict detail fields: {item}"
        );
    }
}

#[test]
fn t1_f05_03_live_processes_supports_limit_and_unsigned_filter() {
    let srv = shared_server();
    let limited = assert_json_ok(
        &srv.client().get("/api/tracebox/live/processes?limit=15").expect("GET processes?limit=15"),
        "t1_f05_03 limited",
    );
    let procs = limited["processes"].as_array().expect("processes array");
    assert!(procs.len() <= 15);
    assert!(limited["total"].is_u64());

    let unsigned = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/processes?unsigned_only=true&limit=10")
            .expect("GET processes?unsigned_only=true"),
        "t1_f05_03 unsigned",
    );
    let uprocs = unsigned["processes"].as_array().expect("unsigned processes array");
    assert!(uprocs.len() <= 10);
    for p in uprocs {
        let sig = p["signature_status"].as_str().unwrap_or("");
        assert!(
            sig.eq_ignore_ascii_case("UNSIGNED"),
            "unsigned_only=true returned non-UNSIGNED entry: {sig}"
        );
    }
}

#[test]
fn t1_f05_04_live_processes_search_finds_running_tracebox() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/processes?search=tracebox&limit=10")
            .expect("GET processes?search=tracebox"),
        "t1_f05_04",
    );
    let procs = json["processes"].as_array().expect("processes array");
    assert!(
        procs.iter().any(|p| {
            let name = p["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let exe = p["exe"].as_str().unwrap_or("").to_ascii_lowercase();
            name.contains("tracebox") || exe.contains("tracebox")
        }),
        "search=tracebox must find the running tracebox process"
    );
}

#[test]
fn t1_f05_05_credential_guard_integrates_with_integrity_gate() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v6/credential-guard").expect("GET v6/credential-guard"),
        "t1_f05_05",
    );
    assert_eq!(json.get("enabled").and_then(Value::as_bool), Some(true));
    assert!(json.get("vaults").is_some_and(Value::is_array));
}

// ============================================================================
// F06 â€” W1-05 2026 Vault Expansion (`credential_guard.rs`)
// ============================================================================

#[test]
fn t1_f06_01_credential_guard_returns_vault_inventory() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v6/credential-guard").expect("GET v6/credential-guard"),
        "t1_f06_01",
    );
    assert_json_fields(
        &json,
        &["enabled", "auto_suspend_unauthorized", "discovered_vaults", "vaults"],
    )
    .expect("credential-guard missing inventory fields");
    assert_eq!(json["enabled"].as_bool(), Some(true));
    assert!(json["vaults"].is_array());
}

#[test]
fn t1_f06_02_credential_guard_sweeps_synthetic_sandbox_vault_paths() {
    let srv = start_preseeded_server(|base| {
        let npmrc = base.join("userprofile").join(".npmrc");
        fs::write(&npmrc, "registry=https://registry.npmjs.org/\n")
            .expect("write synthetic .npmrc");
        let profile2 = base
            .join("localappdata")
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Profile 2");
        fs::create_dir_all(&profile2).expect("create synthetic Profile 2");
        fs::write(profile2.join("Login Data"), minimal_sqlite_header_bytes())
            .expect("write synthetic Login Data");
    });

    let json = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v6/credential-guard")
            .expect("GET v6/credential-guard"),
        "t1_f06_02 guard",
    );
    assert_json_fields(&json, &["enabled", "discovered_vaults", "vaults"])
        .expect("credential-guard missing discovery fields");
    let discovered = json["discovered_vaults"]
        .as_u64()
        .expect("discovered_vaults u64");
    assert!(
        discovered >= 2,
        "pre-seeded .npmrc and Profile 2/Login Data must yield discovered_vaults >= 2, got {discovered}"
    );

    let vaults = json["vaults"].as_array().expect("vaults array");
    assert!(!vaults.is_empty(), "vault inventory should be non-empty");

    let has_npmrc_exists = vaults.iter().any(|v| {
        let id = v["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let name = v["name"].as_str().unwrap_or("").to_ascii_lowercase();
        let path = v["path"].as_str().unwrap_or("").to_ascii_lowercase();
        (id.contains("npmrc") || name.contains("npmrc") || path.contains(".npmrc"))
            && v["exists"].as_bool() == Some(true)
    });
    assert!(has_npmrc_exists, "vaults must discover pre-seeded .npmrc with exists == true");

    let has_profile2_exists = vaults.iter().any(|v| {
        let id = v["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let name = v["name"].as_str().unwrap_or("").to_ascii_lowercase();
        let path = v["path"].as_str().unwrap_or("").to_ascii_lowercase();
        (id.contains("profile_2") || name.contains("profile 2") || path.contains("profile 2"))
            && v["exists"].as_bool() == Some(true)
    });
    assert!(
        has_profile2_exists,
        "vaults must discover pre-seeded Chrome Profile 2 Login Data with exists == true"
    );

    // Verify 2026 Vault Expansion categories are present in the inventory
    let has_dpapi_credman = vaults.iter().any(|v| {
        let cat = v["category"].as_str().unwrap_or("").to_ascii_lowercase();
        cat == "dpapi" || cat == "credman"
    });
    assert!(has_dpapi_credman, "2026 vault inventory must include DPAPI/CredMan categories");

    let has_dev_ai = vaults.iter().any(|v| {
        let cat = v["category"].as_str().unwrap_or("").to_ascii_lowercase();
        let id = v["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let path = v["path"].as_str().unwrap_or("").to_ascii_lowercase();
        cat == "dev_ai"
            && (id.contains("claude")
                || id.contains("cursor")
                || id.contains("gemini")
                || id.contains("codex")
                || path.contains("state.vscdb")
                || path.contains(".git-credentials")
                || path.contains("hosts.yml"))
    });
    assert!(has_dev_ai, "2026 vault inventory must include Dev/AI tool vaults");

    let has_wallet_crypto = vaults
        .iter()
        .any(|v| v["category"].as_str().unwrap_or("").eq_ignore_ascii_case("crypto"));
    assert!(has_wallet_crypto, "2026 vault inventory must include wallet/crypto vaults");
}

#[test]
fn t1_f06_03_credential_guard_is_metadata_only_never_exposing_secret_contents() {
    const CANARY_SECRET: &str = "TRACEBOX_E2E_CANARY_SECRET_NEVER_EXPOSED";
    let srv = start_preseeded_server(|base| {
        let up = base.join("userprofile");
        fs::write(
            up.join(".npmrc"),
            format!("//example.com/:_authToken={CANARY_SECRET}\n"),
        )
        .expect("write synthetic .npmrc");
        fs::write(
            up.join(".git-credentials"),
            format!("https://user:{CANARY_SECRET}@example.com\n"),
        )
        .expect("write synthetic .git-credentials");
    });

    let resp = srv
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("GET v6/credential-guard");
    let body_text = assert_resp_text_r5_clean(&resp, "t1_f06_03");
    assert_eq!(resp.status, 200);
    let json: Value = serde_json::from_str(&body_text).expect("valid credential-guard JSON");
    let discovered = json["discovered_vaults"]
        .as_u64()
        .expect("discovered_vaults u64");
    assert!(
        discovered >= 2,
        "pre-seeded .npmrc and .git-credentials must both be discovered (discovered_vaults >= 2), got {discovered}"
    );
    let vaults = json["vaults"].as_array().expect("vaults array");
    for needle in [".npmrc", ".git-credentials"] {
        assert!(
            vaults.iter().any(|v| {
                v["path"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(needle)
                    && v["exists"].as_bool() == Some(true)
            }),
            "pre-seeded '{needle}' must be present with exists == true"
        );
    }
    assert!(
        !body_text.contains(CANARY_SECRET),
        "credential-guard must stay metadata-only and never expose vault file contents"
    );
}

#[test]
fn t1_f06_04_credential_guard_config_update_persists_and_writes_audit() {
    let srv = start_dedicated_server();
    let upd = json!({
        "enabled": true,
        "auto_suspend_unauthorized": false
    });
    let post_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v6/credential-guard/config", &upd)
            .expect("POST credential-guard/config"),
        "t1_f06_04 post",
    );
    assert_eq!(post_json["auto_suspend_unauthorized"].as_bool(), Some(false));

    let get_json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v6/credential-guard").expect("GET credential-guard"),
        "t1_f06_04 get",
    );
    assert_eq!(get_json["auto_suspend_unauthorized"].as_bool(), Some(false));

    let audit_json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/entries?limit=10").expect("GET audit/entries"),
        "t1_f06_04 audit",
    );
    let entries = audit_json["entries"].as_array().expect("audit entries array");
    assert!(
        entries.iter().any(|e| {
            serde_json::to_string(e)
                .unwrap_or_default()
                .contains("credential_guard_config")
        }),
        "audit chain must record credential_guard_config update"
    );
}

#[test]
fn t1_f06_05_credential_guard_and_security_sacl_coexist() {
    let srv = shared_server();
    let cg = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v6/credential-guard").expect("GET credential-guard"),
        "t1_f06_05 cg",
    );
    assert_eq!(cg["enabled"].as_bool(), Some(true));
    assert!(cg["vaults"].is_array());
    let sacl = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/security-sacl?limit=20&exclude_self_pid=true")
            .expect("GET security-sacl"),
        "t1_f06_05 sacl",
    );
    assert!(sacl["events"].is_array());
    assert!(sacl["count"].is_u64());
}

// ============================================================================
// F07 â€” W1-06 Unlinked `Profile 99` Zero-Trust Honey Vault
// ============================================================================

#[test]
fn t1_f07_01_profile99_status_endpoint_returns_valid_state() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/deception/profile99/status")
            .expect("GET profile99/status"),
        "t1_f07_01",
    );
    assert!(json.get("armed").is_some_and(Value::is_boolean));
}

#[test]
fn t1_f07_02_profile99_arm_in_sandbox_custom_dir_leaves_local_state_untouched() {
    let srv = start_dedicated_server();
    let custom_dir = srv.sandbox_dir().join("p99_chrome");
    fs::create_dir_all(&custom_dir).expect("create sandbox p99_chrome");

    let arm_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t1_f07_02",
    );
    assert_eq!(arm_json["armed"].as_bool(), Some(true));
    assert_eq!(arm_json["local_state_untouched"].as_bool(), Some(true));
    assert!(custom_dir.join("Profile 99").is_dir(), "Profile 99 dir must exist");
    assert!(
        !custom_dir.join("Local State").exists(),
        "arming Profile 99 must NEVER create Local State"
    );
}

#[test]
fn t1_f07_03_profile99_arm_creates_schema_valid_honey_files_and_updates_status() {
    let srv = start_dedicated_server();
    let custom_dir = srv.sandbox_dir().join("p99_files");
    fs::create_dir_all(&custom_dir).expect("create sandbox p99_files");

    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t1_f07_03 arm",
    );

    let p99_dir = custom_dir.join("Profile 99");
    let mut found_sqlite = false;
    for candidate in [
        p99_dir.join("Login Data"),
        p99_dir.join("Web Data"),
        p99_dir.join("Network").join("Cookies"),
        p99_dir.join("Cookies"),
    ] {
        if candidate.is_file() {
            let bytes = fs::read(&candidate).expect("read honey file");
            assert!(
                bytes.starts_with(b"SQLite format 3\0"),
                "honey DB '{}' must have valid SQLite header",
                candidate.display()
            );
            found_sqlite = true;
        }
    }
    assert!(found_sqlite, "Profile 99 must materialize schema-valid SQLite honey files");

    let st_json = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/deception/profile99/status")
            .expect("GET profile99/status"),
        "t1_f07_03 status",
    );
    assert_eq!(st_json["armed"].as_bool(), Some(true));
}

#[test]
fn t1_f07_04_profile99_preserves_preexisting_local_state_without_linking() {
    let srv = start_dedicated_server();
    let custom_dir = srv.sandbox_dir().join("p99_existing");
    fs::create_dir_all(&custom_dir).expect("create sandbox p99_existing");
    let local_state_path = custom_dir.join("Local State");
    let original_bytes = br#"{"profile":{"info_cache":{"Default":{"name":"User"}}}}"#.to_vec();
    fs::write(&local_state_path, &original_bytes).expect("write preexisting Local State");

    let arm_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t1_f07_04",
    );
    assert_eq!(arm_json["armed"].as_bool(), Some(true));
    assert_eq!(arm_json["local_state_untouched"].as_bool(), Some(true));
    let after_bytes = fs::read(&local_state_path).expect("read Local State after arm");
    assert_eq!(after_bytes, original_bytes, "Local State must remain byte-for-byte identical");
    assert!(!String::from_utf8_lossy(&after_bytes).contains("Profile 99"));
}

#[test]
fn t1_f07_05_profile99_arm_supports_edge_browser_variant() {
    let srv = start_dedicated_server();
    let custom_dir = srv.sandbox_dir().join("p99_edge");
    fs::create_dir_all(&custom_dir).expect("create sandbox p99_edge");

    let arm_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "edge", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm edge"),
        "t1_f07_05",
    );
    assert_eq!(arm_json["armed"].as_bool(), Some(true));
    assert_eq!(arm_json["local_state_untouched"].as_bool(), Some(true));
    assert!(custom_dir.join("Profile 99").is_dir());
}

// ============================================================================
// F08 â€” W2-01 Pure-Rust QUIC v1/v2 Initial Decryptor (`quic_dpi.rs`)
// ============================================================================

#[test]
fn t1_f08_01_wire_status_endpoint_returns_valid_json() {
    let srv = shared_server();
    let resp = srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status");
    let json = assert_json_ok_r5_clean(&resp, "t1_f08_01");
    assert_non_empty_json_object(&json, 3, "t1_f08_01");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f08_01");
    let backend = find_str_by_keys(&json, &["backend", "capture_backend", "capture_mode", "mode", "engine"])
        .expect("v2/wire/status must expose non-empty capture backend/mode string");
    assert!(!backend.trim().is_empty(), "v2/wire/status backend must be non-empty");
    assert!(
        has_key_matching_with_value(&json, &["quic"]),
        "v2/wire/status must expose QUIC Initial decryption fields"
    );
}

#[test]
fn t1_f08_02_wire_status_exposes_quic_v1_v2_telemetry_counters() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f08_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f08_02");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f08_02");
    assert!(
        has_numeric_key_matching(&json, &["quic"])
            || has_key_matching_with_value(&json, &["quic_v1", "quic_v2", "quic_initial", "quic_decrypted", "quic_packets", "quic"]),
        "v2/wire/status must expose typed QUIC v1/v2 telemetry fields, got: {json}"
    );
}

#[test]
fn t1_f08_03_wire_dpi_v6_endpoint_preserved_with_capture_mode() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f08_03",
    );
    let mode = json["capture_mode"]
        .as_str()
        .expect("v6/wire-dpi must expose string capture_mode");
    assert!(!mode.trim().is_empty(), "capture_mode must be non-empty");
    assert!(json["total_packets"].is_u64(), "v6/wire-dpi must expose total_packets u64");
}

#[test]
fn t1_f08_04_wire_status_and_wire_dpi_agree_on_operational_posture() {
    let srv = shared_server();
    let v2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f08_04 v2",
    );
    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f08_04 v6",
    );
    assert_non_empty_json_object(&v2, 3, "t1_f08_04 v2");
    let v2_mode = find_str_by_keys(&v2, &["backend", "capture_backend", "capture_mode", "mode", "status"])
        .expect("v2/wire/status must expose backend/capture_mode/status");
    assert!(!v2_mode.trim().is_empty());
    let v6_mode = v6["capture_mode"]
        .as_str()
        .expect("v6/wire-dpi must expose string capture_mode");
    assert!(!v6_mode.trim().is_empty());
}

#[test]
fn t1_f08_05_live_network_endpoint_coexists_with_quic_dpi() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/live/network?limit=50").expect("GET live/network"),
        "t1_f08_05",
    );
    assert_live_network_schema(&json, "t1_f08_05");
}

// ============================================================================
// F09 â€” W2-02 PQC `X25519MLKEM768` Multi-Packet Reassembly
// ============================================================================

#[test]
fn t1_f09_01_wire_status_reports_pqc_x25519mlkem768_telemetry() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f09_01",
    );
    assert_non_empty_json_object(&json, 2, "t1_f09_01");
    assert!(
        has_key_matching_with_value(&json, &["pqc", "mlkem", "reassembl"]),
        "v2/wire/status must include typed PQC/MLKEM/reassembly telemetry, got: {json}"
    );
}

#[test]
fn t1_f09_02_wire_status_reassembly_metrics_are_bounded_and_non_negative() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f09_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f09_02");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f09_02");
    assert!(
        has_numeric_key_matching(
            &json,
            &["pqc", "mlkem", "reassembl", "clienthello", "buffer", "packets", "flows"],
        ),
        "v2/wire/status must expose numeric PQC/reassembly/wire metrics, got: {json}"
    );
}

#[test]
fn t1_f09_03_wire_dpi_ja4_fingerprints_have_valid_format() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f09_03",
    );
    assert_json_fields(&json, &["capture_mode", "flows", "ja4_count", "tls_sni_count"])
        .expect("v6/wire-dpi missing required contract fields");
    let flows = json["flows"].as_array().expect("v6/wire-dpi.flows must be an array");
    for flow in flows {
        if let Some(ja4) = flow.get("ja4").and_then(Value::as_str) {
            assert!(
                ja4.is_ascii() && !ja4.trim().is_empty(),
                "recorded JA4 fingerprint must be non-empty printable ASCII: '{ja4}'"
            );
        }
    }
}

#[test]
fn t1_f09_04_wire_pqc_counters_remain_consistent_across_engine_refresh() {
    let srv = start_dedicated_server();
    let s0 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #1"),
        "t1_f09_04 s0",
    );
    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t1_f09_04 refresh",
    );
    let s1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #2"),
        "t1_f09_04 s1",
    );
    let m0 = assert_non_empty_json_object(&s0, 3, "t1_f09_04 s0");
    let m1 = assert_non_empty_json_object(&s1, 3, "t1_f09_04 s1");
    for k in m0.keys() {
        assert!(m1.contains_key(k), "v2/wire/status key '{k}' disappeared across refresh");
    }
    assert!(
        has_numeric_key_matching(&s1, &["pqc", "mlkem", "reassembl", "quic", "packet", "flow"]),
        "v2/wire/status must expose numeric wire/PQC counters across refresh"
    );
    assert_all_numbers_non_negative_and_finite(&s0, "t1_f09_04 s0");
    assert_all_numbers_non_negative_and_finite(&s1, "t1_f09_04 s1");
}

#[test]
fn t1_f09_05_wire_dpi_detections_category_query_succeeds() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/detections?category=wire_dpi&limit=25")
            .expect("GET live/detections?category=wire_dpi"),
        "t1_f09_05",
    );
    let dets = json["detections"].as_array().expect("detections array");
    let count = json["count"].as_u64().expect("count u64") as usize;
    assert_eq!(dets.len(), count);
}

// ============================================================================
// F10 â€” W2-03 `PktMon` ETW Capture Backend (`pktmon.rs`)
// ============================================================================

#[test]
fn t1_f10_01_wire_status_reports_pktmon_or_fallback_backend() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f10_01",
    );
    assert_non_empty_json_object(&json, 2, "t1_f10_01");
    let backend = find_str_by_keys(&json, &["backend", "capture_backend", "capture_mode", "mode"])
        .expect("v2/wire/status must expose non-empty capture backend/mode string");
    assert!(!backend.trim().is_empty(), "capture backend must be non-empty");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("pktmon") || lower.contains("rcvall") || lower.contains("fallback") || lower.contains("backend") || lower.contains("capture"),
        "v2/wire/status must expose capture backend/fallback state, got: {lower}"
    );
}

#[test]
fn t1_f10_02_wire_dpi_capture_mode_is_valid_under_non_elevated_user() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f10_02",
    );
    let mode = json["capture_mode"].as_str().expect("capture_mode string");
    assert!(!mode.trim().is_empty(), "capture_mode must be non-empty");
}

#[test]
fn t1_f10_03_wire_status_packet_counters_are_non_negative() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f10_03",
    );
    assert_non_empty_json_object(&json, 2, "t1_f10_03");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f10_03");
    assert!(
        has_numeric_key_matching(&json, &["packet", "drop", "flow", "byte", "quic", "pqc"]),
        "v2/wire/status must expose numeric packet/drop/flow counters, got: {json}"
    );
}

#[test]
fn t1_f10_04_wire_capture_posture_aligns_with_etw_elevation_state() {
    let srv = shared_server();
    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f10_04 wire",
    );
    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t1_f10_04 etw",
    );
    assert_non_empty_json_object(&wire, 3, "t1_f10_04 wire");
    let backend = find_str_by_keys(&wire, &["backend", "capture_backend", "capture_mode", "mode"])
        .expect("v2/wire/status must expose capture backend/mode string");
    assert!(!backend.trim().is_empty());
    let elev_req = etw["elevation_required"]
        .as_bool()
        .expect("etw.elevation_required must be bool");
    if elev_req {
        assert!(
            find_str_by_keys(&wire, &["error", "panic"]).is_none(),
            "non-elevated wire capture must degrade cleanly without error/panic"
        );
    }
}

#[test]
fn t1_f10_05_mullvad_status_and_wire_capture_coexist_read_only() {
    let srv = shared_server();
    let mullvad = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/status").expect("GET /api/mullvad/status"),
        "t1_f10_05 mullvad",
    );
    let state = mullvad["state"]
        .as_str()
        .expect("mullvad/status must contain string 'state'");
    assert!(!state.trim().is_empty(), "mullvad state must be non-empty");
    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f10_05 wire",
    );
    assert_non_empty_json_object(&wire, 3, "t1_f10_05 wire");
    let backend = find_str_by_keys(&wire, &["backend", "capture_backend", "capture_mode", "mode"])
        .expect("v2/wire/status must expose capture backend/mode");
    assert!(!backend.trim().is_empty());
}

// ============================================================================
// F11 â€” W2-04 JA4-vs-Process Mismatch, LOTS C2, Shadow-DoH & RTT Physics
// ============================================================================

#[test]
fn t1_f11_01_wire_status_exposes_ja4_lots_shadow_doh_and_rtt_telemetry() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f11_01",
    );
    assert_non_empty_json_object(&json, 3, "t1_f11_01");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f11_01");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    for needle in ["ja4", "lots", "doh", "rtt"] {
        assert!(
            lower.contains(needle),
            "v2/wire/status must expose '{needle}' telemetry, got: {lower}"
        );
    }
}

#[test]
fn t1_f11_02_default_build_enforces_bsd3_core_ja4_only_without_foxio_extended() {
    let srv = shared_server();
    let wire_v2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f11_02 v2",
    );
    assert_non_empty_json_object(&wire_v2, 3, "t1_f11_02 v2");
    assert!(
        has_key_matching_with_value(&wire_v2, &["ja4", "capture", "quic", "pqc"]),
        "v2/wire/status must expose non-empty ja4/capture/quic/pqc metadata (must not be '{{}}')"
    );
    let wire_v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f11_02 v6",
    );
    assert_json_fields(&wire_v6, &["capture_mode", "ja4_count"])
        .expect("v6/wire-dpi missing capture_mode/ja4_count");
    check_no_active_foxio_extended(&wire_v2, "v2/wire/status");
    check_no_active_foxio_extended(&wire_v6, "v6/wire-dpi");
}

#[test]
fn t1_f11_03_wire_dpi_exposes_valid_fingerprinting_posture() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t1_f11_03",
    );
    assert_json_fields(
        &json,
        &["capture_mode", "total_packets", "tls_sni_count", "ja4_count", "ja4_threat_hits"],
    )
    .expect("v6/wire-dpi missing fingerprinting posture fields");
}

#[test]
fn t1_f11_04_live_detections_severity_filter_supports_wire_alerts() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/detections?severity=high&limit=25")
            .expect("GET live/detections?severity=high"),
        "t1_f11_04",
    );
    let dets = json["detections"].as_array().expect("detections array");
    let count = json["count"].as_u64().expect("count u64") as usize;
    assert_eq!(dets.len(), count);
    for det in dets {
        let sev = det["severity"].as_str().unwrap_or("");
        assert!(
            sev.eq_ignore_ascii_case("high"),
            "severity=high filter returned '{sev}'"
        );
    }
}

#[test]
fn t1_f11_05_wire_rtt_physics_values_are_finite_and_non_negative() {
    let srv = shared_server();
    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t1_f11_05 wire",
    );
    let net = assert_json_ok(
        &srv.client().get("/api/tracebox/live/network?limit=50").expect("GET live/network"),
        "t1_f11_05 net",
    );
    assert_non_empty_json_object(&wire, 3, "t1_f11_05 wire");
    assert!(
        has_key_matching_with_value(&wire, &["rtt", "latency", "proxy"]),
        "v2/wire/status must expose RTT/proxy physics fields"
    );
    assert!(
        has_numeric_key_matching(&wire, &["rtt", "latency", "packet", "flow", "alert", "anomal"]),
        "v2/wire/status must expose finite non-negative numeric wire/RTT fields"
    );
    assert_all_numbers_non_negative_and_finite(&wire, "t1_f11_05 wire");
    assert_live_network_schema(&net, "t1_f11_05 net");
    assert_all_numbers_non_negative_and_finite(&net, "t1_f11_05 net");
}

// ============================================================================
// F12 â€” W2-05 Anti-Evasion Memory v2 (`memory_yara.rs`)
// ============================================================================

#[test]
fn t1_f12_01_memory_anti_evasion_returns_valid_json_schema() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/memory/anti-evasion")
            .expect("GET v2/memory/anti-evasion"),
        "t1_f12_01",
    );
    assert_non_empty_json_object(&json, 3, "t1_f12_01");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f12_01");
    assert!(
        has_key_matching_with_value(
            &json,
            &["stomping", "cow", "hwbp", "veh", "beacon", "poolparty", "call", "finding", "scan"],
        ),
        "v2/memory/anti-evasion must expose Wave 2 detector schema fields, got: {json}"
    );
}

#[test]
fn t1_f12_02_memory_anti_evasion_exposes_detector_findings_structure() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/memory/anti-evasion")
            .expect("GET v2/memory/anti-evasion"),
        "t1_f12_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f12_02");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f12_02");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    let has_detector_signal = lower.contains("stomping")
        || lower.contains("cow")
        || lower.contains("hwbp")
        || lower.contains("veh")
        || lower.contains("beacon")
        || lower.contains("poolparty")
        || lower.contains("call");
    assert!(
        has_detector_signal,
        "v2/memory/anti-evasion must expose Wave 2 anti-evasion detector structure, got: {lower}"
    );
    assert!(
        has_numeric_key_matching(
            &json,
            &["stomping", "cow", "hwbp", "veh", "beacon", "poolparty", "call", "finding", "scan", "count", "total"],
        ) || find_array_by_keys(&json, &["findings", "detections", "events", "alerts"]).is_some(),
        "v2/memory/anti-evasion must expose typed findings array or counters, got: {json}"
    );
}

#[test]
fn t1_f12_03_v3_memory_overview_returns_scanner_state() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/memory/overview").expect("GET v3/memory/overview"),
        "t1_f12_03",
    );
    assert_json_fields(&json, &["scanned_processes", "findings", "rwx_violations", "reflective_pe_hits"])
        .expect("v3/memory/overview missing expected fields");
    assert!(json["findings"].is_array());
}

#[test]
fn t1_f12_04_v3_memory_scan_self_pid_executes_safely() {
    let srv = start_dedicated_server();
    let self_pid = std::process::id();
    let path = format!("/api/tracebox/v3/memory/scan/{self_pid}");
    let json = assert_json_ok(
        &srv.client().post_json(&path, &json!({})).expect("POST v3/memory/scan/<self>"),
        "t1_f12_04",
    );
    assert_json_fields(
        &json,
        &[
            "pid",
            "process_name",
            "total_regions",
            "suspicious_regions",
            "scan_ms",
        ],
    )
    .expect("MemoryScanResult missing required fields");
    assert_eq!(json["pid"].as_u64(), Some(u64::from(self_pid)));
    assert!(
        !json["process_name"].as_str().unwrap_or("").trim().is_empty(),
        "MemoryScanResult.process_name must be non-empty"
    );
    let total_regions = json["total_regions"]
        .as_u64()
        .expect("MemoryScanResult.total_regions must be u64");
    assert!(total_regions > 0, "scanning self PID must enumerate > 0 memory regions");
    assert!(json["suspicious_regions"].is_array());
    let scan_ms = json["scan_ms"]
        .as_f64()
        .expect("MemoryScanResult.scan_ms must be f64");
    assert!(scan_ms.is_finite() && scan_ms >= 0.0, "scan_ms must be finite >= 0");
}

#[test]
fn t1_f12_05_v3_yarax_status_and_benign_sandbox_file_scan_succeed() {
    let srv = start_dedicated_server();
    let benign_path = srv.sandbox_dir().join("benign_e2e_sample.txt");
    fs::write(&benign_path, "tracebox benign e2e verification artifact\n").expect("write benign file");

    let status_json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/yarax/status").expect("GET v3/yarax/status"),
        "t1_f12_05 status",
    );
    assert_json_fields(
        &status_json,
        &["engine", "rules_loaded", "rule_names", "total_scans", "total_matches"],
    )
    .expect("v3/yarax/status missing required YaraXStatus fields");
    assert!(
        !status_json["engine"].as_str().unwrap_or("").trim().is_empty(),
        "yarax engine must be non-empty"
    );
    assert!(
        status_json["rules_loaded"].as_u64().unwrap_or(0) > 0,
        "yarax must load > 0 rules"
    );
    assert!(status_json["rule_names"].is_array());

    let scan_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v3/yarax/scan",
                &json!({ "target_type": "file", "target": benign_path.to_string_lossy() }),
            )
            .expect("POST v3/yarax/scan"),
        "t1_f12_05 scan",
    );
    assert_json_fields(
        &scan_json,
        &["target", "target_type", "scanned_files", "matches", "scan_ms"],
    )
    .expect("v3/yarax/scan missing required YaraXScanResult fields");
    assert_eq!(scan_json["scanned_files"].as_u64(), Some(1));
    let matches = scan_json["matches"]
        .as_array()
        .expect("v3/yarax/scan.matches must be an array");
    assert!(matches.is_empty(), "benign text file should produce 0 YARA-X matches");
    let scan_ms = scan_json["scan_ms"]
        .as_f64()
        .expect("v3/yarax/scan.scan_ms must be f64");
    assert!(scan_ms.is_finite() && scan_ms >= 0.0);
}

// ============================================================================
// F13 â€” W2-06 Real-Time BYOVD Hunter & WDAC Auditing (`byovd.rs`)
// ============================================================================

#[test]
fn t1_f13_01_byovd_endpoint_returns_driver_and_wdac_hvci_posture() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/byovd").expect("GET v2/byovd"),
        "t1_f13_01",
    );
    assert_non_empty_json_object(&json, 3, "t1_f13_01");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f13_01");
    assert!(
        has_key_matching_with_value(&json, &["driver", "loldriver"])
            && has_key_matching_with_value(&json, &["wdac", "hvci"]),
        "v2/byovd must expose driver/LOLDrivers and WDAC/HVCI posture fields, got: {json}"
    );
}

#[test]
fn t1_f13_02_byovd_reports_loldrivers_index_and_driver_telemetry() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/byovd").expect("GET v2/byovd"),
        "t1_f13_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f13_02");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f13_02");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("driver") || lower.contains("loldriver") || lower.contains("wdac") || lower.contains("hvci"),
        "v2/byovd must include driver/LOLDrivers/WDAC/HVCI posture, got: {lower}"
    );
    assert!(
        has_numeric_key_matching(&json, &["driver", "loldriver", "loaded", "suspicious", "count", "total", "index"]),
        "v2/byovd must expose numeric driver/LOLDrivers telemetry counters, got: {json}"
    );
}

#[test]
fn t1_f13_03_byovd_enforce_wdac_audit_dry_run_is_non_destructive() {
    let srv = start_dedicated_server();
    let out_dir = srv.sandbox_dir().join("wdac_out");
    fs::create_dir_all(&out_dir).expect("create sandbox wdac_out");

    let resp = srv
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
        .expect("POST v2/byovd/enforce-wdac dry_run");
    let json = assert_json_status_in_r5_clean(&resp, &[200, 400, 403], "t1_f13_03");
    assert_non_empty_json_object(&json, 1, "t1_f13_03");
    assert!(
        find_str_by_keys(&json, &["status", "mode", "message", "detail", "error", "policy_path"])
            .is_some_and(|s| !s.trim().is_empty())
            || find_bool_by_keys(&json, &["enforced", "dry_run", "audit_only", "ok"]).is_some(),
        "v2/byovd/enforce-wdac must return explicit posture/status/error fields (must not be '{{}}'), got: {json}"
    );
    assert_ne!(
        json.get("enforced").and_then(Value::as_bool),
        Some(true),
        "dry_run with confirm=false must never enforce live WDAC policy"
    );
}

#[test]
fn t1_f13_04_v3_persistence_and_scan_coexist_with_byovd() {
    let srv = start_dedicated_server();
    let get_json = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/persistence").expect("GET v3/persistence"),
        "t1_f13_04 get",
    );
    assert!(get_json["entries"].is_array());

    let scan_json = assert_json_ok(
        &srv.client()
            .post_json("/api/tracebox/v3/persistence/scan", &json!({}))
            .expect("POST v3/persistence/scan"),
        "t1_f13_04 scan",
    );
    assert!(scan_json["entries"].is_array());
}

#[test]
fn t1_f13_05_byovd_detections_category_query_returns_valid_list() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/detections?category=byovd&limit=25")
            .expect("GET live/detections?category=byovd"),
        "t1_f13_05",
    );
    let dets = json["detections"].as_array().expect("detections array");
    let count = json["count"].as_u64().expect("count u64") as usize;
    assert_eq!(dets.len(), count);
}

// ============================================================================
// F14 â€” W2-07 ClickFix, Crypto-Clipper Rollback, ETW Keylogger & `ConsentStore`
// ============================================================================

#[test]
fn t1_f14_01_surveillance_endpoint_contract_and_subsystems_present() {
    let srv = shared_server();
    let resp = srv
        .client()
        .get("/api/tracebox/v2/surveillance")
        .expect("GET v2/surveillance");
    let json = assert_json_ok_r5_clean(&resp, "t1_f14_01");
    let obj = json.as_object().expect("v2/surveillance must be a JSON object");
    assert!(obj.len() >= 2, "v2/surveillance must have >= 2 top-level keys");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f14_01");

    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("clip") && lower.contains("clickfix") && (lower.contains("keylog") || lower.contains("win32k")) && (lower.contains("consent") || lower.contains("capture")),
        "v2/surveillance must surface clipper, clickfix, keylogger/win32k, and consent/capture state: {lower}"
    );
}

#[test]
fn t1_f14_02_surveillance_consent_store_posture_read_only_and_typed() {
    let srv = shared_server();
    let p1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #1"),
        "t1_f14_02 #1",
    );
    let p2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #2"),
        "t1_f14_02 #2",
    );
    assert_non_empty_json_object(&p1, 2, "t1_f14_02 #1");
    assert_non_empty_json_object(&p2, 2, "t1_f14_02 #2");
    assert!(
        has_key_matching_with_value(&p1, &["consent", "capture", "camera", "mic"]),
        "v2/surveillance must expose ConsentStore/capture posture fields, got: {p1}"
    );
    let rollbacks1 = find_u64_by_keys(
        &p1,
        &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"],
    )
    .expect("v2/surveillance #1 must expose numeric clipper rollback counter");
    let rollbacks2 = find_u64_by_keys(
        &p2,
        &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"],
    )
    .expect("v2/surveillance #2 must expose numeric clipper rollback counter");
    assert_eq!(rollbacks1, rollbacks2, "read-only GETs must not synthesize clipper rollbacks");
}

#[test]
fn t1_f14_03_surveillance_clipper_and_clickfix_metrics_consistent() {
    let srv = shared_server();
    let surv = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance"),
        "t1_f14_03 surv",
    );
    assert_non_empty_json_object(&surv, 2, "t1_f14_03 surv");
    assert_all_numbers_non_negative_and_finite(&surv, "t1_f14_03 surv");
    let has_metric = find_num_by_keys(
        &surv,
        &[
            "rollback_sla_ms",
            "clipper_rollback_ms",
            "last_rollback_ms",
            "max_rollback_ms",
            "clipper_rollbacks",
            "rollback_count",
            "rollbacks",
            "clickfix_detections",
            "clickfix_blocks",
            "clickfix_alerts",
        ],
    )
    .is_some()
        || find_array_by_keys(&surv, &["rollbacks", "rollback_events", "clickfix_events", "events"])
            .is_some();
    assert!(
        has_metric,
        "v2/surveillance must expose typed clipper/clickfix metrics or event arrays, got: {surv}"
    );

    let dets_json = assert_json_ok(
        &srv.client().get("/api/tracebox/live/detections?limit=50").expect("GET live/detections"),
        "t1_f14_03 dets",
    );
    let dets = dets_json["detections"].as_array().expect("detections array");
    for det in dets {
        assert_json_fields(det, &["id", "ts", "severity", "title"])
            .expect("detection item missing core fields");
    }
}

#[test]
fn t1_f14_04_surveillance_win32k_keylogger_graceful_non_elevated_status() {
    let srv = shared_server();
    let surv = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance"),
        "t1_f14_04 surv",
    );
    assert_non_empty_json_object(&surv, 2, "t1_f14_04 surv");
    assert!(
        has_key_matching_with_value(&surv, &["keylog", "win32k"]),
        "v2/surveillance must expose Win32k/keylogger guard posture, got: {surv}"
    );
    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t1_f14_04 etw",
    );
    assert_json_fields(&etw, &["active", "elevation_required", "events_total"])
        .expect("etw/status missing core fields");
    if etw["elevation_required"].as_bool() == Some(true) {
        assert!(
            find_str_by_keys(&surv, &["error", "panic"]).is_none(),
            "non-elevated v2/surveillance must degrade cleanly without errors"
        );
    }
}

#[test]
fn t1_f14_05_surveillance_posture_clean_alongside_live_overview() {
    let srv = shared_server();
    let surv = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance"),
        "t1_f14_05 surv",
    );
    assert_non_empty_json_object(&surv, 2, "t1_f14_05 surv");
    assert_all_numbers_non_negative_and_finite(&surv, "t1_f14_05 surv");
    assert!(
        has_key_matching_with_value(&surv, &["clip", "clickfix", "keylog", "consent", "capture"]),
        "v2/surveillance must expose surveillance guard fields alongside live overview, got: {surv}"
    );
    let ov = assert_json_ok(
        &srv.client().get("/api/tracebox/live/overview").expect("GET live/overview"),
        "t1_f14_05 ov",
    );
    assert_json_fields(&ov, &["host", "metrics", "kernel_posture", "frontier_status"])
        .expect("live/overview missing core fields");
}

// ============================================================================
// F15 â€” W3-01 `<20 MB` Streaming Provenance Engine (`provenance.rs`)
// ============================================================================

#[test]
fn t1_f15_01_provenance_graph_v3_base_and_wave3_fields_present() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/provenance/graph").expect("GET v3/provenance/graph"),
        "t1_f15_01",
    );
    assert_json_fields(
        &json,
        &[
            "nodes",
            "edges",
            "tainted_chains",
            "stats",
            "attack_stories",
            "graph_memory_bytes",
            "folded_motif_count",
            "wl_baseline_size",
            "retention_window_hours",
        ],
    )
    .expect("v3/provenance/graph missing Wave 3 contract fields");
    assert!(json["nodes"].is_array());
    assert!(json["edges"].is_array());
    assert!(json["tainted_chains"].is_array());
    assert!(json["attack_stories"].is_array());
    assert_json_fields(
        &json["stats"],
        &["total_nodes", "total_edges", "tainted_nodes", "multi_hop_chains"],
    )
    .expect("provenance.stats missing core fields");
}

#[test]
fn t1_f15_02_provenance_memory_budget_under_20mb_hard_cap() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/provenance/graph").expect("GET v3/provenance/graph"),
        "t1_f15_02",
    );
    let mem_bytes = json["graph_memory_bytes"]
        .as_u64()
        .expect("graph_memory_bytes u64");
    assert!(
        mem_bytes <= 20 * 1024 * 1024,
        "provenance graph_memory_bytes ({mem_bytes}) exceeded 20 MiB cap"
    );
    let ret_hours = json["retention_window_hours"]
        .as_f64()
        .expect("retention_window_hours number");
    assert!(
        (24.0..=168.0).contains(&ret_hours),
        "retention_window_hours ({ret_hours}) must be within 24h..168h"
    );
    assert!(json["folded_motif_count"].is_u64());
    assert!(json["wl_baseline_size"].is_u64());
}

#[test]
fn t1_f15_03_provenance_nodes_edges_and_stats_referential_coherence() {
    let srv = shared_server();
    let json = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=8")
            .expect("GET v3/provenance/graph?limit_chains=8"),
        "t1_f15_03",
    );
    let nodes = json["nodes"].as_array().expect("nodes array");
    for node in nodes {
        assert!(!node["id"].as_str().unwrap_or("").is_empty());
        assert!(!node["type"].as_str().unwrap_or("").is_empty());
        assert!(!node["label"].as_str().unwrap_or("").is_empty());
        assert!(node["risk_score"].as_f64().is_some_and(f64::is_finite));
        assert!(node["taints"].is_array());
    }
    let edges = json["edges"].as_array().expect("edges array");
    for edge in edges {
        assert!(!edge["source"].as_str().unwrap_or("").is_empty());
        assert!(!edge["target"].as_str().unwrap_or("").is_empty());
        assert!(!edge["relation"].as_str().unwrap_or("").is_empty());
        assert!(edge["rarity_score"].as_f64().is_some_and(f64::is_finite));
    }
    let total_nodes = json["stats"]["total_nodes"].as_u64().expect("total_nodes u64") as usize;
    let tainted_nodes = json["stats"]["tainted_nodes"].as_u64().expect("tainted_nodes u64") as usize;
    assert!(total_nodes >= nodes.len());
    assert!(tainted_nodes <= total_nodes);
}

#[test]
fn t1_f15_04_provenance_limit_chains_query_param_bounded() {
    let srv = shared_server();
    let g2 = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=2")
            .expect("GET provenance?limit_chains=2"),
        "t1_f15_04 g2",
    );
    let c2 = g2["tainted_chains"].as_array().expect("tainted_chains array");
    assert!(c2.len() <= 2);

    let g10 = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=10")
            .expect("GET provenance?limit_chains=10"),
        "t1_f15_04 g10",
    );
    let c10 = g10["tainted_chains"].as_array().expect("tainted_chains array");
    assert!(c10.len() <= 10);
    for ch in c10 {
        assert!(!ch["chain_id"].as_str().unwrap_or("").is_empty());
        assert!(!ch["root_process"].as_str().unwrap_or("").is_empty());
        assert!(ch["hop_count"].as_u64().unwrap_or(0) >= 1);
        assert!(ch["risk_score"].as_f64().is_some_and(f64::is_finite));
        assert!(ch["node_ids"].is_array());
    }
}

#[test]
fn t1_f15_05_provenance_attack_stories_schema_and_topology_coherence() {
    let srv = shared_server();
    let graph = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/provenance/graph").expect("GET v3/provenance/graph"),
        "t1_f15_05 graph",
    );
    let stories = graph["attack_stories"].as_array().expect("attack_stories array");
    for story in stories {
        assert!(story.is_object(), "attack_story entry must be an object");
        let id = find_str_by_keys(story, &["story_id", "id"]).unwrap_or("");
        let title = find_str_by_keys(story, &["title", "summary", "root_process"]).unwrap_or("");
        assert!(!id.is_empty() || !title.is_empty(), "story should carry non-empty identifier/summary");
    }

    let topo = assert_json_ok(
        &srv.client().get("/api/tracebox/live/topology").expect("GET live/topology"),
        "t1_f15_05 topo",
    );
    assert!(topo["nodes"].is_array() && topo["edges"].is_array());
}

// ============================================================================
// F16 â€” W3-02 Always-On Pure-Rust `tract-onnx` / INT8/MLP Inline Classifier
// ============================================================================

#[test]
fn t1_f16_01_ai_status_exposes_inline_classifier_and_mlp_metadata() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t1_f16_01",
    );
    assert_non_empty_json_object(&json, 2, "t1_f16_01");
    assert!(
        find_bool_by_keys(&json, &["enabled", "armed", "active", "inline_enabled", "ready"]).is_some(),
        "v2/ai/status must expose inline classifier boolean enabled/armed flag: {json}"
    );
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        (lower.contains("classifier") || lower.contains("onnx") || lower.contains("int8") || lower.contains("cmdline"))
            && (lower.contains("mlp") || lower.contains("provenance")),
        "v2/ai/status must expose inline classifier and MLP metadata: {lower}"
    );
}

#[test]
fn t1_f16_02_inline_classifier_footprint_and_latency_within_contract() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t1_f16_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f16_02");
    let bytes_opt = find_num_by_keys(&json, &["model_bytes", "weights_bytes", "footprint_bytes"]);
    let mb_opt = find_num_by_keys(&json, &["footprint_mb", "ram_mb", "model_mb"]);
    assert!(
        bytes_opt.is_some() || mb_opt.is_some(),
        "v2/ai/status must expose model footprint metric (model_bytes/footprint_mb): {json}"
    );
    if let Some(bytes) = bytes_opt {
        assert!(
            (0.0..=10.0 * 1024.0 * 1024.0).contains(&bytes),
            "model footprint {bytes} exceeds 10 MB"
        );
    }
    if let Some(mb) = mb_opt {
        assert!((0.0..=10.0).contains(&mb), "model footprint {mb} MB exceeds 10 MB");
    }
    let lat = find_num_by_keys(&json, &["avg_latency_ms", "last_latency_ms", "inference_ms", "latency_ms"])
        .expect("v2/ai/status must expose inline inference latency metric");
    assert!(
        lat.is_finite() && (0.0..50.0).contains(&lat),
        "inference latency {lat} ms out of range"
    );
}

#[test]
fn t1_f16_03_inline_classifier_operates_offline_without_external_keys() {
    let srv = shared_server();
    let ai = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t1_f16_03 ai",
    );
    assert_non_empty_json_object(&ai, 2, "t1_f16_03 ai");
    let has_status = find_bool_by_keys(&ai, &["enabled", "armed", "active", "inline_enabled", "ready", "offline"])
        .is_some()
        || find_str_by_keys(&ai, &["backend", "engine", "mode", "ai_mode"])
            .is_some_and(|s| !s.trim().is_empty());
    assert!(
        has_status,
        "v2/ai/status must expose offline/inline classifier readiness: {ai}"
    );
    let procs = assert_json_ok(
        &srv.client().get("/api/tracebox/live/processes").expect("GET live/processes"),
        "t1_f16_03 procs",
    );
    assert!(procs["processes"].is_array());
}

#[test]
fn t1_f16_04_inline_classifier_clean_initialization_in_fresh_sandbox() {
    let srv = start_dedicated_server();
    let ai = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t1_f16_04",
    );
    assert_non_empty_json_object(&ai, 2, "t1_f16_04");
    assert_all_numbers_non_negative_and_finite(&ai, "t1_f16_04");
    let _count = find_u64_by_keys(
        &ai,
        &[
            "classifications_total",
            "inferences_total",
            "evaluated_total",
            "total_classifications",
            "total_inferences",
            "samples_classified",
        ],
    )
    .expect("v2/ai/status must expose non-negative classification/inference counter");
    if let Some(err) = ai.get("inline_error").and_then(Value::as_str) {
        assert!(err.is_empty(), "unexpected inline classifier init error: {err}");
    }
}

#[test]
fn t1_f16_05_inline_classifier_counters_monotonic_across_polls() {
    let srv = shared_server();
    let a1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status #1"),
        "t1_f16_05 #1",
    );
    thread::sleep(Duration::from_millis(250));
    let a2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status #2"),
        "t1_f16_05 #2",
    );
    let keys = [
        "classifications_total",
        "inferences_total",
        "evaluated_total",
        "total_classifications",
        "total_inferences",
        "samples_classified",
    ];
    let c1 = find_u64_by_keys(&a1, &keys)
        .expect("v2/ai/status #1 missing inline classification counter");
    let c2 = find_u64_by_keys(&a2, &keys)
        .expect("v2/ai/status #2 missing inline classification counter");
    assert!(c2 >= c1, "inline classifier counter regressed: {c1} -> {c2}");
}

// ============================================================================
// F17 â€” W3-03 Local LLM Bridge + 24h SQLite Zero-FP `SIGMERGE` Backtester
// ============================================================================

#[test]
fn t1_f17_01_ai_status_reports_local_llm_bridge_and_sigmerge_state() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t1_f17_01",
    );
    assert_non_empty_json_object(&json, 2, "t1_f17_01");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f17_01");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        (lower.contains("llm") || lower.contains("ollama") || lower.contains("bridge"))
            && (lower.contains("sigmerge") || lower.contains("backtest")),
        "v2/ai/status must expose local LLM bridge and SIGMERGE backtester state: {lower}"
    );
}

#[test]
fn t1_f17_02_sigmerge_backtest_accepts_specific_rule_with_zero_fp() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Synthetic Specific C2 Marker
id: e2e-sigmerge-specific-001
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\nonexistent_e2e_beacon_9999.exe'
    CommandLine|contains: '--e2e-synthetic-c2-marker-xyz'
  condition: selection
level: high
";
    let resp = srv
        .client()
        .post_json("/api/tracebox/v2/ai/backtest", &json!({ "yaml_content": yaml }))
        .expect("POST v2/ai/backtest");
    let json = assert_json_ok_r5_clean(&resp, "t1_f17_02");
    let fp = find_u64_by_keys(&json, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("backtest response must report fp count");
    assert_eq!(fp, 0, "specific nonexistent marker must have 0 FP");
    let passed = find_bool_by_keys(&json, &["zero_fp", "passed", "armed"])
        .expect("backtest response must report boolean zero_fp/passed/armed");
    assert!(passed, "Zero-FP backtest should pass/arm specific rule");
    let ms = find_num_by_keys(&json, &["elapsed_ms", "duration_ms", "backtest_ms"])
        .expect("backtest response must report elapsed_ms/duration_ms");
    assert!(ms.is_finite() && ms >= 0.0);
}

#[test]
fn t1_f17_03_sigmerge_backtest_refuses_to_arm_overbroad_rule_with_fp() {
    let srv = start_dedicated_server();
    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t1_f17_03 refresh",
    );
    let _ = assert_json_ok(
        &srv.client().get("/api/tracebox/live/processes").expect("GET live/processes"),
        "t1_f17_03 procs",
    );
    thread::sleep(Duration::from_millis(200));

    let overbroad_yaml = "\
title: E2E Overbroad Executable Rule
id: e2e-overbroad-001
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '.exe'
    CommandLine|contains: ' '
  condition: selection
level: medium
";
    let resp = srv
        .client()
        .post_json("/api/tracebox/v2/ai/backtest", &json!({ "yaml_content": overbroad_yaml }))
        .expect("POST v2/ai/backtest overbroad");
    let json = assert_json_status_in_r5_clean(&resp, &[200, 400, 422], "t1_f17_03");
    assert_non_empty_json_object(&json, 1, "t1_f17_03");
    if resp.status == 200 {
        let fp = find_u64_by_keys(&json, &["fp", "fp_count", "false_positives", "false_positive_count"])
            .expect("HTTP 200 backtest response must report explicit fp count");
        let armed = find_bool_by_keys(&json, &["armed"])
            .expect("HTTP 200 backtest response must report explicit boolean 'armed'");
        assert!(
            !armed,
            "SIGMERGE must refuse to arm overbroad rule e2e-overbroad-001 (fp={fp})"
        );
        assert!(
            fp > 0,
            "overbroad Image|endswith='.exe' rule must match >= 1 archived benign process (fp > 0)"
        );
    } else {
        let reason = find_str_by_keys(&json, &["detail", "error", "reason", "message"])
            .expect("4xx backtest rejection must include non-empty detail/error/reason");
        assert!(!reason.trim().is_empty(), "rejection reason must be non-empty");
    }

    let sigma = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f17_03 sigma",
    );
    let armed_overbroad = sigma["rules"]
        .as_array()
        .map(|rules| {
            rules.iter().any(|r| {
                r["id"].as_str() == Some("e2e-overbroad-001") && r["enabled"].as_bool() == Some(true)
            })
        })
        .unwrap_or(false);
    assert!(!armed_overbroad, "overbroad rule must not be armed in sigma/status");
}

#[test]
fn t1_f17_04_sigmerge_backtest_reports_refinement_passes_and_timing() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Sigmerge Timing Verification
id: e2e-sigmerge-timing-002
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\nonexistent_e2e_timing_777.exe'
  condition: selection
level: high
";
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/ai/backtest", &json!({ "yaml_content": yaml }))
            .expect("POST v2/ai/backtest"),
        "t1_f17_04",
    );
    assert_non_empty_json_object(&json, 2, "t1_f17_04");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f17_04");
    let passes = find_u64_by_keys(&json, &["refinement_passes", "iterations", "passes", "attempts"])
        .expect("backtest response must report refinement passes/iterations");
    assert!(passes <= 3, "SIGMERGE refinement passes ({passes}) must be <= 3");
    let _fp = find_u64_by_keys(&json, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("backtest response must report fp count");
    let ms = find_num_by_keys(&json, &["elapsed_ms", "duration_ms", "backtest_ms"])
        .expect("backtest response must report elapsed_ms/duration_ms");
    assert!(ms.is_finite() && ms >= 0.0);
}

#[test]
fn t1_f17_05_sigmerge_backtest_preserves_audit_chain_integrity() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Sigmerge Audit Integrity
id: e2e-sigmerge-audit-003
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\nonexistent_e2e_audit_888.exe'
  condition: selection
level: medium
";
    let bt = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/ai/backtest", &json!({ "yaml_content": yaml }))
            .expect("POST v2/ai/backtest"),
        "t1_f17_05 backtest",
    );
    let fp = find_u64_by_keys(&bt, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("backtest must report fp count");
    assert_eq!(fp, 0);
    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t1_f17_05 audit",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));
    assert!(audit["count"].is_u64());
}

// ============================================================================
// F18 â€” W3-04 Mullvad-Excluded Pure-Rust Split-Proxy + Split-DNS + PAC
// ============================================================================

#[test]
fn t1_f18_01_split_proxy_get_status_returns_valid_config_schema() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET /api/mullvad/split-proxy"),
        "t1_f18_01",
    );
    assert!(find_bool_by_keys(&json, &["enabled"]).is_some(), "split-proxy must expose enabled bool");
    assert!(
        find_array_by_keys(&json, &["domains", "bypass_domains"]).is_some(),
        "split-proxy must expose domains array"
    );
}

#[test]
fn t1_f18_02_pac_endpoints_serve_valid_javascript_autoconfig() {
    let srv = shared_server();
    for path in ["/proxy.pac", "/api/mullvad/split-proxy/pac"] {
        let resp = srv.client().get(path).unwrap_or_else(|e| panic!("GET {path}: {e}"));
        assert_eq!(resp.status, 200, "GET {path} must return 200");
        let text = assert_resp_text_r5_clean(&resp, path);
        assert!(
            text.contains("FindProxyForURL"),
            "{path} must define FindProxyForURL: {text}"
        );
        assert!(text.contains("DIRECT"), "{path} must include DIRECT fallback");
        if let Some(ct) = resp.header("content-type") {
            let ctl = ct.to_ascii_lowercase();
            assert!(
                ctl.contains("autoconfig") || ctl.contains("javascript") || ctl.contains("text/plain"),
                "unexpected PAC Content-Type on {path}: {ct}"
            );
        }
    }
}

#[test]
fn t1_f18_03_split_proxy_post_updates_domains_and_dynamic_pac() {
    let srv = start_dedicated_server();
    let cfg = json!({
        "enabled": true,
        "domains": ["streaming.example.com", "*.video.example.org"]
    });
    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/mullvad/split-proxy", &cfg)
            .expect("POST /api/mullvad/split-proxy"),
        "t1_f18_03 post",
    );
    let get_json = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET /api/mullvad/split-proxy"),
        "t1_f18_03 get",
    );
    assert_eq!(find_bool_by_keys(&get_json, &["enabled"]), Some(true));
    let domains = find_array_by_keys(&get_json, &["domains", "bypass_domains"])
        .expect("domains array");
    assert!(domains.iter().any(|d| d.as_str() == Some("streaming.example.com")));

    let pac_resp = srv.client().get("/proxy.pac").expect("GET /proxy.pac");
    assert_eq!(pac_resp.status, 200);
    let pac_text = assert_resp_text_r5_clean(&pac_resp, "t1_f18_03 pac");
    assert!(pac_text.contains("streaming.example.com"));
    assert!(pac_text.contains("video.example.org"));
    assert!(pac_text.contains("PROXY") || pac_text.contains("SOCKS5"));
    assert!(pac_text.contains("127.0.0.1"));
    assert!(pac_text.contains("DIRECT"));
}

#[test]
fn t1_f18_04_split_proxy_socks5_and_http_connect_enforce_ssrf_on_loopback() {
    let srv = start_dedicated_server();
    let post_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({ "enabled": true, "domains": ["example.com"] }),
            )
            .expect("POST /api/mullvad/split-proxy"),
        "t1_f18_04 post",
    );
    let status_json = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET /api/mullvad/split-proxy"),
        "t1_f18_04 get",
    );

    let socks_addr = extract_proxy_addr(
        &status_json,
        &["socks5_port", "socks_port"],
        &["socks5_addr", "socks_addr", "socks5_listen"],
    )
    .or_else(|| {
        extract_proxy_addr(
            &post_json,
            &["socks5_port", "socks_port"],
            &["socks5_addr", "socks_addr", "socks5_listen"],
        )
    })
    .expect("split-proxy must expose loopback socks5 port/addr");

    let http_addr = extract_proxy_addr(
        &status_json,
        &["http_port", "http_connect_port"],
        &["http_addr", "http_listen", "http_connect_addr"],
    )
    .or_else(|| {
        extract_proxy_addr(
            &post_json,
            &["http_port", "http_connect_port"],
            &["http_addr", "http_listen", "http_connect_addr"],
        )
    })
    .expect("split-proxy must expose loopback http CONNECT port/addr");

    let timeout = Duration::from_secs(5);
    let _stream = Socks5Probe::connect_greeting(&socks_addr, timeout)
        .expect("SOCKS5 NO-AUTH greeting on loopback must succeed");
    let rep = Socks5Probe::probe_connect_ipv4(&socks_addr, [169, 254, 169, 254], 80, timeout)
        .expect("SOCKS5 SSRF probe should receive RFC 1928 reply");
    assert_ne!(rep, 0x00, "SOCKS5 must reject metadata SSRF IP 169.254.169.254:80");

    let http_status = HttpConnectProbe::probe_connect(&http_addr, "169.254.169.254:80", timeout)
        .expect("HTTP CONNECT SSRF probe should return HTTP status");
    assert!(
        http_status == 400 || http_status == 403,
        "HTTP CONNECT must reject metadata SSRF with 400/403, got {http_status}"
    );
}

#[test]
fn t1_f18_05_split_proxy_disable_keeps_valid_direct_pac_fallback() {
    let srv = start_dedicated_server();
    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({ "enabled": true, "domains": ["example.com"] }),
            )
            .expect("POST enable split-proxy"),
        "t1_f18_05 enable",
    );
    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/mullvad/split-proxy", &json!({ "enabled": false }))
            .expect("POST disable split-proxy"),
        "t1_f18_05 disable",
    );
    let st = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET split-proxy"),
        "t1_f18_05 status",
    );
    assert_eq!(find_bool_by_keys(&st, &["enabled"]), Some(false));

    let pac = srv.client().get("/proxy.pac").expect("GET /proxy.pac");
    assert_eq!(pac.status, 200);
    let text = assert_resp_text_r5_clean(&pac, "t1_f18_05 pac");
    assert!(text.contains("FindProxyForURL") && text.contains("DIRECT"));
}

// ============================================================================
// F19 â€” W4-01 WESP-Ready `KernelSensorBackend` + Decision-Graph Pre-Filter
// ============================================================================

#[test]
fn t1_f19_01_sensor_status_reports_backend_identity_and_wesp_readiness() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t1_f19_01",
    );
    assert_non_empty_json_object(&json, 2, "t1_f19_01");
    let backend = find_str_by_keys(&json, &["backend", "active_backend", "sensor_backend"])
        .expect("v2/sensor/status must expose non-empty backend string");
    assert!(!backend.trim().is_empty(), "sensor backend must be non-empty");
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("wesp") && (lower.contains("etw") || lower.contains("fallback") || lower.contains("polling")),
        "v2/sensor/status must expose backend identity and WESP readiness: {lower}"
    );
}

#[test]
fn t1_f19_02_sensor_status_reports_decision_graph_prefilter_stats() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t1_f19_02",
    );
    assert_non_empty_json_object(&json, 2, "t1_f19_02");
    assert_all_numbers_non_negative_and_finite(&json, "t1_f19_02");
    let _eval = find_u64_by_keys(&json, &["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"])
        .expect("v2/sensor/status must expose pre-filter evaluated count");
    let _dropped = find_u64_by_keys(&json, &["dropped", "events_dropped", "filtered_out", "prefilter_dropped"])
        .expect("v2/sensor/status must expose pre-filter dropped count");
    let ratio = find_num_by_keys(&json, &["drop_rate", "drop_ratio", "prefilter_drop_rate"])
        .expect("v2/sensor/status must expose pre-filter drop_rate/drop_ratio");
    assert!((0.0..=100.0).contains(&ratio), "prefilter drop ratio {ratio} out of bounds");
}

#[test]
fn t1_f19_03_sensor_backend_aligns_with_etw_elevation_posture() {
    let srv = shared_server();
    let sensor = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t1_f19_03 sensor",
    );
    assert_non_empty_json_object(&sensor, 2, "t1_f19_03 sensor");
    let backend = find_str_by_keys(&sensor, &["backend", "active_backend", "sensor_backend"])
        .expect("v2/sensor/status must expose non-empty backend string");
    assert!(!backend.trim().is_empty());
    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t1_f19_03 etw",
    );
    let elev_req = etw["elevation_required"]
        .as_bool()
        .expect("etw.elevation_required must be bool");
    if elev_req {
        assert!(
            find_str_by_keys(&sensor, &["error", "panic"]).is_none(),
            "non-elevated sensor posture must degrade cleanly without error"
        );
    }
}

#[test]
fn t1_f19_04_sensor_prefilter_counters_satisfy_conservation_and_monotonicity() {
    let srv = shared_server();
    let s1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status #1"),
        "t1_f19_04 s1",
    );
    thread::sleep(Duration::from_millis(250));
    let s2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status #2"),
        "t1_f19_04 s2",
    );
    let eval_keys = ["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"];
    let drop_keys = ["dropped", "events_dropped", "filtered_out", "prefilter_dropped"];
    let eval1 = find_u64_by_keys(&s1, &eval_keys)
        .expect("v2/sensor/status #1 missing evaluated counter");
    let eval2 = find_u64_by_keys(&s2, &eval_keys)
        .expect("v2/sensor/status #2 missing evaluated counter");
    assert!(eval2 >= eval1, "prefilter evaluated count regressed: {eval1} -> {eval2}");
    let dropped2 = find_u64_by_keys(&s2, &drop_keys)
        .expect("v2/sensor/status #2 missing dropped counter");
    assert!(dropped2 <= eval2, "dropped ({dropped2}) cannot exceed evaluated ({eval2})");
}

#[test]
fn t1_f19_05_sensor_status_coheres_with_desktop_supervisor_health() {
    let srv = shared_server();
    let sensor = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t1_f19_05 sensor",
    );
    assert_non_empty_json_object(&sensor, 2, "t1_f19_05 sensor");
    assert_all_numbers_non_negative_and_finite(&sensor, "t1_f19_05 sensor");
    let backend = find_str_by_keys(&sensor, &["backend", "active_backend", "sensor_backend"])
        .expect("v2/sensor/status must expose backend identity");
    assert!(!backend.trim().is_empty());
    let desktop = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET /api/desktop/status"),
        "t1_f19_05 desktop",
    );
    assert_eq!(desktop["runtime"].as_str(), Some("pure-rust"));
    assert_eq!(desktop["engine_supervisor"]["last_health_ok"].as_bool(), Some(true));
}

// ============================================================================
// F20 â€” W4-02 `tracebox bench --atomic` MITRE Self-Scorecard
// ============================================================================

#[test]
fn t1_f20_01_cli_bench_atomic_json_exits_zero_with_valid_scorecard() {
    let sandbox = TempDir::new().expect("create sandbox");
    let out = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run tracebox bench --atomic --json");
    assert!(out.success, "bench --atomic --json failed: stderr={}", out.stderr);
    assert_no_r5_leaks(&out.stdout).expect("R5 leak in bench stdout");
    assert_no_r5_leaks(&out.stderr).expect("R5 leak in bench stderr");

    let json: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("bench --atomic --json did not emit valid JSON: {e}; out={}", out.stdout));
    let det_rate = find_num_by_keys(&json, &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"])
        .expect("bench JSON missing detection rate");
    assert!(det_rate > 0.0 && det_rate <= 100.0, "detection_rate {det_rate} out of range");
    let fp = find_num_by_keys(&json, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
        .expect("bench JSON missing fp / false_positives metric");
    assert_eq!(fp, 0.0, "bench --atomic must produce 0 false positives");
    let mttd = find_num_by_keys(&json, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("bench JSON missing MTTD ms");
    assert!(mttd.is_finite() && (0.0..250.0).contains(&mttd), "MTTD {mttd} ms exceeded 250ms SLA");
    let techs = find_array_by_keys(&json, &["techniques", "simulations", "results", "tests"])
        .expect("bench JSON missing technique results array");
    assert!(!techs.is_empty(), "bench results array must be non-empty");
}

#[test]
fn t1_f20_02_cli_bench_atomic_text_exits_zero_with_mitre_summary() {
    let sandbox = TempDir::new().expect("create sandbox");
    let out = run_cli_in_sandbox(&sandbox, &["bench", "--atomic"])
        .expect("run tracebox bench --atomic");
    assert!(out.success, "bench --atomic failed: stderr={}", out.stderr);
    assert_no_r5_leaks(&out.stdout).expect("R5 leak in bench text stdout");
    assert!(!out.stdout.trim().is_empty(), "bench text output must be non-empty");
    assert!(out.stdout.contains("T1"), "bench text output must reference MITRE technique IDs");
    let lower = out.stdout.to_ascii_lowercase();
    assert!(
        lower.contains("detection") || lower.contains("mttd") || lower.contains("fp"),
        "bench text output must contain scorecard summary terms"
    );
}

#[test]
fn t1_f20_03_http_post_bench_atomic_returns_scorecard_json() {
    let srv = start_dedicated_server();
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/bench/atomic", &json!({}))
            .expect("POST v2/bench/atomic"),
        "t1_f20_03",
    );
    let det_rate = find_num_by_keys(&json, &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"])
        .expect("bench HTTP JSON missing detection rate");
    assert!(det_rate > 0.0 && det_rate <= 100.0);
    let fp = find_num_by_keys(&json, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
        .expect("bench HTTP JSON missing fp / false_positives metric");
    assert_eq!(fp, 0.0);
    let mttd = find_num_by_keys(&json, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("bench HTTP JSON missing MTTD ms");
    assert!(mttd.is_finite() && (0.0..250.0).contains(&mttd), "MTTD {mttd} ms exceeded 250ms SLA");
    let techs = find_array_by_keys(&json, &["techniques", "simulations", "results", "tests"])
        .expect("bench HTTP JSON missing technique array");
    assert!(!techs.is_empty());
}

#[test]
fn t1_f20_04_cli_bench_atomic_repeatable_and_sandbox_isolated() {
    let sandbox = TempDir::new().expect("create sandbox");
    let r1 = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run bench #1");
    let r2 = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run bench #2");
    assert!(r1.success && r2.success);
    assert_no_r5_leaks(&r1.stdout).unwrap();
    assert_no_r5_leaks(&r2.stdout).unwrap();
    let j1: Value = serde_json::from_str(&r1.stdout).expect("parse bench #1 JSON");
    let j2: Value = serde_json::from_str(&r2.stdout).expect("parse bench #2 JSON");
    let t1 = find_array_by_keys(&j1, &["techniques", "simulations", "results", "tests"])
        .expect("bench #1 missing technique results array")
        .len();
    let t2 = find_array_by_keys(&j2, &["techniques", "simulations", "results", "tests"])
        .expect("bench #2 missing technique results array")
        .len();
    assert_eq!(t1, t2);
    assert!(t1 > 0);
}

#[test]
fn t1_f20_05_cli_and_http_bench_atomic_technique_counts_match() {
    let srv = start_dedicated_server();
    let http_json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/bench/atomic", &json!({}))
            .expect("POST v2/bench/atomic"),
        "t1_f20_05 http",
    );

    let sandbox = TempDir::new().expect("create sandbox");
    let cli = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run cli bench --atomic --json");
    assert!(cli.success);
    assert_no_r5_leaks(&cli.stdout).unwrap();
    let cli_json: Value = serde_json::from_str(&cli.stdout).expect("parse CLI bench JSON");

    let http_len = find_array_by_keys(&http_json, &["techniques", "simulations", "results", "tests"])
        .expect("HTTP bench missing technique results array")
        .len();
    let cli_len = find_array_by_keys(&cli_json, &["techniques", "simulations", "results", "tests"])
        .expect("CLI bench missing technique results array")
        .len();
    assert!(http_len > 0 && http_len == cli_len, "HTTP ({http_len}) and CLI ({cli_len}) technique counts must match");
}

// ============================================================================
// F21 â€” W4-03 1-Click Signed Forensic `.zip` + Offline HTML Timeline
// ============================================================================

#[test]
fn t1_f21_01_http_post_forensics_export_returns_verified_signed_zip() {
    let srv = start_dedicated_server();
    let resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST v2/forensics/export");
    assert_eq!(resp.status, 200);
    assert!(resp.body.starts_with(b"PK\x03\x04"), "export body must be a ZIP archive");
    if let Some(ct) = resp.header("content-type") {
        let ctl = ct.to_ascii_lowercase();
        assert!(
            ctl.contains("zip") || ctl.contains("octet-stream"),
            "unexpected forensic zip Content-Type: {ct}"
        );
    }
    let report = verify_forensic_zip(&resp.body)
        .unwrap_or_else(|e| panic!("verify_forensic_zip failed: {e}"));
    assert!(report.manifest_entry_count >= 3);
}

#[test]
fn t1_f21_02_http_post_forensics_export_meta_returns_json_manifest_info() {
    let srv = start_dedicated_server();
    let json = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/forensics/export?format=meta", &json!({}))
            .expect("POST v2/forensics/export?format=meta"),
        "t1_f21_02",
    );
    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("sha256") || lower.contains("signature") || lower.contains("manifest") || lower.contains("entries"),
        "format=meta must return signature/manifest metadata: {lower}"
    );
}

#[test]
fn t1_f21_03_cli_export_forensics_writes_verified_signed_zip() {
    let sandbox = TempDir::new().expect("create sandbox");
    let out_zip: PathBuf = sandbox.path().join("root").join("forensic_export.zip");
    fs::create_dir_all(out_zip.parent().expect("parent")).expect("create root dir");
    let out_str = out_zip.to_string_lossy().into_owned();

    let cli = run_cli_in_sandbox(&sandbox, &["export-forensics", "--out", &out_str])
        .expect("run tracebox export-forensics --out");
    assert!(cli.success, "export-forensics failed: stderr={}", cli.stderr);
    assert_no_r5_leaks(&cli.stdout).expect("R5 leak in export-forensics stdout");
    assert!(out_zip.is_file(), "forensic zip output file must exist");

    let bytes = fs::read(&out_zip).expect("read exported zip");
    let report = verify_forensic_zip(&bytes).expect("CLI forensic zip failed verification");
    assert!(report.manifest_entry_count >= 3);
}

#[test]
fn t1_f21_04_forensic_zip_contains_multi_source_evidence_jsons() {
    let srv = start_dedicated_server();
    let resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST v2/forensics/export");
    assert_eq!(resp.status, 200);
    let report = verify_forensic_zip(&resp.body).expect("verify_forensic_zip");
    assert!(report.entry_names.iter().any(|n| n == "manifest.json"));
    assert!(report.entry_names.iter().any(|n| n == "SIGNATURE.sha256"));
    assert!(report.entry_names.iter().any(|n| n == "timeline.html"));
    assert!(report.entry_names.iter().any(|n| n == "detections.json"));
    let extra_jsons = report
        .entry_names
        .iter()
        .filter(|n| n.ends_with(".json") && *n != "manifest.json" && *n != "detections.json")
        .count();
    assert!(extra_jsons >= 1, "expected >=1 additional evidence JSON besides detections.json");
}

#[test]
fn t1_f21_05_forensic_zip_all_entries_r5_clean_and_html_self_contained() {
    let srv = start_dedicated_server();
    let resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST v2/forensics/export");
    assert_eq!(resp.status, 200);
    let _ = verify_forensic_zip(&resp.body).expect("verify_forensic_zip");

    let mut archive = ZipArchive::new(Cursor::new(&resp.body)).expect("open ZipArchive");
    let mut saw_timeline = false;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).expect("read zip entry");
        let name = entry.name().expect("zip entry name").to_string();
        if name.ends_with(".json") || name.ends_with(".html") {
            let mut text = String::new();
            entry.read_to_string(&mut text).expect("UTF-8 zip text entry");
            assert_no_r5_leaks(&text)
                .unwrap_or_else(|e| panic!("R5 leak in forensic zip entry '{name}': {e}"));
            if name.ends_with("timeline.html") {
                saw_timeline = true;
                assert_no_forbidden_palette_classes(&text)
                    .expect("forbidden palette class in timeline.html");
                let lower = text.to_ascii_lowercase();
                assert!(lower.contains("#0a0b0d") && lower.contains("#111317"));
                assert!(lower.contains("<script"), "timeline.html must contain inline interactivity");
            }
        }
    }
    assert!(saw_timeline, "timeline.html must exist in forensic archive");
}

// ============================================================================
// F22 â€” W4-04 Hayabusa-Compatible Sigma v2 Temporal Correlation Rules
// ============================================================================

#[test]
fn t1_f22_01_sigma_status_loads_core_and_v2_correlation_rules() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f22_01",
    );
    assert_json_fields(
        &json,
        &["rules_loaded", "total_evaluations", "total_hits", "rules", "recent_hits"],
    )
    .expect("sigma/status missing contract fields");
    let rules_loaded = json["rules_loaded"].as_u64().expect("rules_loaded u64") as usize;
    let rules = json["rules"].as_array().expect("rules array");
    assert!(rules_loaded >= 20, "expected >=20 Sigma rules loaded, got {rules_loaded}");
    assert_eq!(rules.len(), rules_loaded);
}

#[test]
fn t1_f22_02_sigma_status_exposes_valid_rule_metadata_and_v2_support() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f22_02",
    );
    let rules = json["rules"].as_array().expect("rules array");
    for rule in rules {
        assert!(!rule["id"].as_str().unwrap_or("").is_empty());
        assert!(!rule["title"].as_str().unwrap_or("").is_empty());
        assert!(!rule["level"].as_str().unwrap_or("").is_empty());
        assert!(rule["enabled"].is_boolean());
        assert!(rule["mitre"].is_array());
        assert!(rule["hits"].is_u64());
    }
    assert!(
        rules.len() > 20,
        "Wave 4 Sigma v2 correlation rules should extend beyond the 20 baseline v1 rules"
    );
}

#[test]
fn t1_f22_03_sigma_add_event_count_correlation_rule_succeeds() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Sigma v2 Event Count Correlation
id: e2e-sigma-v2-count-001
status: experimental
correlation:
  type: event_count
  rules:
    - tracebox-sigma-018
  group-by:
    - ProcessName
  timespan: 60s
  condition:
    gte: 3
  generate: true
level: high
";
    let resp = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
        .expect("POST v3/sigma/rules");
    let post_json = assert_json_status_in_r5_clean(&resp, &[200, 201], "t1_f22_03 post");
    assert_eq!(post_json["rule"]["id"].as_str(), Some("e2e-sigma-v2-count-001"));
    assert_eq!(post_json["rule"]["enabled"].as_bool(), Some(true));

    let status = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f22_03 status",
    );
    assert!(
        status["rules"]
            .as_array()
            .is_some_and(|r| r.iter().any(|item| item["id"].as_str() == Some("e2e-sigma-v2-count-001")))
    );
}

#[test]
fn t1_f22_04_sigma_add_temporal_ordered_correlation_rule_succeeds() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Sigma v2 Temporal Ordered Correlation
id: e2e-sigma-v2-ordered-002
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - tracebox-sigma-018
    - tracebox-sigma-014
  group-by:
    - ProcessName
  timespan: 120s
  generate: true
level: critical
";
    let resp = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
        .expect("POST v3/sigma/rules temporal_ordered");
    let _ = assert_json_status_in_r5_clean(&resp, &[200, 201], "t1_f22_04 post");

    let status = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f22_04 status",
    );
    assert!(status["rules"].as_array().is_some_and(|r| {
        r.iter()
            .any(|item| item["id"].as_str() == Some("e2e-sigma-v2-ordered-002") && item["enabled"].as_bool() == Some(true))
    }));
}

#[test]
fn t1_f22_05_sigma_toggle_correlation_rule_updates_enabled_state() {
    let srv = start_dedicated_server();
    let yaml = "\
title: E2E Sigma v2 Toggle Correlation
id: e2e-sigma-v2-toggle-003
status: experimental
correlation:
  type: event_count
  rules:
    - tracebox-sigma-018
  group-by:
    - ProcessName
  timespan: 60s
  condition:
    gte: 2
  generate: true
level: medium
";
    let add_resp = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
        .expect("POST v3/sigma/rules");
    let _ = assert_json_status_in_r5_clean(&add_resp, &[200, 201], "t1_f22_05 add");

    let t1 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/e2e-sigma-v2-toggle-003/toggle", &json!({}))
            .expect("POST toggle #1"),
        "t1_f22_05 toggle 1",
    );
    assert_eq!(t1["rule"]["enabled"].as_bool(), Some(false));

    let t2 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/e2e-sigma-v2-toggle-003/toggle", &json!({}))
            .expect("POST toggle #2"),
        "t1_f22_05 toggle 2",
    );
    assert_eq!(t2["rule"]["enabled"].as_bool(), Some(true));

    let status = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t1_f22_05 status",
    );
    assert!(status["rules"].as_array().is_some_and(|r| {
        r.iter()
            .any(|item| item["id"].as_str() == Some("e2e-sigma-v2-toggle-003") && item["enabled"].as_bool() == Some(true))
    }));
}

// ============================================================================
// F23 â€” W4-05 `edr-telemetry.com` Coverage Matrix & Scorecard
// ============================================================================

#[test]
fn t1_f23_01_edr_telemetry_get_returns_57_plus_categories_and_score() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t1_f23_01",
    );
    let cats = collect_edr_categories(&json);
    assert!(cats.len() >= 57, "expected >=57 edr-telemetry categories, got {}", cats.len());
    let score = find_num_by_keys(&json, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("edr-telemetry missing weighted score");
    assert!(score > 0.0 && score <= 100.0, "score {score} out of range");

    for cat in &cats {
        let raw_status = find_str_by_keys(cat, &["status", "coverage", "support", "state"])
            .unwrap_or_else(|| panic!("category missing status field: {cat}"));
        assert!(
            normalized_edr_status(raw_status).is_some(),
            "invalid edr-telemetry category status '{raw_status}'"
        );
    }
}

#[test]
fn t1_f23_02_edr_telemetry_breakdown_sums_and_baseline_comparisons_valid() {
    let srv = shared_server();
    let json = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t1_f23_02",
    );
    let cats = collect_edr_categories(&json);
    assert!(cats.len() >= 57);
    let mut sum_counted = 0usize;
    for cat in &cats {
        let s = find_str_by_keys(cat, &["status", "coverage", "support", "state"]).unwrap_or("");
        if normalized_edr_status(s).is_some() {
            sum_counted += 1;
        }
    }
    assert_eq!(sum_counted, cats.len());

    let lower = serde_json::to_string(&json).unwrap_or_default().to_ascii_lowercase();
    assert!(
        lower.contains("sysmon") || lower.contains("wazuh") || lower.contains("osquery") || lower.contains("baseline"),
        "edr-telemetry response must include baseline comparisons: {lower}"
    );
}

#[test]
fn t1_f23_03_cli_telemetry_matrix_json_exits_zero_and_matches_schema() {
    let sandbox = TempDir::new().expect("create sandbox");
    let out = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--json"])
        .expect("run tracebox telemetry --matrix --json");
    assert!(out.success, "telemetry --matrix --json failed: stderr={}", out.stderr);
    assert_no_r5_leaks(&out.stdout).expect("R5 leak in telemetry stdout");
    let json: Value = serde_json::from_str(&out.stdout).expect("parse telemetry matrix JSON");
    let cats = collect_edr_categories(&json);
    assert!(cats.len() >= 57);
    let score = find_num_by_keys(&json, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("CLI telemetry JSON missing weighted score");
    assert!(score > 0.0 && score <= 100.0);
}

#[test]
fn t1_f23_04_cli_telemetry_matrix_markdown_exits_zero_with_valid_table() {
    let sandbox = TempDir::new().expect("create sandbox");
    let out = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--markdown"])
        .expect("run tracebox telemetry --matrix --markdown");
    assert!(out.success, "telemetry --matrix --markdown failed: stderr={}", out.stderr);
    assert_no_r5_leaks(&out.stdout).expect("R5 leak in telemetry markdown stdout");
    assert!(out.stdout.contains('|') && out.stdout.contains("---"), "expected Markdown table output");
    assert!(
        out.stdout.contains("Yes") || out.stdout.contains("Partial") || out.stdout.contains("No"),
        "expected edr-telemetry status labels in markdown table"
    );
}

#[test]
fn t1_f23_05_edr_telemetry_honest_live_sensor_reflection() {
    let srv = shared_server();
    let matrix = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t1_f23_05 matrix",
    );
    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t1_f23_05 etw",
    );
    let cats = collect_edr_categories(&matrix);
    assert!(cats.len() >= 57);
    if etw["elevation_required"].as_bool() == Some(true) {
        let yes_count = cats
            .iter()
            .filter(|c| {
                find_str_by_keys(c, &["status", "coverage", "support", "state"])
                    .and_then(normalized_edr_status)
                    == Some("Yes")
            })
            .count();
        assert!(
            yes_count < cats.len(),
            "non-elevated sensor posture must reflect honest Partial/Via EnablingTelemetry/No categories rather than 100% Yes"
        );
    }
}

// ============================================================================
// F24 â€” W4-06 Embedded Matte-Carbon Dashboard UI (`dashboard/` via `rust-embed`)
// ============================================================================

#[test]
fn t1_f24_01_embedded_root_html_serves_matte_carbon_spa() {
    let srv = shared_server();
    let status = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET /api/desktop/status"),
        "t1_f24_01 desktop",
    );
    assert_eq!(status["embedded_ui"].as_bool(), Some(true));

    let resp = srv.client().get("/").expect("GET /");
    assert_eq!(resp.status, 200);
    if let Some(ct) = resp.header("content-type") {
        assert!(ct.to_ascii_lowercase().contains("text/html"), "unexpected root Content-Type: {ct}");
    }
    let html = assert_resp_text_r5_clean(&resp, "t1_f24_01 html");
    assert_no_forbidden_palette_classes(&html).expect("forbidden palette class in index.html");
    assert!(html.contains("<div id=\"root\"></div>"));
    assert!(html.to_ascii_lowercase().contains("#0a0b0d"));
    assert!(html.to_ascii_lowercase().contains("#e4e7ec"));
    assert!(html.to_ascii_uppercase().contains("TRACEBOX"));
}

#[test]
fn t1_f24_02_embedded_assets_enforce_matte_carbon_palette_and_zero_forbidden_classes() {
    let srv = shared_server();
    let root_resp = srv.client().get("/").expect("GET /");
    assert_eq!(root_resp.status, 200);
    let html = assert_resp_text_r5_clean(&root_resp, "t1_f24_02 html");

    let js_paths = extract_asset_paths(&html, ".js");
    let css_paths = extract_asset_paths(&html, ".css");
    assert!(!js_paths.is_empty(), "expected >=1 embedded JS asset");
    assert!(!css_paths.is_empty(), "expected >=1 embedded CSS asset");

    let mut css_combined = String::new();
    for path in js_paths.iter().chain(css_paths.iter()) {
        let resp = srv.client().get(path).unwrap_or_else(|e| panic!("GET {path}: {e}"));
        assert_eq!(resp.status, 200, "asset {path} returned HTTP {}", resp.status);
        let text = assert_resp_text_r5_clean(&resp, path);
        assert!(!text.is_empty(), "asset {path} must be non-empty");
        assert_no_forbidden_palette_classes(&text)
            .unwrap_or_else(|e| panic!("forbidden palette class in {path}: {e}"));
        if path.ends_with(".css") {
            css_combined.push_str(&text.to_ascii_lowercase());
        }
    }
    assert!(css_combined.contains("#0a0b0d"), "embedded CSS must define #0A0B0D canvas");
    assert!(css_combined.contains("#111317"), "embedded CSS must define #111317 panel");
}

#[test]
fn t1_f24_03_embedded_js_bundle_surfaces_wave1_to_4_api_routes() {
    let srv = shared_server();
    let root_resp = srv.client().get("/").expect("GET /");
    assert_eq!(root_resp.status, 200);
    let html = assert_resp_text_r5_clean(&root_resp, "t1_f24_03 html");
    let js_paths = extract_asset_paths(&html, ".js");
    assert!(!js_paths.is_empty(), "expected >=1 embedded JS bundle");

    let mut combined_js = String::new();
    for path in js_paths {
        let resp = srv.client().get(&path).expect("GET embedded JS");
        assert_eq!(resp.status, 200);
        combined_js.push_str(&assert_resp_text_r5_clean(&resp, &path));
    }
    for route_fragment in [
        "/api/tracebox",
        "/api/mullvad",
        "/v3/provenance/graph",
        "/v3/sigma/status",
        "/v2/",
        "/split-proxy",
        "/v2/wfp/status",
        "/v2/wire/status",
        "/v2/ai/status",
        "/v2/edr-telemetry",
    ] {
        assert!(
            combined_js.contains(route_fragment),
            "embedded dashboard JS bundle must reference Wave 1-4 route '{route_fragment}'"
        );
    }
}

#[test]
fn t1_f24_04_spa_client_routes_fallback_to_html_while_unknown_api_404s() {
    let srv = shared_server();
    let spa = srv.client().get("/hunt").expect("GET /hunt");
    assert_eq!(spa.status, 200);
    let spa_html = assert_resp_text_r5_clean(&spa, "t1_f24_04 spa");
    assert!(spa_html.contains("<div id=\"root\"></div>"));

    let missing_api = srv
        .client()
        .get("/api/tracebox/nonexistent-e2e-endpoint")
        .expect("GET unknown API route");
    assert_eq!(missing_api.status, 404);
}

#[test]
fn t1_f24_05_websocket_live_stream_delivers_valid_r5_clean_envelopes() {
    let srv = shared_server();
    let mut ws = WsClient::connect(srv.ws_url(), Duration::from_secs(10))
        .expect("WsClient::connect to shared /ws/live");
    let started = Instant::now();
    let mut saw_metrics_tick = false;
    for _ in 0..256 {
        let env = ws
            .read_json_envelope()
            .expect("shared /ws/live must emit a valid WsEnvelope");
        assert!(!env.msg_type.trim().is_empty());
        assert!(env.payload.is_object());
        if env.msg_type == "metrics_tick" {
            let encoded = serde_json::to_string(&env).expect("serialize WsEnvelope");
            assert_no_r5_leaks(&encoded).expect("WsEnvelope metrics_tick R5 check");
            saw_metrics_tick = true;
            break;
        }
        if started.elapsed() >= Duration::from_secs(6) {
            break;
        }
    }
    assert!(saw_metrics_tick, "expected metrics_tick envelope from /ws/live");
    ws.close().expect("WsClient close");
}
