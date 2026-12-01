//! Tier 3 Opaque-Box Pairwise Cross-Feature E2E Tests (`F02`–`F24`).
//!
//! Contains 27 pairwise integration tests (`t3_01`..`t3_27`) covering every Wave 1–4 feature
//! (`F02`–`F24`) at least twice. Strictly opaque-box, non-destructive, and sandbox-isolated.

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
    resolve_tracebox_bin, run_cli_in_sandbox, verify_forensic_zip, ChildJobGuard, HttpClient,
    HttpConnectProbe, HttpResponse, SandboxedTracebox, Socks5Probe, WsClient,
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

/// Shared headless `SandboxedTracebox` strictly for read-only multi-endpoint GET checks.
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
// Pre-Seeded Sandbox Helper (for Vault & Honey Profile Tests)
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
// Shared Assertion & Contract Helpers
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
        let end_rel = rest.find(['"', '\'', ' ', '>', '<', ')']).unwrap_or(rest.len());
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

fn verify_zip_static_entries_r5_clean(zip_bytes: &[u8], ctx: &str) {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .unwrap_or_else(|e| panic!("{ctx}: failed to open forensic ZipArchive: {e}"));
    let mut checked = 0usize;
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).expect("zip entry");
        let name = entry.name().expect("zip entry name").to_string();
        let norm = name.strip_prefix("./").unwrap_or(&name);
        if norm.ends_with(".json") || norm.ends_with(".html") || norm == "SIGNATURE.sha256" {
            let mut text = String::new();
            entry.read_to_string(&mut text).expect("utf-8 zip text entry");
            assert_no_r5_leaks(&text)
                .unwrap_or_else(|e| panic!("{ctx}: R5 leak in ZIP entry '{name}': {e}"));
            checked += 1;
        }
    }
    assert!(
        checked >= 3,
        "{ctx}: expected manifest.json, SIGNATURE.sha256, and timeline.html in ZIP, checked {checked}"
    );
}

fn assert_provenance_graph_coherent(graph: &Value, ctx: &str) {
    assert_json_fields(
        graph,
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
    .unwrap_or_else(|e| panic!("{ctx}: v3/provenance/graph missing Wave 3 fields: {e}"));

    let nodes = graph["nodes"].as_array().expect("nodes array");
    let edges = graph["edges"].as_array().expect("edges array");
    assert!(graph["tainted_chains"].is_array());
    assert!(graph["attack_stories"].is_array());

    let mem_bytes = graph["graph_memory_bytes"]
        .as_u64()
        .expect("graph_memory_bytes u64");
    assert!(
        mem_bytes <= 20 * 1024 * 1024,
        "{ctx}: graph_memory_bytes {mem_bytes} exceeded 20 MiB cap"
    );
    let ret_hours = graph["retention_window_hours"]
        .as_f64()
        .expect("retention_window_hours f64");
    assert!(
        ret_hours.is_finite() && (24.0..=168.0).contains(&ret_hours),
        "{ctx}: retention_window_hours {ret_hours} out of 24..=168h"
    );
    assert!(graph["folded_motif_count"].is_u64());
    assert!(graph["wl_baseline_size"].is_u64());

    let node_ids: BTreeSet<&str> = nodes.iter().filter_map(|n| n["id"].as_str()).collect();
    for edge in edges {
        let src = edge["source"].as_str().expect("edge.source");
        let dst = edge["target"].as_str().expect("edge.target");
        assert!(node_ids.contains(src), "{ctx}: dangling edge source '{src}'");
        assert!(node_ids.contains(dst), "{ctx}: dangling edge target '{dst}'");
    }
}

// ============================================================================
// Pairwise Cross-Feature Tests (t3_01 .. t3_27)
// ============================================================================

/// t3_01: F20 (`bench --atomic`) x F21 (Signed Forensic `.zip` Export)
#[test]
fn t3_01_bench_atomic_and_forensic_zip_export() {
    let srv = start_dedicated_server();

    let http_bench = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/bench/atomic", &json!({}))
            .expect("POST v2/bench/atomic"),
        "t3_01 http bench",
    );
    let http_det = find_num_by_keys(
        &http_bench,
        &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"],
    )
    .expect("HTTP bench missing detection_pct");
    assert!(http_det > 0.0 && http_det <= 100.0);
    let http_fp = find_num_by_keys(&http_bench, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
        .expect("HTTP bench missing fp");
    assert_eq!(http_fp, 0.0);
    let http_mttd = find_num_by_keys(&http_bench, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("HTTP bench missing mttd_ms");
    assert!(http_mttd.is_finite() && (0.0..250.0).contains(&http_mttd));
    let http_techs = find_array_by_keys(&http_bench, &["techniques", "simulations", "results", "tests"])
        .expect("HTTP bench missing techniques array");
    assert!(!http_techs.is_empty());

    let http_zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST v2/forensics/export");
    assert_eq!(http_zip_resp.status, 200);
    let http_zip_report = verify_forensic_zip(&http_zip_resp.body)
        .unwrap_or_else(|e| panic!("t3_01 HTTP forensic zip invalid: {e}"));
    assert!(http_zip_report.manifest_entry_count >= 3);
    verify_zip_static_entries_r5_clean(&http_zip_resp.body, "t3_01 http zip");

    let cli_sandbox = TempDir::new().expect("create CLI sandbox");
    let cli_bench_out = run_cli_in_sandbox(&cli_sandbox, &["bench", "--atomic", "--json"])
        .expect("CLI bench --atomic --json");
    assert!(cli_bench_out.success, "CLI bench failed: {}", cli_bench_out.stderr);
    assert_no_r5_leaks(&cli_bench_out.stdout).expect("CLI bench stdout R5");
    assert_no_r5_leaks(&cli_bench_out.stderr).expect("CLI bench stderr R5");
    let cli_bench: Value = serde_json::from_str(&cli_bench_out.stdout)
        .unwrap_or_else(|e| panic!("CLI bench invalid JSON: {e}"));
    let cli_techs = find_array_by_keys(&cli_bench, &["techniques", "simulations", "results", "tests"])
        .expect("CLI bench missing techniques");
    assert_eq!(cli_techs.len(), http_techs.len(), "HTTP & CLI technique counts must match");

    let out_zip = cli_sandbox.path().join("root").join("t3_01_bundle.zip");
    let out_zip_str = out_zip.to_string_lossy().into_owned();
    let cli_zip_out = run_cli_in_sandbox(&cli_sandbox, &["export-forensics", "--out", &out_zip_str])
        .expect("CLI export-forensics");
    assert!(cli_zip_out.success, "CLI export-forensics failed: {}", cli_zip_out.stderr);
    assert_no_r5_leaks(&cli_zip_out.stdout).expect("CLI export-forensics stdout R5");
    assert_no_r5_leaks(&cli_zip_out.stderr).expect("CLI export-forensics stderr R5");
    let cli_zip_bytes = fs::read(&out_zip).expect("read CLI forensic zip");
    let cli_zip_report = verify_forensic_zip(&cli_zip_bytes)
        .unwrap_or_else(|e| panic!("t3_01 CLI forensic zip invalid: {e}"));
    assert!(cli_zip_report.manifest_entry_count >= 3);
    verify_zip_static_entries_r5_clean(&cli_zip_bytes, "t3_01 cli zip");
}

/// t3_02: F17 (`SIGMERGE` Zero-FP Backtester) x F22 (Sigma v2 Correlation Rules)
#[test]
fn t3_02_sigmerge_backtest_and_sigma_v2_correlation_rules() {
    let srv = start_dedicated_server();

    let baseline = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t3_02 baseline",
    );
    let rules_loaded = baseline["rules_loaded"].as_u64().expect("rules_loaded u64");
    assert!(rules_loaded >= 20, "expected >=20 baseline Sigma rules");

    // Seed archived process telemetry for SIGMERGE overbroad check
    let _ = assert_json_ok(
        &srv.client().get("/api/tracebox/live/processes").expect("GET live/processes"),
        "t3_02 seed procs",
    );
    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/investigate",
                &json!({
                    "subject_type": "process",
                    "subject_id": "4",
                    "context": { "cmdline": "svchost.exe -k netsvcs" }
                }),
            )
            .expect("POST live/investigate seed"),
        "t3_02 seed investigate",
    );

    let overbroad_yaml = concat!(
        "title: T3 Overbroad Exe Rule\n",
        "id: t3-overbroad-sigmerge-001\n",
        "status: experimental\n",
        "logsource:\n",
        "  category: process_creation\n",
        "  product: windows\n",
        "detection:\n",
        "  selection:\n",
        "    Image|endswith: '.exe'\n",
        "  condition: selection\n",
        "level: medium\n"
    );
    let ob_resp = srv
        .client()
        .post_json(
            "/api/tracebox/v2/ai/backtest",
            &json!({ "yaml_content": overbroad_yaml, "arm": true }),
        )
        .expect("POST v2/ai/backtest overbroad");
    assert_eq!(ob_resp.status, 200);
    let ob_v = assert_json_ok_r5_clean(&ob_resp, "t3_02 overbroad");
    let ob_fp = find_u64_by_keys(&ob_v, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("overbroad backtest must report fp");
    assert!(ob_fp > 0, "overbroad rule must trigger fp > 0");
    assert_eq!(
        find_bool_by_keys(&ob_v, &["armed"]),
        Some(false),
        "SIGMERGE must refuse to arm overbroad rule"
    );

    let specific_yaml = concat!(
        "title: T3 Specific Synthetic C2 Marker\n",
        "id: t3-specific-sigmerge-002\n",
        "status: experimental\n",
        "logsource:\n",
        "  category: process_creation\n",
        "  product: windows\n",
        "detection:\n",
        "  selection:\n",
        "    Image|endswith: '\\\\nonexistent_t3_c2_marker_991.exe'\n",
        "    CommandLine|contains: '--t3-synthetic-c2-xyz'\n",
        "  condition: selection\n",
        "level: high\n"
    );
    let sp_v = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/ai/backtest",
                &json!({ "yaml_content": specific_yaml, "arm": true }),
            )
            .expect("POST v2/ai/backtest specific"),
        "t3_02 specific",
    );
    let sp_fp = find_u64_by_keys(&sp_v, &["fp", "fp_count", "false_positives", "false_positive_count"])
        .expect("specific backtest must report fp");
    assert_eq!(sp_fp, 0);
    assert_eq!(
        find_bool_by_keys(&sp_v, &["zero_fp", "passed", "armed"]),
        Some(true),
        "specific zero-FP rule should pass/arm"
    );
    let sp_ms = find_num_by_keys(&sp_v, &["elapsed_ms", "duration_ms", "backtest_ms"])
        .expect("specific backtest must report elapsed_ms");
    assert!(sp_ms.is_finite() && sp_ms >= 0.0);

    let corr_yaml = concat!(
        "title: T3 Temporal Ordered Correlation\n",
        "id: t3-sigma-v2-corr-003\n",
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
    let add_resp = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": corr_yaml }))
        .expect("POST v3/sigma/rules");
    let _ = assert_json_status_in_r5_clean(&add_resp, &[200, 201], "t3_02 add corr");

    let tog1 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/t3-sigma-v2-corr-003/toggle", &json!({}))
            .expect("POST toggle off"),
        "t3_02 toggle off",
    );
    assert_eq!(tog1["rule"]["enabled"].as_bool(), Some(false));

    let tog2 = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/t3-sigma-v2-corr-003/toggle", &json!({}))
            .expect("POST toggle on"),
        "t3_02 toggle on",
    );
    assert_eq!(tog2["rule"]["enabled"].as_bool(), Some(true));

    let st_after = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status after"),
        "t3_02 after",
    );
    let rules_after = st_after["rules"].as_array().expect("rules array");
    assert!(
        !rules_after.iter().any(|r| {
            r["id"].as_str() == Some("t3-overbroad-sigmerge-001") && r["enabled"].as_bool() == Some(true)
        }),
        "overbroad rule must NOT be enabled in v3/sigma/status"
    );
    assert!(
        rules_after.iter().any(|r| {
            r["id"].as_str() == Some("t3-sigma-v2-corr-003") && r["enabled"].as_bool() == Some(true)
        }),
        "Sigma v2 correlation rule must appear enabled after toggle"
    );
}

/// t3_03: F02 (Native WFP) x F23 (`edr-telemetry.com` Matrix & CLI)
#[test]
fn t3_03_wfp_status_and_edr_telemetry_matrix() {
    let srv = shared_server();
    let wfp = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status"),
        "t3_03 wfp",
    );
    assert_json_fields(&wfp, &["backend", "is_admin", "active_filter_count", "avg_enforcement_ms"])
        .expect("wfp/status missing fields");
    let backend = wfp["backend"].as_str().expect("wfp.backend str");
    assert!(!backend.trim().is_empty() && !backend.to_ascii_lowercase().contains("powershell"));
    assert_eq!(wfp["active_filter_count"].as_u64(), Some(0));
    let avg_ms = wfp["avg_enforcement_ms"].as_f64().expect("avg_enforcement_ms f64");
    assert!(avg_ms.is_finite() && avg_ms >= 0.0);

    let matrix = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t3_03 telemetry",
    );
    let cats = collect_edr_categories(&matrix);
    assert!(cats.len() >= 57, "expected >=57 subcategories, got {}", cats.len());
    for cat in &cats {
        let raw = find_str_by_keys(cat, &["status", "coverage", "support", "state"])
            .expect("telemetry category missing status");
        assert!(normalized_edr_status(raw).is_some(), "invalid telemetry status '{raw}'");
    }
    let score = find_num_by_keys(&matrix, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("edr-telemetry missing weighted score");
    assert!(score > 0.0 && score <= 100.0);

    if wfp["is_admin"].as_bool() == Some(false) {
        assert!(score < 100.0, "non-elevated host must report honest <100.0 telemetry score");
    }

    let cli_sandbox = TempDir::new().expect("create CLI sandbox");
    let cli = run_cli_in_sandbox(&cli_sandbox, &["telemetry", "--matrix", "--json"])
        .expect("CLI telemetry --matrix --json");
    assert!(cli.success, "CLI telemetry failed: {}", cli.stderr);
    assert_no_r5_leaks(&cli.stdout).expect("CLI telemetry stdout R5");
    assert_no_r5_leaks(&cli.stderr).expect("CLI telemetry stderr R5");
    let cli_json: Value = serde_json::from_str(&cli.stdout).expect("parse CLI telemetry JSON");
    assert!(collect_edr_categories(&cli_json).len() >= 57);
}

/// t3_04: F07 (Profile 99 Honey Vault) x F21 (Signed Forensic `.zip` Export)
#[test]
fn t3_04_profile99_arm_and_forensic_zip_export() {
    let srv = start_dedicated_server();
    let custom_dir = srv.sandbox_dir().join("t3_04_p99");
    fs::create_dir_all(&custom_dir).expect("create sandbox p99 dir");

    let arm = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t3_04 arm",
    );
    assert_eq!(arm["armed"].as_bool(), Some(true));
    assert_eq!(arm["local_state_untouched"].as_bool(), Some(true));
    assert!(custom_dir.join("Profile 99").is_dir());
    assert!(!custom_dir.join("Local State").exists(), "Local State must never be created");

    let p99 = custom_dir.join("Profile 99");
    let has_sqlite = [
        p99.join("Login Data"),
        p99.join("Web Data"),
        p99.join("Network").join("Cookies"),
        p99.join("Cookies"),
    ]
    .iter()
    .any(|p| p.is_file() && fs::read(p).is_ok_and(|b| b.starts_with(b"SQLite format 3\0")));
    assert!(has_sqlite, "Profile 99 must create SQLite honey files inside sandbox");

    let st = assert_json_ok_r5_clean(
        &srv.client()
            .get("/api/tracebox/v2/deception/profile99/status")
            .expect("GET profile99/status"),
        "t3_04 status",
    );
    assert_eq!(st["armed"].as_bool(), Some(true));

    let meta = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v2/forensics/export?format=meta", &json!({}))
            .expect("POST forensics/export?format=meta"),
        "t3_04 meta",
    );
    let meta_str = serde_json::to_string(&meta).unwrap_or_default().to_ascii_lowercase();
    assert!(
        meta_str.contains("sha256") || meta_str.contains("signature") || meta_str.contains("manifest"),
        "format=meta missing manifest/sha256 metadata"
    );

    let zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(zip_resp.status, 200);
    let report = verify_forensic_zip(&zip_resp.body).expect("verify_forensic_zip");
    assert!(report.manifest_entry_count >= 3);
    verify_zip_static_entries_r5_clean(&zip_resp.body, "t3_04 zip");
}

/// t3_05: F02 (Native WFP Preview) x F03 (WFP Live Drop Telemetry & Audit Chain)
#[test]
fn t3_05_wfp_preview_and_live_drop_audit_chain() {
    let srv = start_dedicated_server();

    let preview = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "198.51.100.77",
                    "remote_port": 443,
                    "protocol": "tcp",
                    "action": "preview"
                }),
            )
            .expect("POST firewall-rule preview"),
        "t3_05 preview",
    );
    assert_json_fields(&preview, &["status", "applied", "action"])
        .expect("firewall-rule preview missing fields");
    assert_eq!(preview["applied"].as_bool(), Some(false));

    let wfp = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status"),
        "t3_05 wfp",
    );
    assert_eq!(wfp["active_filter_count"].as_u64(), Some(0));
    let total_drops = wfp["total_drops_observed"].as_u64().expect("total_drops_observed u64");
    let tb_drops = wfp["tracebox_drops_observed"].as_u64().expect("tracebox_drops_observed u64");
    assert!(tb_drops <= total_drops);
    assert!(wfp["recent_drops"].is_array());

    let dets = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/detections?category=wfp&limit=50")
            .expect("GET live/detections?category=wfp"),
        "t3_05 dets",
    );
    let det_arr = dets["detections"].as_array().expect("detections array");
    let count = dets["count"].as_u64().expect("count u64") as usize;
    assert_eq!(det_arr.len(), count);

    let audit = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/audit/verify").expect("GET audit/verify"),
        "t3_05 audit",
    );
    assert_eq!(audit["valid"].as_bool(), Some(true));
}

/// t3_06: F18 (Split-Proxy & PAC) x F10 (Mullvad Read-Only Status; PktMon F10 capture tested in t3_14 & t3_19)
#[test]
fn t3_06_split_proxy_pac_and_mullvad_status() {
    let srv = start_dedicated_server();

    let mv = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/status").expect("GET /api/mullvad/status"),
        "t3_06 mullvad",
    );
    let mv_state = mv["state"].as_str().expect("mullvad.state str");
    assert!(!mv_state.trim().is_empty());

    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({ "enabled": true, "domains": ["stream.example.com"] }),
            )
            .expect("POST enable split-proxy"),
        "t3_06 enable",
    );
    let cfg = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET split-proxy"),
        "t3_06 cfg",
    );
    assert_eq!(find_bool_by_keys(&cfg, &["enabled"]), Some(true));

    for pac_path in ["/proxy.pac", "/api/mullvad/split-proxy/pac"] {
        let pac = srv.client().get(pac_path).expect("GET pac");
        assert_eq!(pac.status, 200, "{pac_path} expected 200");
        let txt = assert_resp_text_r5_clean(&pac, pac_path);
        assert!(txt.contains("FindProxyForURL"));
        assert!(txt.contains("stream.example.com"));
        assert!(txt.contains("127.0.0.1"));
        assert!(txt.contains("DIRECT"));
    }

    let _ = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/mullvad/split-proxy", &json!({ "enabled": false }))
            .expect("POST disable split-proxy"),
        "t3_06 disable",
    );
    let cfg_off = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET split-proxy off"),
        "t3_06 cfg_off",
    );
    assert_eq!(find_bool_by_keys(&cfg_off, &["enabled"]), Some(false));
    let pac_off = srv.client().get("/proxy.pac").expect("GET /proxy.pac off");
    assert_eq!(pac_off.status, 200);
    let pac_off_txt = assert_resp_text_r5_clean(&pac_off, "t3_06 pac_off");
    assert!(pac_off_txt.contains("FindProxyForURL") && pac_off_txt.contains("DIRECT"));
}

/// t3_07: F04 (Unified ETW Spine) x F19 (WESP-Ready `KernelSensorBackend` + Pre-Filter)
#[test]
fn t3_07_etw_spine_and_kernel_sensor_prefilter() {
    let srv = shared_server();

    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t3_07 etw",
    );
    assert_eq!(etw["providers_configured"].as_u64(), Some(13));
    let total = etw["events_total"].as_u64().expect("events_total u64");
    let dropped = etw["events_dropped"].as_u64().expect("events_dropped u64");
    assert!(dropped <= total);
    let active = etw["active"].as_bool().expect("active bool");
    let elev_req = etw["elevation_required"].as_bool().expect("elevation_required bool");
    if !active {
        assert!(elev_req);
        assert_eq!(active_provider_count(&etw), 0);
    }

    let sensor = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET v2/sensor/status"),
        "t3_07 sensor",
    );
    assert_non_empty_json_object(&sensor, 2, "t3_07 sensor");
    assert_all_numbers_non_negative_and_finite(&sensor, "t3_07 sensor");
    let backend = find_str_by_keys(&sensor, &["backend", "active_backend", "sensor_backend"])
        .expect("v2/sensor/status missing backend");
    assert!(!backend.trim().is_empty());
    let eval = find_u64_by_keys(&sensor, &["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"])
        .expect("sensor missing evaluated");
    let s_drop = find_u64_by_keys(&sensor, &["dropped", "events_dropped", "filtered_out", "prefilter_dropped"])
        .expect("sensor missing dropped");
    assert!(s_drop <= eval);
    let ratio = find_num_by_keys(&sensor, &["drop_rate", "drop_ratio", "prefilter_drop_rate"])
        .expect("sensor missing drop_rate");
    assert!((0.0..=100.0).contains(&ratio));
    assert!(find_str_by_keys(&sensor, &["error", "panic"]).is_none());

    let desktop = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET /api/desktop/status"),
        "t3_07 desktop",
    );
    assert_eq!(desktop["runtime"].as_str(), Some("pure-rust"));
    assert_eq!(desktop["engine_supervisor"]["last_health_ok"].as_bool(), Some(true));
}

/// t3_08: F08 (QUIC Decryptor) x F09 (PQC Reassembly) x F15 (`<20 MB` Provenance Attack Stories)
#[test]
fn t3_08_quic_pqc_wire_status_and_provenance_attack_stories() {
    let srv = shared_server();

    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t3_08 wire",
    );
    assert_non_empty_json_object(&wire, 3, "t3_08 wire");
    assert_all_numbers_non_negative_and_finite(&wire, "t3_08 wire");
    let backend = find_str_by_keys(&wire, &["backend", "capture_backend", "capture_mode", "mode", "engine"])
        .expect("wire/status missing backend");
    assert!(!backend.trim().is_empty());
    assert!(has_key_matching_with_value(&wire, &["quic"]));
    assert!(has_key_matching_with_value(&wire, &["pqc", "mlkem", "reassembl"]));

    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t3_08 v6",
    );
    assert_json_fields(&v6, &["capture_mode", "flows", "ja4_count"])
        .expect("v6/wire-dpi missing fields");

    let graph = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/provenance/graph").expect("GET v3/provenance/graph"),
        "t3_08 provenance",
    );
    assert_provenance_graph_coherent(&graph, "t3_08");
}

/// t3_09: F12 (Memory v2) x F13 (BYOVD & WDAC Audit Dry-Run)
#[test]
fn t3_09_memory_anti_evasion_and_byovd_wdac_posture() {
    let srv = start_dedicated_server();

    let mem_v2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/memory/anti-evasion").expect("GET v2/memory/anti-evasion"),
        "t3_09 mem_v2",
    );
    assert_non_empty_json_object(&mem_v2, 3, "t3_09 mem_v2");
    assert_all_numbers_non_negative_and_finite(&mem_v2, "t3_09 mem_v2");
    assert!(has_key_matching_with_value(
        &mem_v2,
        &["stomping", "cow", "hwbp", "veh", "beacon", "poolparty", "call", "finding"]
    ));

    let self_pid = std::process::id();
    let scan = assert_json_ok(
        &srv.client()
            .post_json(&format!("/api/tracebox/v3/memory/scan/{self_pid}"), &json!({}))
            .expect("POST memory/scan/<self>"),
        "t3_09 scan",
    );
    assert!(scan["total_regions"].as_u64().unwrap_or(0) > 0);

    let byovd = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/byovd").expect("GET v2/byovd"),
        "t3_09 byovd",
    );
    assert_non_empty_json_object(&byovd, 3, "t3_09 byovd");
    assert!(has_key_matching_with_value(&byovd, &["driver", "loldriver"]));
    assert!(has_key_matching_with_value(&byovd, &["wdac", "hvci"]));

    let sipolicy = Path::new(r"C:\Windows\System32\CodeIntegrity\SiPolicy.p7b");
    let before_meta = fs::metadata(sipolicy).ok().map(|m| (m.len(), m.modified().ok()));

    let out_dir = srv.sandbox_dir().join("t3_09_wdac");
    fs::create_dir_all(&out_dir).expect("create wdac_out");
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
        .expect("POST enforce-wdac dry-run");
    let wdac_v = assert_json_status_in_r5_clean(&wdac_resp, &[200, 400, 403], "t3_09 wdac");
    assert_non_empty_json_object(&wdac_v, 1, "t3_09 wdac");
    assert_ne!(wdac_v.get("enforced").and_then(Value::as_bool), Some(true));

    let after_meta = fs::metadata(sipolicy).ok().map(|m| (m.len(), m.modified().ok()));
    assert_eq!(before_meta, after_meta, "SiPolicy.p7b must remain untouched");
}

/// t3_10: F14 (Surveillance Guard) x F24 (Embedded Matte-Carbon Dashboard UI)
#[test]
fn t3_10_surveillance_guard_and_embedded_dashboard_ui() {
    let srv = shared_server();

    let surv = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance"),
        "t3_10 surv",
    );
    assert_non_empty_json_object(&surv, 2, "t3_10 surv");
    assert_all_numbers_non_negative_and_finite(&surv, "t3_10 surv");
    let surv_lower = serde_json::to_string(&surv).unwrap_or_default().to_ascii_lowercase();
    assert!(
        surv_lower.contains("clip")
            && surv_lower.contains("clickfix")
            && (surv_lower.contains("keylog") || surv_lower.contains("win32k"))
            && (surv_lower.contains("consent") || surv_lower.contains("capture")),
        "v2/surveillance missing expected subsystems"
    );

    let root = srv.client().get("/").expect("GET /");
    assert_eq!(root.status, 200);
    let html = assert_resp_text_r5_clean(&root, "t3_10 html");
    assert_no_forbidden_palette_classes(&html).expect("index.html palette");

    let js_paths = extract_asset_paths(&html, ".js");
    let css_paths = extract_asset_paths(&html, ".css");
    assert!(!js_paths.is_empty() && !css_paths.is_empty());

    let mut css_all = String::new();
    let mut js_all = String::new();
    for p in js_paths.iter().chain(css_paths.iter()) {
        let r = srv.client().get(p).expect("GET embedded asset");
        assert_eq!(r.status, 200);
        let txt = assert_resp_text_r5_clean(&r, p);
        assert_no_forbidden_palette_classes(&txt).expect("asset palette");
        if p.ends_with(".css") {
            css_all.push_str(&txt.to_ascii_lowercase());
        } else {
            js_all.push_str(&txt);
        }
    }
    assert!(css_all.contains("#0a0b0d") && css_all.contains("#111317"));
    for route in ["/v2/wfp/status", "/v2/surveillance", "/v2/ai/status", "/v2/edr-telemetry"] {
        assert!(js_all.contains(route), "embedded JS missing Wave 1–4 route '{route}'");
    }
}

/// t3_11: F16 (Inline Pure-Rust Classifier) x F17 (Local LLM Bridge & `SIGMERGE`)
#[test]
fn t3_11_inline_ml_classifier_and_local_llm_status() {
    let srv = start_dedicated_server();

    let ai = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t3_11 ai",
    );
    assert_non_empty_json_object(&ai, 2, "t3_11 ai");
    assert_all_numbers_non_negative_and_finite(&ai, "t3_11 ai");
    let lower = serde_json::to_string(&ai).unwrap_or_default().to_ascii_lowercase();
    assert!(!lower.contains("python.exe"));
    assert!(
        (lower.contains("onnx") || lower.contains("int8") || lower.contains("classifier"))
            && (lower.contains("mlp") || lower.contains("provenance"))
            && (lower.contains("llm") || lower.contains("ollama") || lower.contains("bridge"))
            && (lower.contains("sigmerge") || lower.contains("backtest"))
    );

    let mb = find_num_by_keys(&ai, &["footprint_mb", "ram_mb", "model_mb"]);
    let bytes = find_num_by_keys(&ai, &["model_bytes", "weights_bytes", "footprint_bytes"]);
    assert!(mb.is_some() || bytes.is_some(), "v2/ai/status missing footprint metric");
    if let Some(m) = mb {
        assert!((0.0..=10.0).contains(&m));
    }
    if let Some(b) = bytes {
        assert!((0.0..=10.0 * 1024.0 * 1024.0).contains(&b));
    }
    let lat = find_num_by_keys(&ai, &["avg_latency_ms", "last_latency_ms", "inference_ms", "latency_ms"])
        .expect("v2/ai/status missing latency metric");
    assert!(lat.is_finite() && (0.0..50.0).contains(&lat));

    let inv = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/investigate",
                &json!({
                    "subject_type": "process",
                    "subject_id": "4242",
                    "context": { "cmdline": "powershell -enc SQBFAFgA" }
                }),
            )
            .expect("POST live/investigate"),
        "t3_11 inv",
    );
    assert!(!inv["mode"].as_str().unwrap_or("").trim().is_empty());

    let desktop = assert_json_ok_r5_clean(
        &srv.client().get("/api/desktop/status").expect("GET desktop/status"),
        "t3_11 desktop",
    );
    assert_eq!(desktop["runtime"].as_str(), Some("pure-rust"));
}

/// t3_12: F03 (WFP Drop Telemetry) x F24 (Live WebSocket `/ws/live` + REST Overview)
#[test]
fn t3_12_ws_live_and_rest_overview_wfp_drop_consistency() {
    let srv = start_dedicated_server();
    let mut ws = WsClient::connect(srv.ws_url(), Duration::from_secs(10))
        .expect("WsClient::connect /ws/live");

    let restart = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t3_12 restart",
    );
    assert_eq!(restart["runtime"].as_str(), Some("pure-rust"));

    let started = Instant::now();
    let mut saw_metrics_tick = false;
    for _ in 0..256 {
        let env = ws
            .read_json_envelope()
            .expect("read WsEnvelope after restart-engine");
        assert!(!env.msg_type.trim().is_empty());
        assert!(env.payload.is_object());
        if env.msg_type == "metrics_tick" {
            let encoded = serde_json::to_string(&env).expect("serialize metrics_tick");
            assert_no_r5_leaks(&encoded).expect("metrics_tick R5 clean");
            saw_metrics_tick = true;
            break;
        }
        if started.elapsed() >= Duration::from_secs(6) {
            break;
        }
    }
    assert!(saw_metrics_tick, "expected metrics_tick envelope from /ws/live");
    ws.close().expect("WsClient close");

    let ov = assert_json_ok(
        &srv.client().get("/api/tracebox/live/overview").expect("GET live/overview"),
        "t3_12 ov",
    );
    assert_json_fields(&ov, &["host", "metrics", "kernel_posture", "frontier_status"])
        .expect("overview missing core fields");
    assert!(ov["metrics"]["total_processes"].as_u64().unwrap_or(0) > 0);

    let wfp = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wfp/status").expect("GET v2/wfp/status"),
        "t3_12 wfp",
    );
    assert_eq!(wfp["active_filter_count"].as_u64(), Some(0));
    let total_drops = wfp["total_drops_observed"].as_u64().expect("total_drops_observed");
    let tb_drops = wfp["tracebox_drops_observed"].as_u64().expect("tracebox_drops_observed");
    assert!(tb_drops <= total_drops);
}

/// t3_13: F02 (WFP App Preview) x F11 (JA4/LOTS/Shadow-DoH/RTT + BSD-3 Core Compliance)
#[test]
fn t3_13_wfp_app_preview_and_wire_network_posture() {
    let srv = start_dedicated_server();

    let preview = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "app_path": r"C:\ProgramData\TraceboxE2E\e2e_dummy_client.exe",
                    "protocol": "TCP",
                    "action": "preview"
                }),
            )
            .expect("POST firewall-rule app_path preview"),
        "t3_13 preview",
    );
    assert_eq!(preview["applied"].as_bool(), Some(false));

    let net = assert_json_ok(
        &srv.client().get("/api/tracebox/live/network?limit=50").expect("GET live/network"),
        "t3_13 net",
    );
    assert_live_network_schema(&net, "t3_13 net");

    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t3_13 wire",
    );
    let lower = serde_json::to_string(&wire).unwrap_or_default().to_ascii_lowercase();
    for needle in ["ja4", "lots", "doh", "rtt"] {
        assert!(lower.contains(needle), "v2/wire/status missing '{needle}'");
    }
    check_no_active_foxio_extended(&wire, "v2/wire/status");
}

/// t3_14: F04 (Unified ETW Spine) x F10 (`PktMon` ETW Capture & Fallback)
#[test]
fn t3_14_etw_spine_and_pktmon_capture_fallback() {
    let srv = shared_server();

    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t3_14 etw",
    );
    let elev_req = etw["elevation_required"].as_bool().expect("elevation_required bool");

    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t3_14 wire",
    );
    assert_non_empty_json_object(&wire, 3, "t3_14 wire");
    if elev_req {
        assert!(find_str_by_keys(&wire, &["error", "panic"]).is_none());
    }

    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t3_14 v6",
    );
    assert!(!v6["capture_mode"].as_str().unwrap_or("").trim().is_empty());

    let ev = assert_json_ok(
        &srv.client().get("/api/tracebox/live/eventlogs?limit=20").expect("GET live/eventlogs"),
        "t3_14 ev",
    );
    let events = ev["events"].as_array().expect("events array");
    assert!(events.len() <= 20);
    assert_eq!(events.len(), ev["count"].as_u64().expect("count u64") as usize);
}

/// t3_15: F04 (ETW Win32k Provider) x F14 (Surveillance & ConsentStore Guard)
#[test]
fn t3_15_etw_win32k_and_surveillance_consent_guard() {
    let srv = shared_server();

    let etw = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/etw/status").expect("GET v2/etw/status"),
        "t3_15 etw",
    );
    assert_eq!(etw["providers_configured"].as_u64(), Some(13));

    let s1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #1"),
        "t3_15 s1",
    );
    let s2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/surveillance").expect("GET v2/surveillance #2"),
        "t3_15 s2",
    );
    assert!(has_key_matching_with_value(&s1, &["keylog", "win32k"]));
    assert!(has_key_matching_with_value(&s1, &["consent", "capture", "camera", "mic"]));

    let r1 = find_u64_by_keys(&s1, &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"])
        .expect("s1 missing clipper rollback counter");
    let r2 = find_u64_by_keys(&s2, &["clipper_rollbacks", "rollback_count", "rollbacks", "total_rollbacks"])
        .expect("s2 missing clipper rollback counter");
    assert_eq!(r1, r2, "read-only GETs must not synthesize clipper rollbacks");

    let dets = assert_json_ok(
        &srv.client().get("/api/tracebox/live/detections?limit=25").expect("GET live/detections"),
        "t3_15 dets",
    );
    assert!(dets["detections"].is_array());
}

/// t3_16: F05 (Process Integrity Gate) x F06 (2026 Vault Expansion)
#[test]
fn t3_16_process_integrity_gate_and_2026_vault_expansion() {
    const CANARY: &str = "TRACEBOX_T3_16_CANARY_TOKEN";
    let srv = start_preseeded_server(|base| {
        let up = base.join("userprofile");
        fs::write(up.join(".npmrc"), format!("//registry.example.invalid/:_authToken={CANARY}\n"))
            .expect("write .npmrc");
        fs::write(up.join(".git-credentials"), format!("https://u:{CANARY}@example.invalid\n"))
            .expect("write .git-credentials");
        let p2 = base
            .join("localappdata")
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Profile 2");
        fs::create_dir_all(&p2).expect("create Profile 2");
        fs::write(p2.join("Login Data"), minimal_sqlite_header_bytes()).expect("write Login Data");
    });

    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t3_16 restart",
    );

    let cg_resp = srv.client().get("/api/tracebox/v6/credential-guard").expect("GET v6/credential-guard");
    let cg_text = assert_resp_text_r5_clean(&cg_resp, "t3_16 cg");
    assert!(!cg_text.contains(CANARY), "credential-guard must NEVER leak vault secret");
    let cg: Value = serde_json::from_str(&cg_text).expect("parse credential-guard JSON");
    assert!(cg["discovered_vaults"].as_u64().unwrap_or(0) >= 2);
    let vaults = cg["vaults"].as_array().expect("vaults array");
    for needle in [".npmrc", ".git-credentials", "profile 2"] {
        assert!(
            vaults.iter().any(|v| {
                v["path"].as_str().unwrap_or("").to_ascii_lowercase().contains(needle)
                    && v["exists"].as_bool() == Some(true)
            }),
            "vaults missing pre-seeded '{needle}'"
        );
    }

    let integ = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/integrity/processes").expect("GET v2/integrity/processes"),
        "t3_16 integrity",
    );
    let arr = integ.as_array().expect("integrity/processes must be JSON array");
    assert!(
        !arr.is_empty(),
        "integrity/processes must return non-empty verdicts after POST /api/desktop/restart-engine"
    );
    for item in arr {
        assert!(item.get("pid").and_then(Value::as_u64).unwrap_or(0) > 0);
        assert!(item.get("trusted").is_some_and(Value::is_boolean));
    }
}

/// t3_17: F06 (Pre-Seeded 2026 Vaults) x F07 (Unlinked `Profile 99` Honey Isolation)
#[test]
fn t3_17_preseeded_vaults_and_profile99_honey_isolation() {
    let srv = start_preseeded_server(|base| {
        fs::write(
            base.join("userprofile").join(".npmrc"),
            "registry=https://registry.npmjs.org/\n",
        )
        .expect("write .npmrc");
        let custom_dir = base.join("custom_chrome");
        fs::create_dir_all(&custom_dir).expect("create custom_chrome");
        fs::write(
            custom_dir.join("Local State"),
            br#"{"profile":{"info_cache":{"Default":{"name":"Baseline"}}}}"#,
        )
        .expect("write Local State");
    });

    let custom_dir = srv.sandbox_dir().join("custom_chrome");
    let local_state_before = fs::read(custom_dir.join("Local State")).expect("read Local State before");

    let arm = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": custom_dir.to_string_lossy() }),
            )
            .expect("POST profile99/arm"),
        "t3_17 arm",
    );
    assert_eq!(arm["armed"].as_bool(), Some(true));
    assert_eq!(arm["local_state_untouched"].as_bool(), Some(true));

    let local_state_after = fs::read(custom_dir.join("Local State")).expect("read Local State after");
    assert_eq!(local_state_before, local_state_after, "Local State must stay byte-for-byte identical");

    let cg = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v6/credential-guard").expect("GET credential-guard"),
        "t3_17 cg",
    );
    let vaults = cg["vaults"].as_array().expect("vaults array");
    assert!(vaults.iter().any(|v| {
        v["path"].as_str().unwrap_or("").to_ascii_lowercase().contains(".npmrc")
            && v["exists"].as_bool() == Some(true)
    }));
    assert!(vaults.iter().any(|v| {
        let id = v["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let owners_empty = v["trusted_owners"].as_array().is_some_and(Vec::is_empty);
        id.contains("profile99") && owners_empty
    }));
}

/// t3_18: F05 (Process Integrity) x F11 (JA4-vs-Process Mismatch / BSD-3 Core)
#[test]
fn t3_18_process_integrity_and_ja4_process_mismatch() {
    let srv = start_dedicated_server();
    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t3_18 restart",
    );

    let integ = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/integrity/processes").expect("GET v2/integrity/processes"),
        "t3_18 integ",
    );
    let arr = integ.as_array().expect("integrity/processes must be array");
    assert!(
        !arr.is_empty(),
        "integrity/processes must return non-empty verdicts after POST /api/desktop/restart-engine"
    );
    for item in arr {
        assert!(item.get("pid").and_then(Value::as_u64).unwrap_or(0) > 0);
        assert!(item.get("trusted").is_some_and(Value::is_boolean));
    }

    let procs = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/live/processes?search=tracebox&limit=10")
            .expect("GET live/processes?search=tracebox"),
        "t3_18 procs",
    );
    let plist = procs["processes"].as_array().expect("processes array");
    assert!(plist.iter().any(|p| {
        p["name"].as_str().unwrap_or("").to_ascii_lowercase().contains("tracebox")
            || p["exe"].as_str().unwrap_or("").to_ascii_lowercase().contains("tracebox")
    }));

    let wire = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status"),
        "t3_18 wire",
    );
    assert!(has_key_matching_with_value(&wire, &["ja4", "lots", "doh"]));
    check_no_active_foxio_extended(&wire, "v2/wire/status");
}

/// t3_19: F08 (QUIC Decryptor) x F10 (`PktMon` Capture Counters)
#[test]
fn t3_19_quic_decryptor_and_pktmon_capture_counters() {
    let srv = shared_server();

    let w1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #1"),
        "t3_19 w1",
    );
    let w2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #2"),
        "t3_19 w2",
    );
    assert_all_numbers_non_negative_and_finite(&w1, "t3_19 w1");
    assert_all_numbers_non_negative_and_finite(&w2, "t3_19 w2");
    assert!(has_key_matching_with_value(&w1, &["quic"]));
    assert!(has_numeric_key_matching(&w1, &["packet", "flow", "quic", "drop"]));

    let m1 = w1.as_object().expect("w1 obj");
    let m2 = w2.as_object().expect("w2 obj");
    for k in m1.keys() {
        assert!(m2.contains_key(k), "wire/status schema key '{k}' disappeared");
    }

    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t3_19 v6",
    );
    assert!(v6["total_packets"].is_u64());
    assert!(v6["ja4_count"].is_u64());
}

/// t3_20: F09 (PQC Reassembly) x F11 (JA4 BSD-3 Core Compliance)
#[test]
fn t3_20_pqc_reassembly_and_ja4_core_bsd3_compliance() {
    let srv = start_dedicated_server();

    let w0 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #1"),
        "t3_20 w0",
    );
    let _ = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/desktop/restart-engine", &json!({})).expect("POST restart-engine"),
        "t3_20 restart",
    );
    let w1 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/wire/status").expect("GET v2/wire/status #2"),
        "t3_20 w1",
    );

    assert!(has_key_matching_with_value(&w1, &["pqc", "mlkem", "reassembl"]));
    assert!(has_key_matching_with_value(&w1, &["ja4", "lots", "doh", "rtt"]));
    assert_all_numbers_non_negative_and_finite(&w0, "t3_20 w0");
    assert_all_numbers_non_negative_and_finite(&w1, "t3_20 w1");
    for k in w0.as_object().expect("w0").keys() {
        assert!(w1.get(k).is_some(), "wire/status key '{k}' missing after restart");
    }

    let v6 = assert_json_ok(
        &srv.client().get("/api/tracebox/v6/wire-dpi").expect("GET v6/wire-dpi"),
        "t3_20 v6",
    );
    check_no_active_foxio_extended(&w1, "v2/wire/status");
    check_no_active_foxio_extended(&v6, "v6/wire-dpi");
}

/// t3_21: F12 (Memory v2 + YARA-X) x F15 (`<20 MB` Provenance Graph)
#[test]
fn t3_21_memory_v2_yarax_and_provenance_graph() {
    let srv = start_dedicated_server();
    let benign = srv.sandbox_dir().join("t3_21_benign.txt");
    fs::write(&benign, "tracebox tier3 benign yarax probe\n").expect("write benign file");

    let scan = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/tracebox/v3/yarax/scan",
                &json!({ "target_type": "file", "target": benign.to_string_lossy() }),
            )
            .expect("POST v3/yarax/scan"),
        "t3_21 yarax",
    );
    assert_eq!(scan["scanned_files"].as_u64(), Some(1));
    assert!(scan["matches"].as_array().expect("matches array").is_empty());

    let mem_v3 = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/memory/overview").expect("GET v3/memory/overview"),
        "t3_21 mem_v3",
    );
    assert_json_fields(&mem_v3, &["scanned_processes", "findings", "rwx_violations"])
        .expect("v3/memory/overview missing fields");

    let mem_v2 = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/memory/anti-evasion").expect("GET v2/memory/anti-evasion"),
        "t3_21 mem_v2",
    );
    assert_non_empty_json_object(&mem_v2, 3, "t3_21 mem_v2");

    let graph = assert_json_ok(
        &srv.client().get("/api/tracebox/v3/provenance/graph").expect("GET v3/provenance/graph"),
        "t3_21 provenance",
    );
    assert_provenance_graph_coherent(&graph, "t3_21");
}

/// t3_22: F13 (BYOVD & Sandboxed Persistence Baseline) x F23 (`edr-telemetry.com` Matrix)
#[test]
fn t3_22_byovd_persistence_and_edr_telemetry_matrix() {
    let srv = start_dedicated_server();

    let byovd = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/byovd").expect("GET v2/byovd"),
        "t3_22 byovd",
    );
    assert!(has_key_matching_with_value(&byovd, &["driver", "loldriver"]));
    assert!(has_key_matching_with_value(&byovd, &["wdac", "hvci"]));

    let scan = assert_json_ok(
        &srv.client().post_json("/api/tracebox/v3/persistence/scan", &json!({})).expect("POST persistence/scan"),
        "t3_22 pscan",
    );
    assert!(scan["entries"].is_array());

    let base = assert_json_ok(
        &srv.client()
            .request("POST", "/api/tracebox/v3/persistence/baseline", &[], None)
            .expect("POST persistence/baseline"),
        "t3_22 baseline",
    );
    assert_eq!(base["status"].as_str(), Some("baseline_locked"));
    assert!(
        srv.root_dir().join("data").join("persistence_baseline.json").is_file(),
        "persistence_baseline.json must be isolated inside srv.root_dir()/data"
    );

    let matrix = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t3_22 matrix",
    );
    assert!(collect_edr_categories(&matrix).len() >= 57);
    let m_lower = serde_json::to_string(&matrix).unwrap_or_default().to_ascii_lowercase();
    assert!(
        m_lower.contains("sysmon") || m_lower.contains("wazuh") || m_lower.contains("osquery"),
        "edr-telemetry missing baseline comparisons"
    );
}

/// t3_23: F15 (Provenance Graph) x F16 (Inline MLP Classifier)
#[test]
fn t3_23_provenance_graph_and_inline_mlp_classifier() {
    let srv = shared_server();

    let graph = assert_json_ok(
        &srv.client()
            .get("/api/tracebox/v3/provenance/graph?limit_chains=5")
            .expect("GET provenance?limit_chains=5"),
        "t3_23 graph",
    );
    assert_provenance_graph_coherent(&graph, "t3_23");
    assert!(graph["tainted_chains"].as_array().expect("tainted_chains").len() <= 5);

    let ai = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/ai/status").expect("GET v2/ai/status"),
        "t3_23 ai",
    );
    assert_non_empty_json_object(&ai, 2, "t3_23 ai");
    assert_all_numbers_non_negative_and_finite(&ai, "t3_23 ai");
    let lower = serde_json::to_string(&ai).unwrap_or_default().to_ascii_lowercase();
    assert!(lower.contains("mlp") || lower.contains("provenance"));
    let lat = find_num_by_keys(&ai, &["avg_latency_ms", "last_latency_ms", "inference_ms", "latency_ms"])
        .expect("ai/status missing latency");
    assert!(lat.is_finite() && (0.0..50.0).contains(&lat));
}

/// t3_24: F18 (Split-Proxy SSRF Enforcement) x F24 (Embedded Dashboard UI)
#[test]
fn t3_24_split_proxy_ssrf_and_embedded_dashboard_ui() {
    let srv = start_dedicated_server();

    let post = assert_json_ok_r5_clean(
        &srv.client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({ "enabled": true, "domains": ["example.com"] }),
            )
            .expect("POST split-proxy enable"),
        "t3_24 post",
    );
    let st = assert_json_ok_r5_clean(
        &srv.client().get("/api/mullvad/split-proxy").expect("GET split-proxy"),
        "t3_24 st",
    );

    let socks_addr = extract_proxy_addr(&st, &["socks5_port", "socks_port"], &["socks5_addr", "socks_addr"])
        .or_else(|| extract_proxy_addr(&post, &["socks5_port", "socks_port"], &["socks5_addr", "socks_addr"]))
        .expect("split-proxy missing socks5 port/addr");
    let http_addr = extract_proxy_addr(&st, &["http_port", "http_connect_port"], &["http_addr", "http_connect_addr"])
        .or_else(|| extract_proxy_addr(&post, &["http_port", "http_connect_port"], &["http_addr", "http_connect_addr"]))
        .expect("split-proxy missing http CONNECT port/addr");

    let timeout = Duration::from_secs(5);
    let _ = Socks5Probe::connect_greeting(&socks_addr, timeout).expect("SOCKS5 greeting");
    let rep = Socks5Probe::probe_connect_ipv4(&socks_addr, [169, 254, 169, 254], 80, timeout)
        .expect("SOCKS5 SSRF probe");
    assert_ne!(rep, 0x00, "SOCKS5 must reject metadata SSRF 169.254.169.254:80");

    let http_st = HttpConnectProbe::probe_connect(&http_addr, "169.254.169.254:80", timeout)
        .expect("HTTP CONNECT SSRF probe");
    assert!(http_st == 400 || http_st == 403, "HTTP CONNECT SSRF expected 400/403, got {http_st}");

    let root = srv.client().get("/").expect("GET /");
    assert_eq!(root.status, 200);
    let html = assert_resp_text_r5_clean(&root, "t3_24 html");
    assert_no_forbidden_palette_classes(&html).expect("html palette");
    let mut js_all = String::new();
    for p in extract_asset_paths(&html, ".js") {
        let r = srv.client().get(&p).expect("GET JS asset");
        assert_eq!(r.status, 200);
        let txt = assert_resp_text_r5_clean(&r, &p);
        assert_no_forbidden_palette_classes(&txt).expect("JS palette");
        js_all.push_str(&txt);
    }
    assert!(js_all.contains("/split-proxy") && js_all.contains("/api/mullvad"));
}

/// t3_25: F19 (`KernelSensorBackend` + Pre-Filter) x F20 (`bench --atomic`)
#[test]
fn t3_25_kernel_sensor_backend_and_bench_atomic() {
    let srv = start_dedicated_server();

    let s_before = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET sensor/status before"),
        "t3_25 before",
    );
    let eval_keys = ["evaluated", "events_evaluated", "total_evaluated", "prefilter_evaluated"];
    let drop_keys = ["dropped", "events_dropped", "filtered_out", "prefilter_dropped"];
    let eval0 = find_u64_by_keys(&s_before, &eval_keys).expect("sensor missing evaluated");
    let drop0 = find_u64_by_keys(&s_before, &drop_keys).expect("sensor missing dropped");
    assert!(drop0 <= eval0);

    let bench = assert_json_ok_r5_clean(
        &srv.client().post_json("/api/tracebox/v2/bench/atomic", &json!({})).expect("POST bench/atomic"),
        "t3_25 bench",
    );
    let det = find_num_by_keys(&bench, &["detection_pct", "detection_rate", "detection_rate_pct", "score_pct"])
        .expect("bench missing detection_pct");
    assert!(det > 0.0 && det <= 100.0);
    let fp = find_num_by_keys(&bench, &["fp", "fp_pct", "false_positives", "false_positive_pct"])
        .expect("bench missing fp");
    assert_eq!(fp, 0.0);
    let mttd = find_num_by_keys(&bench, &["mttd_ms", "avg_mttd_ms", "mean_ttd_ms"])
        .expect("bench missing mttd_ms");
    assert!(mttd.is_finite() && (0.0..250.0).contains(&mttd));
    let http_len = find_array_by_keys(&bench, &["techniques", "simulations", "results", "tests"])
        .expect("bench missing techniques")
        .len();
    assert!(http_len > 0);

    let s_after = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/sensor/status").expect("GET sensor/status after"),
        "t3_25 after",
    );
    let eval1 = find_u64_by_keys(&s_after, &eval_keys).expect("sensor after missing evaluated");
    let drop1 = find_u64_by_keys(&s_after, &drop_keys).expect("sensor after missing dropped");
    assert!(eval1 >= eval0 && drop1 <= eval1);

    let sandbox = TempDir::new().expect("create CLI sandbox");
    let cli = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("CLI bench --atomic --json");
    assert!(cli.success, "CLI bench failed: {}", cli.stderr);
    assert_no_r5_leaks(&cli.stdout).expect("CLI bench stdout R5");
    assert_no_r5_leaks(&cli.stderr).expect("CLI bench stderr R5");
    let cli_v: Value = serde_json::from_str(&cli.stdout).expect("parse CLI bench JSON");
    let cli_len = find_array_by_keys(&cli_v, &["techniques", "simulations", "results", "tests"])
        .expect("CLI bench missing techniques")
        .len();
    assert_eq!(cli_len, http_len);
}

/// t3_26: F22 (Sigma v2 Correlation Rules) x F23 (`edr-telemetry.com` Matrix & CLI Markdown)
#[test]
fn t3_26_sigma_v2_rules_and_edr_telemetry_matrix() {
    let srv = start_dedicated_server();

    let yaml = concat!(
        "title: T3 Event Count Correlation\n",
        "id: t3-sigma-v2-count-004\n",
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
    let add = srv
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
        .expect("POST v3/sigma/rules");
    let _ = assert_json_status_in_r5_clean(&add, &[200, 201], "t3_26 add");

    let tog = assert_json_ok_r5_clean(
        &srv.client()
            .post_json("/api/tracebox/v3/sigma/rules/t3-sigma-v2-count-004/toggle", &json!({}))
            .expect("POST toggle"),
        "t3_26 toggle",
    );
    assert_eq!(tog["rule"]["enabled"].as_bool(), Some(false));

    let sigma = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v3/sigma/status").expect("GET v3/sigma/status"),
        "t3_26 sigma",
    );
    assert!(sigma["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r["id"].as_str() == Some("t3-sigma-v2-count-004")));

    let matrix = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t3_26 matrix",
    );
    assert!(collect_edr_categories(&matrix).len() >= 57);
    let score = find_num_by_keys(&matrix, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("edr-telemetry missing score");
    assert!(score.is_finite() && score > 0.0 && score <= 100.0);

    let sandbox = TempDir::new().expect("create CLI sandbox");
    let md = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--markdown"])
        .expect("CLI telemetry --matrix --markdown");
    assert!(md.success, "CLI telemetry --markdown failed: {}", md.stderr);
    assert_no_r5_leaks(&md.stdout).expect("CLI markdown R5");
    assert_no_r5_leaks(&md.stderr).expect("CLI markdown stderr R5");
    assert!(md.stdout.contains('|') && md.stdout.contains("---"));
}

/// t3_27: F21 (Signed Forensic `.zip` Export) x F23 (`edr-telemetry.com` Cross-Check)
#[test]
fn t3_27_forensic_export_and_edr_telemetry_cross_check() {
    let srv = start_dedicated_server();

    let matrix = assert_json_ok_r5_clean(
        &srv.client().get("/api/tracebox/v2/edr-telemetry").expect("GET v2/edr-telemetry"),
        "t3_27 matrix",
    );
    assert!(collect_edr_categories(&matrix).len() >= 57);
    let score = find_num_by_keys(&matrix, &["weighted_score", "score_pct", "score", "coverage_score"])
        .expect("edr-telemetry missing score");
    assert!(score > 0.0 && score <= 100.0);

    let zip_resp = srv
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST v2/forensics/export");
    assert_eq!(zip_resp.status, 200);
    let report = verify_forensic_zip(&zip_resp.body).expect("verify_forensic_zip");
    assert!(report.entry_names.iter().any(|n| n == "detections.json"));
    assert!(report.entry_names.iter().any(|n| n == "timeline.html"));
    assert!(
        report
            .entry_names
            .iter()
            .filter(|n| n.ends_with(".json") && *n != "manifest.json")
            .count()
            >= 2
    );
    verify_zip_static_entries_r5_clean(&zip_resp.body, "t3_27 zip");
}
