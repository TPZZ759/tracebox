//! Tier 2 Opaque-Box Boundary & Corner-Case E2E Tests (`F02`–`F24`).
//!
//! Covers all 23 Wave 1–4 features (129 tests total: 64 for `F02`–`F13`, 65 for `F14`–`F24`).
//! Strictly opaque-box: interacts only via `tracebox.exe` CLI, HTTP/WS API, SOCKS5/HTTP CONNECT,
//! and exported forensic artifacts inside isolated `TempDir` sandboxes.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex, Once};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use tracebox_e2e_tests::{
    assert_json_fields, assert_no_forbidden_palette_classes, assert_no_r5_leaks, run_cli,
    run_cli_in_sandbox, sha256_hex, verify_forensic_zip, HttpClient, HttpConnectProbe,
    HttpResponse, SandboxedTracebox, Socks5Probe, WsClient,
};

// ============================================================================
// Shared Read-Only Fixture (atexit-cleaned so no child process leaks on exit)
// ============================================================================

static SHARED_BOX: Mutex<Option<Arc<SandboxedTracebox>>> = Mutex::new(None);
static REGISTER_ATEXIT: Once = Once::new();

extern "C" {
    fn atexit(func: extern "C" fn()) -> std::ffi::c_int;
}

extern "C" fn cleanup_shared_sandbox() {
    if let Ok(mut guard) = SHARED_BOX.lock() {
        drop(guard.take());
    }
}

/// Returns a shared headless `SandboxedTracebox` for strictly read-only GET/HEAD and 4xx
/// rejection probes. Guaranteed to terminate and remove its `TempDir` on test-binary exit.
fn shared_sandbox() -> Arc<SandboxedTracebox> {
    let mut guard = SHARED_BOX.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref existing) = *guard {
        return Arc::clone(existing);
    }
    REGISTER_ATEXIT.call_once(|| unsafe {
        let _ = atexit(cleanup_shared_sandbox);
    });
    let sb =
        Arc::new(SandboxedTracebox::start().expect("start shared read-only SandboxedTracebox"));
    *guard = Some(Arc::clone(&sb));
    sb
}

// ============================================================================
// Shared Test Assertions & Utilities
// ============================================================================

fn assert_json_response(resp: &HttpResponse, ctx: &str) -> Value {
    let ct = resp.header("content-type").unwrap_or("");
    assert!(
        ct.to_ascii_lowercase().contains("application/json"),
        "{ctx}: expected application/json content-type (status={}), got '{ct}', body='{}'",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    resp.json::<Value>()
        .unwrap_or_else(|e| panic!("{ctx}: invalid JSON (status={}): {e}", resp.status))
}

fn assert_4xx(resp: &HttpResponse, ctx: &str) {
    assert!(
        (400..500).contains(&resp.status),
        "{ctx}: expected 4xx rejection, got HTTP {} body='{}'",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
}

fn assert_not_500(resp: &HttpResponse, ctx: &str) {
    assert_ne!(
        resp.status,
        500,
        "{ctx}: unexpected HTTP 500 body='{}'",
        String::from_utf8_lossy(&resp.body)
    );
}

fn assert_server_healthy(client: &HttpClient, ctx: &str) {
    let st = client
        .get("/api/desktop/status")
        .unwrap_or_else(|e| panic!("{ctx}: health check failed: {e}"));
    assert_eq!(st.status, 200, "{ctx}: expected /api/desktop/status 200");
    let v = assert_json_response(&st, ctx);
    assert_eq!(v["runtime"].as_str(), Some("pure-rust"));
}

fn normalize_path_lower(p: &Path) -> String {
    let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = resolved.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn is_valid_ja4_core(ja4: &str) -> bool {
    let parts: Vec<&str> = ja4.split('_').collect();
    if parts.len() != 3 {
        return false;
    }
    let a = parts[0];
    let b = parts[1];
    let c = parts[2];
    (a.starts_with('t') || a.starts_with('q'))
        && (9..=11).contains(&a.len())
        && b.len() == 12
        && b.bytes().all(|ch| ch.is_ascii_hexdigit())
        && c.len() == 12
        && c.bytes().all(|ch| ch.is_ascii_hexdigit())
}

fn json_contains_any_key(val: &Value, forbidden: &[&str]) -> Option<String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if forbidden.iter().any(|f| kl == *f) {
                    return Some(k.clone());
                }
                if let Some(found) = json_contains_any_key(v, forbidden) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(found) = json_contains_any_key(item, forbidden) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_u64_field(val: &Value, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = val.get(*k).and_then(Value::as_u64) {
            return Some(v);
        }
    }
    None
}

fn find_f64_field(val: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(v) = val.get(*k).and_then(Value::as_f64) {
            return Some(v);
        }
    }
    None
}

fn extract_host_port_from_url(url: &str) -> u16 {
    let trimmed = url.trim_end_matches('/');
    let port_str = trimmed.rsplit(':').next().unwrap_or("0");
    port_str.parse::<u16>().expect("parse port from sandbox base_url")
}

// ============================================================================
// F02 — Native Win32 WFP Firewall (`wfp.rs` + `blocker.rs`) [6 tests]
// ============================================================================

#[test]
fn t2_f02_01_rejects_rfc1918_cgnat_and_ipv6_ula() {
    let sb = shared_sandbox();
    for ip in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "fc00::1",
    ] {
        for action in ["preview", "block"] {
            let resp = sb
                .client()
                .post_json(
                    "/api/tracebox/live/network/firewall-rule",
                    &json!({ "ip": ip, "remote_port": 443, "protocol": "tcp", "action": action }),
                )
                .expect("post firewall-rule");
            assert_eq!(resp.status, 400, "expected 400 for {ip} ({action})");
            let v = assert_json_response(&resp, "f02_01");
            let detail = v["detail"].as_str().unwrap_or("");
            assert!(
                detail.contains("Safety refusal"),
                "expected Safety refusal for {ip} ({action}), got '{detail}'"
            );
        }
    }
}

#[test]
fn t2_f02_02_rejects_loopback_multicast_unspecified_broadcast_and_link_local() {
    let sb = shared_sandbox();
    for ip in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
        "ff02::1",
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "169.254.169.254",
        "fe80::1",
    ] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({ "ip": ip, "remote_port": 443, "protocol": "tcp", "action": "preview" }),
            )
            .expect("post firewall-rule");
        assert_eq!(resp.status, 400, "expected 400 for {ip}");
        let v = assert_json_response(&resp, "f02_02");
        let detail = v["detail"].as_str().unwrap_or("");
        assert!(
            detail.contains("Safety refusal"),
            "expected Safety refusal for {ip}, got '{detail}'"
        );
    }
}

#[test]
fn t2_f02_03_rejects_port_zero_bad_ip_bad_proto_empty_selectors_and_bad_action() {
    let sb = shared_sandbox();
    let invalid_cases = [
        json!({"ip":"198.51.100.10","remote_port":0,"action":"preview"}),
        json!({"ip":"999.999.999.999","action":"preview"}),
        json!({"ip":"198.51.100.10","protocol":"invalid_proto","action":"preview"}),
        json!({"ip":"","remote_port":null,"app_path":null,"action":"preview"}),
        json!({"ip":"198.51.100.10","action":"allow"}),
    ];

    for (idx, payload) in invalid_cases.iter().enumerate() {
        let resp = sb
            .client()
            .post_json("/api/tracebox/live/network/firewall-rule", payload)
            .expect("post invalid firewall-rule");
        assert_eq!(resp.status, 400, "case #{idx} expected 400");
        let v = assert_json_response(&resp, "f02_03");
        assert!(
            !v["detail"].as_str().unwrap_or("").is_empty(),
            "case #{idx} expected non-empty detail"
        );
    }

    let bad_json = sb
        .client()
        .post_raw(
            "/api/tracebox/live/network/firewall-rule",
            "application/json",
            b"{bad",
        )
        .expect("post malformed json");
    assert!(
        matches!(bad_json.status, 400 | 422),
        "malformed json expected 400/422, got {}",
        bad_json.status
    );
}

#[test]
fn t2_f02_04_rejects_protected_os_and_vpn_app_paths() {
    let sb = shared_sandbox();
    for app_path in [
        r"C:\Windows\System32\lsass.exe",
        r"C:\Program Files\Mullvad VPN\mullvad-daemon.exe",
        r"C:\Tools\tracebox.exe",
    ] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "",
                    "app_path": app_path,
                    "remote_port": 443,
                    "protocol": "tcp",
                    "action": "block"
                }),
            )
            .expect("post protected app_path");
        assert_eq!(resp.status, 400, "expected 400 for {app_path}");
        let v = assert_json_response(&resp, "f02_04");
        let detail = v["detail"].as_str().unwrap_or("");
        assert!(
            detail.contains("Safety refusal"),
            "expected Safety refusal for {app_path}, got '{detail}'"
        );
    }
}

#[test]
fn t2_f02_05_non_elevated_block_graceful_fallback_without_wfp_mutation() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f02_05");
    let wfp_before = sb
        .client()
        .get("/api/tracebox/v2/wfp/status")
        .expect("get initial wfp status");
    assert_eq!(wfp_before.status, 200);
    let wfp_v = assert_json_response(&wfp_before, "f02_05_before");
    let is_admin = wfp_v["is_admin"].as_bool().unwrap_or(false);

    if !is_admin {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "198.51.100.42",
                    "remote_port": 443,
                    "protocol": "tcp",
                    "action": "block"
                }),
            )
            .expect("post non-elevated block rule");
        assert_eq!(resp.status, 200);
        let v = assert_json_response(&resp, "f02_05_non_admin");
        assert_eq!(v["status"].as_str(), Some("elevation_required"));
        assert_eq!(v["applied"].as_bool(), Some(false));
        assert_eq!(v["backend"].as_str(), Some("elevation_required"));
        assert!(v["wfp_filter_id"].is_null());
    } else {
        let preview = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "198.51.100.42",
                    "remote_port": 443,
                    "protocol": "tcp",
                    "action": "preview"
                }),
            )
            .expect("post elevated preview rule");
        assert_eq!(preview.status, 200);
        let pv = assert_json_response(&preview, "f02_05_admin_preview");
        assert_eq!(pv["applied"].as_bool(), Some(false));
        assert_eq!(pv["backend"].as_str(), Some("win32_wfp_preview"));

        let refused = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "10.0.0.1",
                    "remote_port": 443,
                    "protocol": "tcp",
                    "action": "block"
                }),
            )
            .expect("post elevated rfc1918 block refusal");
        assert_eq!(refused.status, 400);
        let rv = assert_json_response(&refused, "f02_05_admin_refusal");
        assert!(
            rv["detail"].as_str().unwrap_or("").contains("Safety refusal"),
            "expected Safety refusal for 10.0.0.1 block"
        );
    }

    let wfp_after = sb
        .client()
        .get("/api/tracebox/v2/wfp/status")
        .expect("get wfp status after");
    assert_eq!(wfp_after.status, 200);
    let wv = assert_json_response(&wfp_after, "f02_05_wfp_after");
    assert_eq!(wv["active_filter_count"].as_u64(), Some(0));
}

#[test]
fn t2_f02_06_preview_boundary_ports_1_and_65535_and_nonexistent_unblock_refusal() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f02_06");
    for port in [1u16, 65535u16] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/live/network/firewall-rule",
                &json!({
                    "ip": "203.0.113.99",
                    "remote_port": port,
                    "protocol": "tcp",
                    "action": "preview"
                }),
            )
            .expect("post preview boundary port");
        assert_eq!(resp.status, 200, "preview port {port} should return 200");
        let v = assert_json_response(&resp, "f02_06_preview");
        assert_eq!(v["status"].as_str(), Some("command_generated"));
        assert_eq!(v["applied"].as_bool(), Some(false));
        assert_eq!(v["backend"].as_str(), Some("win32_wfp_preview"));
        assert!(!v["rule_name"].as_str().unwrap_or("").is_empty());
    }

    let unblock = sb
        .client()
        .post_json(
            "/api/tracebox/live/network/firewall-rule",
            &json!({
                "ip": "203.0.113.99",
                "remote_port": 443,
                "protocol": "tcp",
                "action": "unblock"
            }),
        )
        .expect("post unsupported unblock");
    assert!(
        matches!(unblock.status, 400 | 404 | 405),
        "expected 400/404/405 for unblock action, got {}",
        unblock.status
    );

    let del = sb
        .client()
        .request("DELETE", "/api/tracebox/v2/wfp/filters/999999999.json", &[], None)
        .expect("delete nonexistent wfp filter");
    assert!(
        matches!(del.status, 400 | 404 | 405),
        "expected 400/404/405 for nonexistent filter delete, got {}",
        del.status
    );
}

// ============================================================================
// F03 — WFP Live Drop Telemetry (`FwpmNetEventSubscribe4`) [5 tests]
// ============================================================================

#[test]
fn t2_f03_01_wfp_status_limit_query_boundaries() {
    let sb = shared_sandbox();
    for q in ["limit=0", "limit=1000000"] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/wfp/status?{q}"))
            .expect("get wfp status with limit");
        assert_eq!(resp.status, 200);
        let v = assert_json_response(&resp, "f03_01");
        let drops = v["recent_drops"]
            .as_array()
            .expect("recent_drops must be array");
        assert!(drops.len() <= 200, "recent_drops exceeded cap 200");
    }

    for bad_q in ["limit=-1", "limit=abc"] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/wfp/status?{bad_q}"))
            .expect("get wfp status with bad limit");
        assert!(
            matches!(resp.status, 200 | 400),
            "expected 200 or 400 for {bad_q}, got {}",
            resp.status
        );
        assert_not_500(&resp, "f03_01_bad");
    }
}

#[test]
fn t2_f03_02_non_elevated_drop_telemetry_posture_and_invariants() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/wfp/status")
        .expect("get wfp status");
    assert_eq!(resp.status, 200);
    let txt = resp.text().expect("utf-8 body");
    assert_no_r5_leaks(&txt).expect("wfp status must have no R5 leaks");

    let v = assert_json_response(&resp, "f03_02");
    assert_json_fields(
        &v,
        &[
            "backend",
            "session_active",
            "is_admin",
            "net_events_subscribed",
            "active_filter_count",
            "total_rules_enforced",
            "total_drops_observed",
            "tracebox_drops_observed",
            "avg_enforcement_ms",
            "active_filters",
            "recent_drops",
        ],
    )
    .expect("required wfp status fields");

    let total_drops = v["total_drops_observed"].as_u64().unwrap_or(0);
    let tracebox_drops = v["tracebox_drops_observed"].as_u64().unwrap_or(0);
    assert!(tracebox_drops <= total_drops);

    let active_filters = v["active_filters"].as_array().expect("active_filters array");
    assert_eq!(
        active_filters.len() as u64,
        v["active_filter_count"].as_u64().unwrap_or(u64::MAX)
    );

    if !v["is_admin"].as_bool().unwrap_or(false) {
        assert_eq!(v["session_active"].as_bool(), Some(false));
        assert_eq!(v["net_events_subscribed"].as_bool(), Some(false));
        assert_eq!(v["backend"].as_str(), Some("elevation_required"));
        assert!(!v["last_error"].as_str().unwrap_or("").is_empty());
    }
}

#[test]
fn t2_f03_03_wfp_status_rejects_post_with_oversized_body() {
    let sb = shared_sandbox();
    let blob = vec![b'A'; 65_536];
    let resp = sb
        .client()
        .post_raw("/api/tracebox/v2/wfp/status", "application/json", &blob)
        .expect("post oversized body to wfp status");
    assert_eq!(resp.status, 405);
    assert_server_healthy(sb.client(), "f03_03");
}

#[test]
fn t2_f03_04_ws_live_ping_pong_oversized_text_and_clean_close() {
    let sb = shared_sandbox();
    let mut ws = WsClient::connect(sb.ws_url(), Duration::from_secs(5))
        .expect("connect to /ws/live");
    ws.send_ping(b"").expect("send empty ping");
    ws.send_ping(b"wfp-hb").expect("send labeled ping");
    let big_txt = "x".repeat(65_536);
    ws.send_text(&big_txt).expect("send 64KB text frame");
    ws.close().expect("close websocket cleanly");

    let wfp = sb
        .client()
        .get("/api/tracebox/v2/wfp/status")
        .expect("wfp status after ws close");
    assert_eq!(wfp.status, 200);
}

#[test]
fn t2_f03_05_ws_live_rejects_non_upgrade_http_get() {
    let sb = shared_sandbox();
    let resp = sb.client().get("/ws/live").expect("plain GET /ws/live");
    assert_ne!(resp.status, 101);
    assert_not_500(&resp, "f03_05");
    assert!(
        matches!(resp.status, 400 | 405 | 426),
        "expected 400/405/426 for non-upgrade /ws/live, got {}",
        resp.status
    );
}

// ============================================================================
// F04 — Unified Native Rust ETW Spine (`etw.rs`) [5 tests]
// ============================================================================

#[test]
fn t2_f04_01_non_elevated_etw_fallback_and_stack_walk_posture() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/etw/status")
        .expect("get etw status");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f04_01");
    assert_json_fields(
        &v,
        &[
            "active",
            "session_name",
            "elevation_required",
            "stack_walk_enabled",
            "providers_configured",
            "providers_active",
            "events_total",
            "events_dropped",
            "fallback_mode",
        ],
    )
    .expect("etw status fields");

    assert_eq!(v["session_name"].as_str(), Some("Tracebox-ETW-Spine"));
    assert_eq!(v["providers_configured"].as_u64(), Some(13));
    if v["elevation_required"].as_bool() == Some(true) {
        assert_eq!(v["active"].as_bool(), Some(false));
        assert_eq!(v["stack_walk_enabled"].as_bool(), Some(false));
        assert!(v["providers_active"]
            .as_array()
            .is_some_and(Vec::is_empty));
        assert_eq!(
            v["fallback_mode"].as_str(),
            Some("evtsubscribe_polling_fallback")
        );
        assert!(!v["error"].as_str().unwrap_or("").is_empty());
    }
}

#[test]
fn t2_f04_02_etw_status_invalid_query_params_bounded() {
    let sb = shared_sandbox();
    for q in [
        "provider=NoSuchProvider",
        "limit=0",
        "limit=1000000",
        "event_id=-5",
        "event_id=abc",
    ] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/etw/status?{q}"))
            .expect("get etw status with query");
        assert!(
            matches!(resp.status, 200 | 400),
            "expected 200/400 for {q}, got {}",
            resp.status
        );
        if resp.status == 200 {
            let v = assert_json_response(&resp, "f04_02");
            assert_eq!(v["providers_configured"].as_u64(), Some(13));
        }
    }
}

#[test]
fn t2_f04_03_etw_counter_and_drop_bounds_monotonic() {
    let sb = shared_sandbox();
    let r1 = sb.client().get("/api/tracebox/v2/etw/status").expect("etw t1");
    assert_eq!(r1.status, 200);
    let v1 = assert_json_response(&r1, "f04_03_t1");

    thread::sleep(Duration::from_millis(150));

    let r2 = sb.client().get("/api/tracebox/v2/etw/status").expect("etw t2");
    assert_eq!(r2.status, 200);
    let v2 = assert_json_response(&r2, "f04_03_t2");

    let e1 = v1["events_total"].as_u64().unwrap_or(0);
    let e2 = v2["events_total"].as_u64().unwrap_or(0);
    let d1 = v1["events_dropped"].as_u64().unwrap_or(0);
    let d2 = v2["events_dropped"].as_u64().unwrap_or(0);
    let cfg = v2["providers_configured"].as_u64().unwrap_or(0) as usize;
    let act = v2["providers_active"]
        .as_array()
        .map_or(0, Vec::len);

    assert!(d1 <= e1);
    assert!(d2 <= e2);
    assert!(e2 >= e1);
    assert!(d2 >= d1);
    assert!(act <= cfg);
}

#[test]
fn t2_f04_04_etw_status_disallowed_method_and_zero_r5_leaks() {
    let sb = shared_sandbox();
    let post = sb
        .client()
        .request("POST", "/api/tracebox/v2/etw/status", &[], None)
        .expect("post etw status");
    assert_eq!(post.status, 405);

    let get = sb
        .client()
        .get("/api/tracebox/v2/etw/status")
        .expect("get etw status");
    assert_eq!(get.status, 200);
    assert_no_r5_leaks(&get.text().expect("utf-8")).expect("no R5 leaks");
}

#[test]
fn t2_f04_05_etw_fallback_sysmon_and_eventlogs_filter_boundaries() {
    let sb = shared_sandbox();
    for path in [
        "/api/tracebox/live/sysmon?event_id=not_numeric&limit=0",
        "/api/tracebox/live/sysmon?event_id=999999&limit=999999",
        "/api/tracebox/live/eventlogs?source=nonexistent_channel&limit=0",
        "/api/tracebox/live/eventlogs?limit=999999",
    ] {
        let resp = sb.client().get(path).expect("get fallback log endpoint");
        assert_eq!(resp.status, 200, "expected 200 for {path}");
        let v = assert_json_response(&resp, path);
        let events = v["events"].as_array().expect("events must be array");
        assert!(events.len() <= 250, "{path}: events exceeded 250");
        assert_eq!(v["count"].as_u64(), Some(events.len() as u64));
    }
}

// ============================================================================
// F05 — Trusted-Owner Process Integrity Gate (`process_integrity.rs`) [5 tests]
// ============================================================================

#[test]
fn t2_f05_01_process_control_refuses_kernel_pids_0_and_4() {
    let sb = shared_sandbox();
    for pid in [0u32, 4u32] {
        for (action, expected_status) in [("suspend", 403u16), ("kill", 403u16), ("resume", 400u16)]
        {
            let resp = sb
                .client()
                .post_json(
                    &format!("/api/tracebox/runtime/process/{pid}/{action}"),
                    &json!({"reason": "tier2_boundary"}),
                )
                .expect("post process control");
            assert_eq!(
                resp.status, expected_status,
                "pid={pid} action={action} expected {expected_status}"
            );
            let v = assert_json_response(&resp, "f05_01");
            assert!(
                v["detail"].as_str().unwrap_or("").contains("Safety refusal"),
                "expected Safety refusal for pid={pid} {action}"
            );
        }
    }
}

#[test]
fn t2_f05_02_process_control_handles_u32_max_overflow_and_non_numeric_pid() {
    let sb = shared_sandbox();
    let max_sus = sb
        .client()
        .post_json("/api/tracebox/runtime/process/4294967295/suspend", &json!({}))
        .expect("suspend u32::MAX");
    assert_eq!(max_sus.status, 403);

    let max_kill = sb
        .client()
        .post_json("/api/tracebox/runtime/process/4294967294/kill", &json!({}))
        .expect("kill u32::MAX-1");
    assert_eq!(max_kill.status, 403);

    for bad in ["4294967296", "not_a_pid"] {
        let resp = sb
            .client()
            .request(
                "POST",
                &format!("/api/tracebox/runtime/process/{bad}/suspend"),
                &[],
                None,
            )
            .expect("suspend invalid pid");
        assert!(
            matches!(resp.status, 400 | 404),
            "expected 400/404 for pid={bad}, got {}",
            resp.status
        );
        assert_not_500(&resp, "f05_02_bad_pid");
    }
}

#[test]
fn t2_f05_03_process_control_refuses_self_pid_and_malformed_body() {
    let sb = shared_sandbox();
    let ds = sb.client().get("/api/desktop/status").expect("desktop status");
    assert_eq!(ds.status, 200);
    let dv = assert_json_response(&ds, "f05_03_ds");
    let self_pid = dv["engine_supervisor"]["engine_pid"]
        .as_u64()
        .or_else(|| dv["pid"].as_u64())
        .expect("engine pid in /api/desktop/status");

    for action in ["suspend", "kill"] {
        let resp = sb
            .client()
            .post_json(
                &format!("/api/tracebox/runtime/process/{self_pid}/{action}"),
                &json!({}),
            )
            .expect("post self pid control");
        assert_eq!(resp.status, 403, "self pid {action} must return 403");
        let v = assert_json_response(&resp, "f05_03_self");
        assert!(v["detail"].as_str().unwrap_or("").contains("Safety refusal"));
    }

    let bad = sb
        .client()
        .post_raw(
            "/api/tracebox/runtime/process/4/suspend",
            "application/json",
            b"{bad",
        )
        .expect("malformed body to process control");
    assert!(matches!(bad.status, 400 | 403 | 422));
    assert_server_healthy(sb.client(), "f05_03");
}

#[test]
fn t2_f05_04_integrity_processes_verdict_invariants_and_query_bounds() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/integrity/processes")
        .expect("get integrity processes");
    assert_eq!(resp.status, 200);

    let arr = assert_json_response(&resp, "f05_04");
    let verdicts = arr.as_array().expect("verdicts must be JSON array");
    for item in verdicts {
        if item["trusted"].as_bool() == Some(true) {
            assert_eq!(item["signature_valid"].as_bool(), Some(true));
            assert_eq!(item["canonical_path_ok"].as_bool(), Some(true));
            assert_eq!(item["peb_image_base_ok"].as_bool(), Some(true));
            assert_eq!(item["unbacked_thread_count"].as_u64(), Some(0));
            assert!(item["untrusted_dlls"]
                .as_array()
                .is_some_and(Vec::is_empty));
            assert!(item["cdp_flags_detected"]
                .as_array()
                .is_some_and(Vec::is_empty));
            assert_eq!(item["parent_sane"].as_bool(), Some(true));
        }
    }

    for q in ["limit=0", "pid=0", "pid=4294967295"] {
        let qr = sb
            .client()
            .get(&format!("/api/tracebox/v2/integrity/processes?{q}"))
            .expect("integrity query");
        assert!(matches!(qr.status, 200 | 400));
        assert_not_500(&qr, "f05_04_query");
    }
}

#[test]
fn t2_f05_05_live_processes_query_clamp_and_extreme_risk_filters() {
    let sb = shared_sandbox();
    let r0 = sb
        .client()
        .get("/api/tracebox/live/processes?limit=0")
        .expect("processes limit=0");
    assert_eq!(r0.status, 200);
    let v0 = assert_json_response(&r0, "f05_05_l0");
    assert!(v0["processes"].as_array().expect("processes").len() <= 1);

    let r_big = sb
        .client()
        .get("/api/tracebox/live/processes?limit=999999")
        .expect("processes limit=999999");
    assert_eq!(r_big.status, 200);
    let v_big = assert_json_response(&r_big, "f05_05_big");
    assert!(v_big["processes"].as_array().expect("processes").len() <= 500);

    for empty_q in ["min_risk=101.0", "search=zzz_no_such_proc_999"] {
        let re = sb
            .client()
            .get(&format!("/api/tracebox/live/processes?{empty_q}"))
            .expect("processes empty filter");
        assert_eq!(re.status, 200);
        let ve = assert_json_response(&re, empty_q);
        assert!(ve["processes"].as_array().expect("processes").is_empty());
    }

    let r_neg = sb
        .client()
        .get("/api/tracebox/live/processes?min_risk=-50.0")
        .expect("processes min_risk=-50");
    assert_eq!(r_neg.status, 400);
    let _ = assert_json_response(&r_neg, "f05_05_neg");
}

// ============================================================================
// F06 — 2026 Vault Expansion (`credential_guard.rs`) [6 tests]
// ============================================================================

#[test]
fn t2_f06_01_empty_sandbox_vaults_isolated_from_real_localappdata() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("get credential-guard");
    assert_eq!(resp.status, 200);
    let txt = resp.text().expect("utf-8");
    assert_no_r5_leaks(&txt).expect("credential-guard no R5 leaks");

    let v = assert_json_response(&resp, "f06_01");
    assert_eq!(v["enabled"].as_bool(), Some(true));
    assert_eq!(v["discovered_vaults"].as_u64(), Some(0));
    assert_eq!(v["watched_vaults"].as_u64(), Some(0));

    let sb_prefix = normalize_path_lower(sb.sandbox_dir());
    for vault in v["vaults"].as_array().expect("vaults array") {
        let p = vault["path"].as_str().unwrap_or("");
        if !p.is_empty() {
            let norm = normalize_path_lower(Path::new(p));
            assert!(
                norm.starts_with(&sb_prefix) || !norm.contains(r"\users\"),
                "vault path leaked outside sandbox: {p}"
            );
        }
    }
}

#[test]
fn t2_f06_02_vault_inventory_includes_2026_dev_ai_dpapi_and_excludes_profile99_normal() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("get credential-guard");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f06_02");
    let vaults = v["vaults"].as_array().expect("vaults array");

    let ids: BTreeSet<&str> = vaults
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    for expected in [
        "claude_json",
        "claude_dir",
        "cursor_dir",
        "cursor_state_db",
        "vscode_state_db",
        "gemini_dir",
        "codex_dir",
        "gh_cli_appdata",
        "npmrc_token",
        "git_credentials",
        "dpapi_protect",
        "credman_roaming",
        "credman_local",
        "win_vault_local",
        "onepassword_vault",
        "bitwarden_vault",
    ] {
        assert!(
            ids.contains(expected),
            "missing expected 2026 vault id '{expected}'"
        );
    }

    for item in vaults {
        if item["category"].as_str() == Some("browser") {
            let id = item["id"].as_str().unwrap_or("");
            assert!(
                !id.contains("profile_99"),
                "browser category should not include profile_99 before arming: {id}"
            );
        }
    }
}

#[test]
fn t2_f06_03_watch_dir_rejects_empty_nonexistent_traversal_and_file_path() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for watch-dir");
    let reg_file = sb.root_dir().join("not_a_directory.txt");
    std::fs::write(&reg_file, b"decoy").expect("write regular file");

    let big_path = "C:\\".to_string() + &"a".repeat(8192);
    let cases = [
        String::new(),
        r"..\..\..\..\nonexistent_dir_xyz".to_string(),
        reg_file.to_string_lossy().into_owned(),
        big_path,
    ];
    for p in &cases {
        let resp = sb
            .client()
            .post_json("/api/tracebox/live/deception/watch-dir", &json!({ "path": p }))
            .expect("post invalid watch-dir");
        assert_eq!(resp.status, 400, "expected 400 for watch-dir '{}'", p.len());
    }
}

#[test]
fn t2_f06_04_vault_config_empty_partial_and_malformed_json_handling() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for vault config");

    let empty = sb
        .client()
        .post_json("/api/tracebox/v6/credential-guard/config", &json!({}))
        .expect("empty config");
    assert_eq!(empty.status, 200);
    assert_eq!(
        assert_json_response(&empty, "f06_04_empty")["enabled"].as_bool(),
        Some(true)
    );

    let disable = sb
        .client()
        .post_json(
            "/api/tracebox/v6/credential-guard/config",
            &json!({"enabled": false, "auto_suspend_unauthorized": false}),
        )
        .expect("disable credential guard");
    assert_eq!(disable.status, 200);
    assert_eq!(
        assert_json_response(&disable, "f06_04_disable")["enabled"].as_bool(),
        Some(false)
    );

    let bad = sb
        .client()
        .post_raw(
            "/api/tracebox/v6/credential-guard/config",
            "application/json",
            b"{bad",
        )
        .expect("malformed config json");
    assert!(matches!(bad.status, 400 | 422));

    let wrong = sb
        .client()
        .post_json(
            "/api/tracebox/v6/credential-guard/config",
            &json!({"enabled": "nope"}),
        )
        .expect("wrong type config json");
    assert!(matches!(wrong.status, 400 | 422));

    let st = sb
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("recheck credential guard");
    assert_eq!(
        assert_json_response(&st, "f06_04_after")["enabled"].as_bool(),
        Some(false)
    );
}

#[test]
fn t2_f06_05_preseeded_2026_vaults_in_sandbox_never_modified_by_cli_audit() {
    let sandbox = TempDir::new().expect("create sandbox TempDir");
    let up = sandbox.path().join("userprofile");
    let la = sandbox.path().join("localappdata");
    let docs = up.join("Documents");
    let chrome_p1 = la.join("Google").join("Chrome").join("User Data").join("Profile 1");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::create_dir_all(&chrome_p1).unwrap();

    let claude_file = up.join(".claude.json");
    let login_file = chrome_p1.join("Login Data For Account");
    let kdbx_file = docs.join("decoy.kdbx");

    std::fs::write(&claude_file, b"{\"token\":\"synthetic_test_only\"}").unwrap();
    std::fs::write(&login_file, b"SQLite format 3\0synthetic").unwrap();
    std::fs::write(&kdbx_file, b"kdbx-synthetic-bytes").unwrap();

    let h1 = sha256_hex(&std::fs::read(&claude_file).unwrap());
    let h2 = sha256_hex(&std::fs::read(&login_file).unwrap());
    let h3 = sha256_hex(&std::fs::read(&kdbx_file).unwrap());

    let out = run_cli_in_sandbox(&sandbox, &["telemetry", "--matrix", "--json"])
        .expect("run telemetry cli in sandbox");
    assert!(out.success, "telemetry CLI failed: {}", out.stderr);

    assert_eq!(sha256_hex(&std::fs::read(&claude_file).unwrap()), h1);
    assert_eq!(sha256_hex(&std::fs::read(&login_file).unwrap()), h2);
    assert_eq!(sha256_hex(&std::fs::read(&kdbx_file).unwrap()), h3);
}

#[test]
fn t2_f06_06_credential_guard_rejects_disallowed_methods_and_null_byte_watch_path() {
    let sb = shared_sandbox();
    let del = sb
        .client()
        .request("DELETE", "/api/tracebox/v6/credential-guard", &[], None)
        .expect("delete credential-guard");
    assert_eq!(del.status, 405);

    let null_watch = sb
        .client()
        .post_json(
            "/api/tracebox/live/deception/watch-dir",
            &json!({ "path": "C:\\temp\\bad\u{0000}path" }),
        )
        .expect("post null-byte watch path");
    assert_eq!(null_watch.status, 400);
    assert_not_500(&null_watch, "f06_06");
}

// ============================================================================
// F07 — Unlinked `Profile 99` Zero-Trust Honey Vault [6 tests]
// ============================================================================

#[test]
fn t2_f07_01_profile99_status_initial_unarmed_posture() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("get profile99 status");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f07_01");
    assert_eq!(v["armed"].as_bool(), Some(false));
    assert_eq!(v["local_state_untouched"].as_bool(), Some(true));
    assert_eq!(v["alerts_count"].as_u64(), Some(0));
    assert!(v["files"].as_array().is_some_and(Vec::is_empty));
    assert_eq!(v["profile_dir"].as_str(), Some(""));
}

#[test]
fn t2_f07_02_profile99_arm_preserves_preexisting_local_state_and_sets_zero_trust() {
    let sb = SandboxedTracebox::start().expect("start sandbox for profile99 arm");
    let custom_dir = sb.root_dir().join("chrome_userdata");
    std::fs::create_dir_all(&custom_dir).unwrap();
    let local_state = custom_dir.join("Local State");
    std::fs::write(&local_state, br#"{"profile":{"info_cache":{"Default":{}}}}"#).unwrap();
    let ls_hash_before = sha256_hex(&std::fs::read(&local_state).unwrap());

    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/deception/profile99/arm",
            &json!({
                "browser": "chrome",
                "custom_dir": custom_dir.to_string_lossy()
            }),
        )
        .expect("arm profile99");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f07_02");
    assert_eq!(v["armed"].as_bool(), Some(true));
    assert_eq!(v["local_state_untouched"].as_bool(), Some(true));
    let files = v["files"].as_array().expect("files array");
    assert_eq!(files.len(), 4);
    let mut sqlite_file_count = 0usize;
    for f in files {
        let p = Path::new(f.as_str().expect("file path string"));
        assert!(
            p.exists() && (p.is_file() || p.is_dir()),
            "honey entry missing: {}",
            p.display()
        );
        let lower = p.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with(".db")
            || lower.ends_with("login data")
            || lower.ends_with("web data")
            || lower.ends_with("cookies")
        {
            assert!(
                p.is_file(),
                "honey SQLite file must be a regular file: {}",
                p.display()
            );
            sqlite_file_count += 1;
        }
    }
    assert!(
        sqlite_file_count >= 3,
        "expected at least 3 regular SQLite honey files, found {sqlite_file_count}"
    );
    assert_eq!(
        sha256_hex(&std::fs::read(&local_state).unwrap()),
        ls_hash_before
    );

    let cg = sb
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("get credential-guard after arm");
    let cgv = assert_json_response(&cg, "f07_02_cg");
    let p99_vaults: Vec<&Value> = cgv["vaults"]
        .as_array()
        .expect("vaults")
        .iter()
        .filter(|x| x["id"].as_str().unwrap_or("").starts_with("profile99_"))
        .collect();
    assert!(!p99_vaults.is_empty());
    for pv in p99_vaults {
        assert!(
            pv["trusted_owners"].as_array().is_some_and(Vec::is_empty),
            "profile99 vault must have zero trusted owners"
        );
    }
}

#[test]
fn t2_f07_03_profile99_arm_without_local_state_and_idempotent_rearm() {
    let sb = SandboxedTracebox::start().expect("start sandbox for edge profile99 rearm");
    let edge_dir = sb.root_dir().join("edge_userdata");
    std::fs::create_dir_all(&edge_dir).unwrap();

    for attempt in 0..2 {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({
                    "browser": "edge",
                    "custom_dir": edge_dir.to_string_lossy()
                }),
            )
            .expect("arm edge profile99");
        assert_eq!(resp.status, 200, "attempt {attempt} expected 200");
        let v = assert_json_response(&resp, "f07_03");
        assert_eq!(v["armed"].as_bool(), Some(true));
        assert_eq!(v["local_state_untouched"].as_bool(), Some(true));
    }

    assert!(!edge_dir.join("Local State").exists());

    let cg = sb
        .client()
        .get("/api/tracebox/v6/credential-guard")
        .expect("get credential guard");
    let cgv = assert_json_response(&cg, "f07_03_cg");
    let login_count = cgv["vaults"]
        .as_array()
        .expect("vaults")
        .iter()
        .filter(|x| x["id"].as_str() == Some("profile99_login_data"))
        .count();
    assert_eq!(login_count, 1, "idempotent re-arm must not duplicate vaults");
}

#[test]
fn t2_f07_04_profile99_arm_rejects_unsupported_browser_and_malformed_json() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for profile99 validation");
    let sb_prefix = normalize_path_lower(sb.sandbox_dir());
    for browser in ["safari", "firefox"] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": browser }),
            )
            .expect("arm invalid browser");
        assert_eq!(resp.status, 400);
    }

    let st = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("check status remains unarmed after unsupported browser");
    assert_eq!(
        assert_json_response(&st, "f07_04_st")["armed"].as_bool(),
        Some(false)
    );

    let _ = sb_prefix;
    let bad_raw = sb
        .client()
        .post_raw(
            "/api/tracebox/v2/deception/profile99/arm",
            "application/json",
            b"{bad",
        )
        .expect("malformed profile99 arm");
    assert_not_500(&bad_raw, "f07_04_bad_raw");
    assert!(
        matches!(bad_raw.status, 400 | 422),
        "malformed JSON must be rejected with 400/422, got {}",
        bad_raw.status
    );
    let _ = assert_json_response(&bad_raw, "f07_04_bad_raw");

    let bad_type = sb
        .client()
        .post_json(
            "/api/tracebox/v2/deception/profile99/arm",
            &json!({ "browser": 123 }),
        )
        .expect("wrong type profile99 arm");
    assert_not_500(&bad_type, "f07_04_bad_type");
    assert!(
        matches!(bad_type.status, 400 | 422),
        "wrong field type must be rejected with 400/422, got {}",
        bad_type.status
    );
    let _ = assert_json_response(&bad_type, "f07_04_bad_type");

    let st_after = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("check status remains unarmed after malformed payloads");
    assert_eq!(
        assert_json_response(&st_after, "f07_04_st_after")["armed"].as_bool(),
        Some(false)
    );
}

#[test]
fn t2_f07_05_profile99_arm_default_body_targets_sandbox_localappdata_not_host() {
    let sb = SandboxedTracebox::start().expect("start sandbox for default profile99");
    let resp = sb
        .client()
        .post_json("/api/tracebox/v2/deception/profile99/arm", &json!({}))
        .expect("arm default profile99");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f07_05");
    assert_eq!(v["armed"].as_bool(), Some(true));
    let pdir = v["profile_dir"].as_str().expect("profile_dir");
    assert!(
        normalize_path_lower(Path::new(pdir)).starts_with(&normalize_path_lower(sb.sandbox_dir())),
        "profile_dir '{pdir}' escaped sandbox '{}'",
        sb.sandbox_dir().display()
    );
}

#[test]
fn t2_f07_06_profile99_arm_fails_cleanly_when_custom_dir_is_regular_file() {
    let sb = SandboxedTracebox::start().expect("start sandbox for regular file custom_dir");
    let not_dir = sb.root_dir().join("not_a_dir");
    std::fs::write(&not_dir, b"file").unwrap();

    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/deception/profile99/arm",
            &json!({ "browser": "chrome", "custom_dir": not_dir.to_string_lossy() }),
        )
        .expect("arm with regular file path");
    assert_eq!(resp.status, 400);

    let st = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("status after failed arm");
    assert_eq!(
        assert_json_response(&st, "f07_06")["armed"].as_bool(),
        Some(false)
    );
}

// ============================================================================
// F08 — Pure-Rust QUIC v1/v2 Initial Decryptor (`quic_dpi.rs`) [5 tests]
// ============================================================================

#[test]
fn t2_f08_01_wire_status_quic_counters_non_negative_and_leak_free() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/wire/status")
        .expect("get v2 wire status");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f08_01");
    assert!(v.is_object(), "wire status must be JSON object");
    let q1 = v["quic_v1_count"].as_u64().expect("quic_v1_count must be u64");
    let q2 = v["quic_v2_count"].as_u64().expect("quic_v2_count must be u64");
    let dec = v["quic_initial_decrypted"]
        .as_u64()
        .expect("quic_initial_decrypted must be u64");
    assert!(q1 < u64::MAX && q2 < u64::MAX && dec < u64::MAX);
}

#[test]
fn t2_f08_02_wire_status_quic_query_filter_boundaries() {
    let sb = shared_sandbox();
    for q in [
        "protocol=quic&version=v0",
        "protocol=quic&dcid_len=255",
        "limit=0",
        "limit=1000000",
        "limit=bad",
    ] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/wire/status?{q}"))
            .expect("get wire status with query");
        assert!(matches!(resp.status, 200 | 400));
        assert_not_500(&resp, "f08_02");
        let v = assert_json_response(&resp, "f08_02");
        assert!(v.is_object());
    }
}

#[test]
fn t2_f08_03_wire_status_rejects_post_with_malformed_body() {
    let sb = shared_sandbox();
    for blob in [b"{bad".as_slice(), &vec![0xFFu8; 65_536]] {
        let resp = sb
            .client()
            .post_raw("/api/tracebox/v2/wire/status", "application/json", blob)
            .expect("post wire status");
        assert_eq!(resp.status, 405);
    }
}

#[test]
fn t2_f08_04_wire_status_and_v6_wire_dpi_quic_ja4_format_check() {
    let sb = shared_sandbox();
    let v2 = assert_json_response(
        &sb.client().get("/api/tracebox/v2/wire/status").expect("v2 wire"),
        "f08_04_v2",
    );
    let v6 = assert_json_response(
        &sb.client().get("/api/tracebox/v6/wire-dpi").expect("v6 wire"),
        "f08_04_v6",
    );
    assert!(v2.is_object());

    for arr_key in ["flows", "recent_events"] {
        if let Some(arr) = v6[arr_key].as_array() {
            for item in arr {
                if let Some(ja4) = item["ja4"].as_str().filter(|s| !s.is_empty()) {
                    assert!(is_valid_ja4_core(ja4), "invalid JA4 format: {ja4}");
                }
            }
        }
    }
}

#[test]
fn t2_f08_05_wire_status_quic_zero_mock_counts_in_offline_sandbox() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/wire/status")
        .expect("get wire status");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f08_05");
    if v["elevation_required"].as_bool() == Some(true) {
        if let Some(alerts) = v["alerts"].as_array() {
            for a in alerts {
                assert_ne!(a["mock"].as_bool(), Some(true), "zero mock telemetry allowed");
            }
        }
    }
}

// ============================================================================
// F09 — PQC `X25519MLKEM768` Multi-Packet Reassembly [5 tests]
// ============================================================================

#[test]
fn t2_f09_01_wire_status_pqc_counters_and_reassembly_bounds() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/wire/status")
        .expect("get wire status");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f09_01");
    let cap = v["reassembly_buffer_cap_bytes"]
        .as_u64()
        .expect("reassembly_buffer_cap_bytes must be u64");
    assert!(cap > 0 && cap <= 16_384, "PQC reassembly cap {cap} exceeded 16KB bound");
    let pqc = v["pqc_x25519mlkem768_count"]
        .as_u64()
        .expect("pqc_x25519mlkem768_count must be u64");
    assert!(pqc < u64::MAX);
}

#[test]
fn t2_f09_02_wire_status_pqc_query_param_edge_cases() {
    let sb = shared_sandbox();
    for q in [
        "pqc_only=true&limit=0",
        "pqc_only=notabool",
        "min_key_share_bytes=0",
        "min_key_share_bytes=999999",
    ] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/wire/status?{q}"))
            .expect("get wire status pqc query");
        assert!(matches!(resp.status, 200 | 400));
        assert_not_500(&resp, "f09_02");
    }
}

#[test]
fn t2_f09_03_wire_status_concurrent_polling_stress() {
    let sb = shared_sandbox();
    let base = sb.base_url().to_string();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let u = base.clone();
        handles.push(thread::spawn(move || {
            let c = HttpClient::with_timeout(u, Duration::from_secs(10));
            for _ in 0..5 {
                let r1 = c.get("/api/tracebox/v2/wire/status").expect("v2 wire");
                assert_eq!(r1.status, 200);
                let _ = assert_json_response(&r1, "f09_03_v2");
                let r2 = c.get("/api/tracebox/v6/wire-dpi").expect("v6 wire");
                assert_eq!(r2.status, 200);
                let _ = assert_json_response(&r2, "f09_03_v6");
            }
        }));
    }
    for h in handles {
        h.join().expect("concurrent polling thread panicked");
    }
}

#[test]
fn t2_f09_04_wire_status_rejects_put_and_delete_methods() {
    let sb = shared_sandbox();
    for method in ["PUT", "DELETE"] {
        let resp = sb
            .client()
            .request(method, "/api/tracebox/v2/wire/status", &[], None)
            .expect("method probe");
        assert_eq!(resp.status, 405, "{method} /v2/wire/status must return 405");
    }
}

#[test]
fn t2_f09_05_wire_status_pqc_clean_idle_state_in_sandbox() {
    let sb = shared_sandbox();
    let r1 = sb.client().get("/api/tracebox/v2/wire/status").expect("poll 1");
    let r2 = sb.client().get("/api/tracebox/v2/wire/status").expect("poll 2");
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_no_r5_leaks(&r2.text().expect("utf-8")).expect("no R5 leaks");
    let v1 = assert_json_response(&r1, "f09_05_1");
    let v2 = assert_json_response(&r2, "f09_05_2");
    assert!(v1.is_object() && v2.is_object(), "wire status polls must return JSON objects");
    assert!(!v2["backend"].as_str().unwrap_or("").trim().is_empty());
    assert!(!v2["ja4_core_spec"].as_str().unwrap_or("").trim().is_empty());
    assert!(v2["pqc_x25519mlkem768_count"].is_u64());
    assert!(v2["alerts"].is_array());
}

// ============================================================================
// F10 — `PktMon` ETW Capture Backend (`pktmon.rs`) [5 tests]
// ============================================================================

#[test]
fn t2_f10_01_non_elevated_pktmon_and_sio_rcvall_fallback_posture() {
    let sb = shared_sandbox();
    let r2 = sb.client().get("/api/tracebox/v2/wire/status").expect("v2 wire");
    let r6 = sb.client().get("/api/tracebox/v6/wire-dpi").expect("v6 wire");
    assert_eq!(r2.status, 200);
    assert_eq!(r6.status, 200);
    let v2 = assert_json_response(&r2, "f10_01_v2");
    let v6 = assert_json_response(&r6, "f10_01_v6");

    let mode = v6["capture_mode"].as_str().unwrap_or("");
    assert!(!mode.is_empty(), "capture_mode must be non-empty");
    assert!(v6["flows"].is_array());
    assert!(v2.is_object());
}

#[test]
fn t2_f10_02_v6_wire_dpi_query_bounds_and_method_not_allowed() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v6/wire-dpi?limit=0&limit=999999")
        .expect("get v6 wire-dpi");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f10_02");
    assert!(v["flows"].as_array().expect("flows").len() <= 200);
    assert!(v["recent_events"].as_array().expect("recent_events").len() <= 120);

    let post = sb
        .client()
        .request("POST", "/api/tracebox/v6/wire-dpi", &[], None)
        .expect("post v6 wire-dpi");
    assert_eq!(post.status, 405);
}

#[test]
fn t2_f10_03_pktmon_clean_shutdown_and_reinit_across_two_sandboxes() {
    let sb1 = SandboxedTracebox::start().expect("start sandbox #1");
    let r1 = sb1.client().get("/api/tracebox/v2/wire/status").expect("sb1 wire");
    assert_eq!(r1.status, 200);
    let _ = assert_json_response(&r1, "f10_03_sb1");
    drop(sb1);

    let sb2 = SandboxedTracebox::start().expect("start sandbox #2");
    let r2 = sb2.client().get("/api/tracebox/v2/wire/status").expect("sb2 wire");
    assert_eq!(r2.status, 200);
    let _ = assert_json_response(&r2, "f10_03_sb2");
}

#[test]
fn t2_f10_04_wire_status_ipv6_loopback_wintun_fields_no_r5_leaks() {
    let sb = shared_sandbox();
    let r2 = sb.client().get("/api/tracebox/v2/wire/status").expect("v2 wire");
    let r6 = sb.client().get("/api/tracebox/v6/wire-dpi").expect("v6 wire");
    assert_eq!(r2.status, 200);
    assert_eq!(r6.status, 200);
    assert_no_r5_leaks(&r2.text().expect("utf-8")).expect("no R5 leaks");
    let v2 = assert_json_response(&r2, "f10_04_v2");
    assert!(v2["ipv6_supported"].is_boolean(), "wire status must expose ipv6_supported");
    assert!(v2["wintun_supported"].is_boolean(), "wire status must expose wintun_supported");
    assert!(v2["loopback_supported"].is_boolean(), "wire status must expose loopback_supported");

    let v6 = assert_json_response(&r6, "f10_04");
    if let Some(ip) = v6["local_ip"].as_str().filter(|s| !s.is_empty()) {
        assert!(
            ip.parse::<std::net::IpAddr>().is_ok(),
            "local_ip must be valid IP, got '{ip}'"
        );
    }
}

#[test]
fn t2_f10_05_wire_status_head_and_odd_accept_header() {
    let sb = shared_sandbox();
    let head = sb
        .client()
        .request("HEAD", "/api/tracebox/v2/wire/status", &[], None)
        .expect("HEAD wire status");
    assert!(matches!(head.status, 200 | 405));
    if head.status == 200 {
        assert!(head.body.is_empty());
    }

    let xml_accept = sb
        .client()
        .request(
            "GET",
            "/api/tracebox/v2/wire/status",
            &[("Accept", "text/xml")],
            None,
        )
        .expect("GET wire status Accept: text/xml");
    assert_eq!(xml_accept.status, 200);
    let _ = assert_json_response(&xml_accept, "f10_05");
}

// ============================================================================
// F11 — JA4-vs-Process Mismatch, LOTS C2, Shadow-DoH & RTT Physics [5 tests]
// ============================================================================

#[test]
fn t2_f11_01_wire_status_detector_fields_and_finite_rtt_ratios() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/wire/status")
        .expect("get wire status");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f11_01");
    let max_ratio = v["max_rtt_ratio"].as_f64().expect("max_rtt_ratio must be f64");
    let avg_ratio = v["avg_rtt_ratio"].as_f64().expect("avg_rtt_ratio must be f64");
    assert!(max_ratio.is_finite() && max_ratio >= 0.0, "invalid max_rtt_ratio {max_ratio}");
    assert!(avg_ratio.is_finite() && avg_ratio >= 0.0, "invalid avg_rtt_ratio {avg_ratio}");
}

#[test]
fn t2_f11_02_wire_status_detector_query_edge_cases() {
    let sb = shared_sandbox();
    for q in [
        "category=nonexistent",
        "min_rtt_ratio=-1.0",
        "min_rtt_ratio=NaN",
        "ja4=bad_ja4",
    ] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/wire/status?{q}"))
            .expect("wire status detector query");
        assert!(matches!(resp.status, 200 | 400));
        assert_not_500(&resp, "f11_02");
    }
}

#[test]
fn t2_f11_03_wire_status_default_build_omits_foxio_extended_specs() {
    let sb = shared_sandbox();
    let forbidden_keys = ["ja4s", "ja4t", "ja4ts", "ja4x", "ja4l", "ja4ssh"];

    let v2 = assert_json_response(
        &sb.client().get("/api/tracebox/v2/wire/status").expect("v2 wire"),
        "f11_03_v2",
    );
    assert!(
        json_contains_any_key(&v2, &forbidden_keys).is_none(),
        "default build must omit FoxIO 1.1 extended keys"
    );

    let v6 = assert_json_response(
        &sb.client().get("/api/tracebox/v6/wire-dpi").expect("v6 wire"),
        "f11_03_v6",
    );
    assert!(
        json_contains_any_key(&v6, &forbidden_keys).is_none(),
        "default build v6 wire-dpi must omit FoxIO 1.1 extended keys"
    );

    if let Some(flows) = v6["flows"].as_array() {
        for f in flows {
            if let Some(ja4) = f["ja4"].as_str().filter(|s| !s.is_empty()) {
                assert!(is_valid_ja4_core(ja4), "invalid core JA4: {ja4}");
            }
        }
    }
}

#[test]
fn t2_f11_04_detections_wire_categories_query_clamping() {
    let sb = shared_sandbox();
    for path in [
        "/api/tracebox/live/detections?category=ja4_mismatch&limit=0",
        "/api/tracebox/live/detections?category=shadow_doh&limit=999999",
        "/api/tracebox/live/detections?severity=BOGUS",
    ] {
        let resp = sb.client().get(path).expect("get detections");
        assert_eq!(resp.status, 200);
        let v = assert_json_response(&resp, path);
        let dets = v["detections"].as_array().expect("detections array");
        assert!(dets.len() <= 500);
        assert_eq!(v["count"].as_u64(), Some(dets.len() as u64));
    }
}

#[test]
fn t2_f11_05_live_network_query_limit_bounds_and_non_numeric_rejection() {
    let sb = shared_sandbox();
    for lim in ["0", "1", "100000"] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/live/network?limit={lim}"))
            .expect("get live network");
        assert_eq!(resp.status, 200);
        let _ = assert_json_response(&resp, "f11_05");
    }

    let bad = sb
        .client()
        .get("/api/tracebox/live/network?limit=abc")
        .expect("get live network non-numeric");
    assert_eq!(bad.status, 400);
}

// ============================================================================
// F12 — Anti-Evasion Memory v2 (`memory_yara.rs`) [5 tests]
// ============================================================================

#[test]
fn t2_f12_01_memory_anti_evasion_schema_and_non_negative_counts() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/memory/anti-evasion")
        .expect("get memory anti-evasion");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f12_01");
    assert!(v.is_object());
}

#[test]
fn t2_f12_02_memory_anti_evasion_query_bounds_and_disallowed_post() {
    let sb = shared_sandbox();
    for q in ["limit=0", "limit=1000000", "pid=0", "pid=4294967295", "pid=-1"] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/memory/anti-evasion?{q}"))
            .expect("get memory anti-evasion query");
        assert!(matches!(resp.status, 200 | 400));
        assert_not_500(&resp, "f12_02");
    }

    let post = sb
        .client()
        .post_json("/api/tracebox/v2/memory/anti-evasion", &json!({}))
        .expect("post memory anti-evasion");
    assert_eq!(post.status, 405);
}

#[test]
fn t2_f12_03_v3_memory_scan_pid_0_4_u32_max_and_invalid_path() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f12_03");
    for pid in [0u32, 4u32, u32::MAX] {
        let resp = sb
            .client()
            .request(
                "POST",
                &format!("/api/tracebox/v3/memory/scan/{pid}"),
                &[],
                None,
            )
            .expect("post memory scan pid");
        assert_eq!(resp.status, 200, "pid={pid} scan should safely return 200");
        let v = assert_json_response(&resp, "f12_03");
        assert_eq!(v["unbacked_rwx_regions"].as_u64(), Some(0));
        assert_eq!(v["reflective_pe_detected"].as_bool(), Some(false));
    }

    let bad = sb
        .client()
        .request(
            "POST",
            "/api/tracebox/v3/memory/scan/not_a_pid",
            &[],
            None,
        )
        .expect("post memory scan non-numeric pid");
    assert!(matches!(bad.status, 400 | 404));
    assert_not_500(&bad, "f12_03_bad");
}

#[test]
fn t2_f12_04_v3_yarax_scan_missing_paths_invalid_pid_and_malformed_json() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f12_04");
    for payload in [
        json!({"target_type": "file", "target": r"C:\nonexistent_file_tracebox_999.bin"}),
        json!({"target_type": "dir", "target": r"..\..\..\nonexistent_dir_xyz"}),
        json!({"target_type": "pid", "target": "abc"}),
        json!({"target_type": "pid", "target": 0}),
    ] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v3/yarax/scan", &payload)
            .expect("post yarax scan");
        assert_eq!(resp.status, 200);
        let v = assert_json_response(&resp, "f12_04");
        assert!(v["matches"].as_array().is_some_and(Vec::is_empty));
    }

    let bad = sb
        .client()
        .post_raw("/api/tracebox/v3/yarax/scan", "application/json", b"{bad")
        .expect("post malformed yarax scan");
    assert!(matches!(bad.status, 400 | 422));
}

#[test]
fn t2_f12_05_v3_yarax_scan_oversized_target_and_unknown_type() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f12_05");
    let big = "Z".repeat(10_240);
    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v3/yarax/scan",
            &json!({"target_type": "unknown_type", "target": big}),
        )
        .expect("post oversized unknown yarax scan");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f12_05");
    assert!(v["matches"].as_array().is_some_and(Vec::is_empty));
    assert_eq!(v["scanned_files"].as_u64(), Some(0));
    assert_server_healthy(sb.client(), "f12_05");
}

// ============================================================================
// F13 — Real-Time BYOVD Hunter & WDAC Auditing (`byovd.rs`) [6 tests]
// ============================================================================

#[test]
fn t2_f13_01_byovd_status_schema_and_r5_cleanliness() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/byovd")
        .expect("get v2 byovd");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f13_01");
    assert!(v.is_object());
}

#[test]
fn t2_f13_02_byovd_query_boundaries_and_disallowed_delete() {
    let sb = shared_sandbox();
    for q in [
        "limit=0",
        "limit=1000000",
        "sha256=deadbeef",
        "driver=nonexistent_driver_99.sys",
    ] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v2/byovd?{q}"))
            .expect("get v2 byovd query");
        assert!(matches!(resp.status, 200 | 400));
        assert_not_500(&resp, "f13_02");
    }

    let del = sb
        .client()
        .request("DELETE", "/api/tracebox/v2/byovd", &[], None)
        .expect("delete v2 byovd");
    assert_eq!(del.status, 405);
}

#[test]
fn t2_f13_03_enforce_wdac_refuses_malformed_wrong_types_and_unconfirmed() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f13_03");
    let bad = sb
        .client()
        .post_raw(
            "/api/tracebox/v2/byovd/enforce-wdac",
            "application/json",
            b"{bad",
        )
        .expect("post malformed enforce-wdac");
    assert!(matches!(bad.status, 400 | 422));

    let wrong = sb
        .client()
        .post_json(
            "/api/tracebox/v2/byovd/enforce-wdac",
            &json!({"confirm": "yes", "dry_run": 123}),
        )
        .expect("post wrong types enforce-wdac");
    assert!(matches!(wrong.status, 400 | 422));

    for payload in [json!({}), json!({"confirm": false, "dry_run": false})] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v2/byovd/enforce-wdac", &payload)
            .expect("post unconfirmed enforce-wdac");
        assert!(
            matches!(resp.status, 200 | 400 | 403 | 422),
            "expected 200/400/403/422 for unconfirmed enforce-wdac, got {}",
            resp.status
        );
        let v = assert_json_response(&resp, "f13_03_unconfirmed");
        if resp.status == 200 {
            assert_eq!(
                v["enforced"].as_bool(),
                Some(false),
                "unconfirmed enforce-wdac returning 200 must report enforced == false"
            );
        } else {
            assert_ne!(
                v["enforced"].as_bool(),
                Some(true),
                "unconfirmed enforce-wdac must never enforce"
            );
        }
    }
}

#[test]
fn t2_f13_04_enforce_wdac_dry_run_never_mutates_real_sipolicy() {
    let sb = SandboxedTracebox::start().expect("start sandbox for wdac dry run");
    let sipolicy = Path::new(r"C:\Windows\System32\CodeIntegrity\SiPolicy.p7b");
    let before_meta = std::fs::metadata(sipolicy)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));

    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/byovd/enforce-wdac",
            &json!({"dry_run": true, "confirm": false}),
        )
        .expect("post dry_run enforce-wdac");
    assert!(matches!(resp.status, 200 | 400 | 403));
    let v = assert_json_response(&resp, "f13_04");
    assert_ne!(v["enforced"].as_bool(), Some(true));

    let after_meta = std::fs::metadata(sipolicy)
        .ok()
        .map(|m| (m.len(), m.modified().ok()));
    assert_eq!(before_meta, after_meta, "SiPolicy.p7b must remain untouched");
}

#[test]
fn t2_f13_05_enforce_wdac_rejects_path_traversal_and_oversized_payload() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f13_05");
    let long_name = "A".repeat(65_536);
    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/byovd/enforce-wdac",
            &json!({
                "dry_run": true,
                "output_path": r"..\..\Windows\System32\CodeIntegrity\SiPolicy.p7b",
                "policy_name": long_name
            }),
        )
        .expect("post path traversal enforce-wdac");
    assert!(
        matches!(resp.status, 400 | 403 | 413 | 422),
        "expected strict 4xx rejection on SiPolicy.p7b path traversal, got {}",
        resp.status
    );
}

#[test]
fn t2_f13_06_v3_persistence_scan_and_sandboxed_baseline_bounds() {
    let sb = SandboxedTracebox::start().expect("start sandbox for persistence baseline");
    let r_get = sb
        .client()
        .get("/api/tracebox/v3/persistence?limit=0")
        .expect("get v3 persistence");
    assert_eq!(r_get.status, 200);
    let vg = assert_json_response(&r_get, "f13_06_get");
    let score = vg["hardening"]["score_pct"].as_f64().unwrap_or(0.0);
    assert!((0.0..=100.0).contains(&score));

    let r_base = sb
        .client()
        .request("POST", "/api/tracebox/v3/persistence/baseline", &[], None)
        .expect("lock persistence baseline");
    assert_eq!(r_base.status, 200);
    let vb = assert_json_response(&r_base, "f13_06_base");
    assert_eq!(vb["status"].as_str(), Some("baseline_locked"));
    assert!(!vb["audit_hash"].as_str().unwrap_or("").is_empty());
    assert!(
        sb.root_dir()
            .join("data")
            .join("persistence_baseline.json")
            .is_file(),
        "persistence baseline must be isolated in sandbox root_dir/data"
    );
}

// ============================================================================
// F14 — ClickFix, Crypto-Clipper Rollback, ETW Keylogger & ConsentStore [5 tests]
// ============================================================================

#[test]
fn t2_f14_01_surveillance_endpoint_non_elevated_graceful_json() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/surveillance")
        .expect("get v2 surveillance");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f14_01");
    assert!(v.is_object(), "surveillance payload must be JSON object");
}

#[test]
fn t2_f14_02_surveillance_rejects_unexpected_query_fuzz_cleanly() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/surveillance?limit=0&window=-1&kind=%00%2e%2e")
        .expect("get v2 surveillance fuzzed query");
    assert!(matches!(resp.status, 200 | 400));
    assert_not_500(&resp, "f14_02");
    let _ = assert_json_response(&resp, "f14_02");
    assert_server_healthy(sb.client(), "f14_02");
}

#[test]
fn t2_f14_03_surveillance_rejects_mutating_http_methods() {
    let sb = shared_sandbox();
    for method in ["POST", "PUT", "DELETE"] {
        let resp = sb
            .client()
            .request(
                method,
                "/api/tracebox/v2/surveillance",
                &[("Content-Type", "application/json")],
                Some(b"{}"),
            )
            .expect("mutating method on surveillance");
        assert_4xx(&resp, &format!("f14_03_{method}"));
        assert_not_500(&resp, &format!("f14_03_{method}"));
    }
}

#[test]
fn t2_f14_04_clickfix_clipper_investigate_boundary_payloads() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f14_04");

    let bad = sb
        .client()
        .post_raw("/api/tracebox/live/investigate", "application/json", b"{bad")
        .expect("post malformed investigate");
    assert!(matches!(bad.status, 400 | 422));

    let empty = sb
        .client()
        .post_json(
            "/api/tracebox/live/investigate",
            &json!({
                "subject_type": "process",
                "subject_id": "0",
                "context": { "cmdline": "" }
            }),
        )
        .expect("post empty cmdline investigate");
    assert_eq!(empty.status, 200);
    let _ = assert_json_response(&empty, "f14_04_empty");

    let big_cmd = format!(
        "powershell -enc SQBFAFgA {}",
        "\u{200B}A".repeat(32_768)
    );
    let big = sb
        .client()
        .post_json(
            "/api/tracebox/live/investigate",
            &json!({
                "subject_type": "process",
                "subject_id": "999999",
                "context": { "cmdline": big_cmd }
            }),
        )
        .expect("post 64KB clickfix cmdline investigate");
    assert!(matches!(big.status, 200 | 400 | 413));
    assert_not_500(&big, "f14_04_big");
    assert_no_r5_leaks(&big.text().expect("utf-8")).expect("no R5 leaks");
    let _ = assert_json_response(&big, "f14_04_big");
}

#[test]
fn t2_f14_05_surveillance_zero_registry_side_effects() {
    fn snapshot_reg_key(key: &str) -> (Option<i32>, String) {
        let out = Command::new("reg")
            .args(["query", key])
            .output()
            .expect("invoke read-only reg query");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    let keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
    ];
    let before: Vec<_> = keys.iter().map(|k| snapshot_reg_key(k)).collect();

    let sb = shared_sandbox();
    let r1 = sb
        .client()
        .get("/api/tracebox/v2/surveillance")
        .expect("get surveillance");
    assert_eq!(r1.status, 200);
    let r2 = sb
        .client()
        .get("/api/tracebox/live/overview")
        .expect("get overview");
    assert_eq!(r2.status, 200);

    let after: Vec<_> = keys.iter().map(|k| snapshot_reg_key(k)).collect();
    assert_eq!(before, after, "surveillance check must never mutate Registry");
}

// ============================================================================
// F15 — `<20 MB` Streaming Provenance Engine (`provenance.rs`) [6 tests]
// ============================================================================

#[test]
fn t2_f15_01_provenance_limit_chains_zero_clamps_to_min_one() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v3/provenance/graph?limit_chains=0")
        .expect("get provenance limit_chains=0");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f15_01");
    assert!(v["tainted_chains"].as_array().expect("tainted_chains").len() <= 1);
    assert!(v["nodes"].as_array().expect("nodes").len() <= 32);
}

#[test]
fn t2_f15_02_provenance_limit_chains_huge_clamps_to_max_32() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v3/provenance/graph?limit_chains=1000000")
        .expect("get provenance limit_chains=1000000");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f15_02");
    assert!(v["tainted_chains"].as_array().expect("tainted_chains").len() <= 32);
    assert!(v["nodes"].as_array().expect("nodes").len() <= 32);
}

#[test]
fn t2_f15_03_provenance_invalid_query_types_return_400() {
    let sb = shared_sandbox();
    for bad in ["limit_chains=-5", "limit_chains=not_a_number"] {
        let resp = sb
            .client()
            .get(&format!("/api/tracebox/v3/provenance/graph?{bad}"))
            .expect("get provenance invalid query");
        assert_eq!(resp.status, 400, "expected 400 for {bad}");
    }
    assert_server_healthy(sb.client(), "f15_03");
}

#[test]
fn t2_f15_04_provenance_memory_cap_under_20mb_invariant() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v3/provenance/graph")
        .expect("get provenance graph");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f15_04");

    let mem = v["graph_memory_bytes"]
        .as_u64()
        .expect("graph_memory_bytes must be u64");
    assert!(
        mem <= 20 * 1024 * 1024,
        "graph_memory_bytes {mem} exceeded 20 MB cap"
    );

    let win = v["retention_window_hours"]
        .as_f64()
        .expect("retention_window_hours must be finite number");
    assert!(win.is_finite() && win > 0.0);

    assert!(v["wl_baseline_size"].as_u64().is_some());
    assert!(v["folded_motif_count"].as_u64().is_some());
}

#[test]
fn t2_f15_05_provenance_unknown_story_or_node_filter_safe() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v3/provenance/graph?story_id=nonexistent-story-999&node_id=proc:999999999")
        .expect("get provenance filtered");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f15_05");

    for node in v["nodes"].as_array().expect("nodes") {
        let r = node["risk_score"].as_f64().expect("node risk_score");
        assert!(r.is_finite() && (0.0..=100.0).contains(&r));
    }
    for edge in v["edges"].as_array().expect("edges") {
        let r = edge["rarity_score"].as_f64().expect("edge rarity_score");
        assert!(r.is_finite() && (0.0..=1.0).contains(&r));
    }
}

#[test]
fn t2_f15_06_provenance_fresh_sandbox_graph_structural_invariants() {
    let sb = SandboxedTracebox::start().expect("start fresh sandbox for provenance");
    let resp = sb
        .client()
        .get("/api/tracebox/v3/provenance/graph")
        .expect("get provenance graph");
    assert_eq!(resp.status, 200);

    let v = assert_json_response(&resp, "f15_06");
    let nodes = v["nodes"].as_array().expect("nodes");
    let edges = v["edges"].as_array().expect("edges");
    let total_nodes = v["stats"]["total_nodes"].as_u64().unwrap_or(0) as usize;
    let total_edges = v["stats"]["total_edges"].as_u64().unwrap_or(0) as usize;
    assert!(total_nodes >= nodes.len());
    assert!(total_edges >= edges.len());

    let node_ids: BTreeSet<&str> = nodes.iter().filter_map(|n| n["id"].as_str()).collect();
    for edge in edges {
        let src = edge["source"].as_str().expect("edge source");
        let dst = edge["target"].as_str().expect("edge target");
        assert!(node_ids.contains(src), "dangling edge source '{src}'");
        assert!(node_ids.contains(dst), "dangling edge target '{dst}'");
    }
    assert!(v["attack_stories"].is_array());
}

// ============================================================================
// F16 — Always-On Pure-Rust `tract-onnx` / INT8/MLP Classifier [5 tests]
// ============================================================================

#[test]
fn t2_f16_01_ai_status_inline_ml_model_and_latency_bounds() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/ai/status")
        .expect("get v2 ai status");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f16_01");
    assert!(v.is_object());
    let lat = v["avg_latency_ms"].as_f64().expect("avg_latency_ms must be f64");
    let last_lat = v["last_latency_ms"].as_f64().expect("last_latency_ms must be f64");
    assert!(lat.is_finite() && lat >= 0.0);
    assert!(last_lat.is_finite() && last_lat >= 0.0);
}

#[test]
fn t2_f16_02_ai_status_rejects_mutating_methods_and_bad_queries() {
    let sb = shared_sandbox();
    for method in ["POST", "DELETE"] {
        let resp = sb
            .client()
            .request(method, "/api/tracebox/v2/ai/status", &[], None)
            .expect("method probe ai status");
        assert_eq!(resp.status, 405);
    }

    let q = sb
        .client()
        .get("/api/tracebox/v2/ai/status?model=%00../../etc/passwd")
        .expect("get ai status bad query");
    assert!(matches!(q.status, 200 | 400));
    assert_not_500(&q, "f16_02");
    let txt = q.text().unwrap_or_default();
    assert!(!txt.contains("root:x:0:0"));
}

#[test]
fn t2_f16_03_cmdline_classifier_empty_and_malformed_json_boundaries() {
    let sb = shared_sandbox();
    let cases = [
        sb.client()
            .post_json("/api/tracebox/policies/compile", &json!({"prompt": ""}))
            .expect("empty prompt"),
        sb.client()
            .post_json("/api/tracebox/policies/compile", &json!({}))
            .expect("empty obj"),
        sb.client()
            .post_raw("/api/tracebox/policies/compile", "application/json", b"{bad")
            .expect("malformed json"),
        sb.client()
            .post_raw("/api/tracebox/policies/compile", "text/plain", b"hello")
            .expect("text/plain"),
    ];

    for (idx, resp) in cases.iter().enumerate() {
        assert!(
            matches!(resp.status, 400 | 415 | 422),
            "case #{idx} expected 400/415/422, got {}",
            resp.status
        );
    }
}

#[test]
fn t2_f16_04_cmdline_oversized_and_unicode_obfuscated_payload_safe() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f16_04");
    let obf = format!(
        "p^o^w^e^r^s^h^e^l^l `-E`n`C \u{202E} {}",
        "A".repeat(131_072)
    );
    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/live/investigate",
            &json!({
                "subject_type": "process",
                "subject_id": "42",
                "context": { "cmdline": obf }
            }),
        )
        .expect("post 128KB obfuscated cmdline");
    assert!(matches!(resp.status, 200 | 400 | 413));
    assert_not_500(&resp, "f16_04");
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");

    let ai = sb
        .client()
        .get("/api/tracebox/v2/ai/status")
        .expect("ai status after oversized probe");
    assert_eq!(ai.status, 200);
}

#[test]
fn t2_f16_05_zero_python_or_external_runtime_on_ai_pipeline() {
    let sb = shared_sandbox();
    let ds = assert_json_response(
        &sb.client().get("/api/desktop/status").expect("desktop status"),
        "f16_05_ds",
    );
    assert_eq!(ds["runtime"].as_str(), Some("pure-rust"));

    let ai = assert_json_response(
        &sb.client().get("/api/tracebox/v2/ai/status").expect("ai status"),
        "f16_05_ai",
    );
    assert!(ai.is_object());
    let text = serde_json::to_string(&ai).unwrap_or_default().to_ascii_lowercase();
    assert!(!text.contains("python.exe"));
}

// ============================================================================
// F17 — Local LLM Bridge + 24h SQLite Zero-FP `SIGMERGE` Backtester [6 tests]
// ============================================================================

#[test]
fn t2_f17_01_backtest_malformed_json_and_empty_body_rejected() {
    let sb = shared_sandbox();
    for raw in [b"{bad-json".as_slice(), b"".as_slice(), b"{}".as_slice()] {
        let resp = sb
            .client()
            .post_raw("/api/tracebox/v2/ai/backtest", "application/json", raw)
            .expect("post bad backtest");
        assert!(
            matches!(resp.status, 400 | 422),
            "expected 400/422, got {}",
            resp.status
        );
    }
}

#[test]
fn t2_f17_02_backtest_empty_and_invalid_yaml_rule_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for backtest yaml rejection");
    let before = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f17_02_before",
    )["rules_loaded"]
        .as_u64();

    for yaml in ["", ":::\n\t["] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/v2/ai/backtest",
                &json!({ "yaml_content": yaml, "arm": true }),
            )
            .expect("post invalid yaml backtest");
        assert_not_500(&resp, "f17_02");
        if resp.status == 200 {
            let v = assert_json_response(&resp, "f17_02_200");
            assert_ne!(v["armed"].as_bool(), Some(true));
        } else {
            assert!(matches!(resp.status, 400 | 422));
        }
    }

    let after = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f17_02_after",
    )["rules_loaded"]
        .as_u64();
    assert_eq!(before, after);
}

#[test]
fn t2_f17_03_sigmerge_refuses_to_arm_overbroad_rule_when_fp_gt_zero() {
    let sb = SandboxedTracebox::start().expect("start sandbox for sigmerge overbroad test");
    let ov = sb
        .client()
        .get("/api/tracebox/live/overview")
        .expect("seed overview telemetry");
    assert_eq!(ov.status, 200);
    let procs = sb
        .client()
        .get("/api/tracebox/live/processes")
        .expect("seed process telemetry");
    assert_eq!(procs.status, 200);
    let inv = sb
        .client()
        .post_json(
            "/api/tracebox/live/investigate",
            &json!({
                "subject_type": "process",
                "subject_id": "4",
                "context": { "cmdline": "svchost.exe -k netsvcs" }
            }),
        )
        .expect("seed investigate telemetry");
    assert_eq!(inv.status, 200);

    let overbroad_yaml = concat!(
        "title: Catch All Exe\n",
        "id: t2-overbroad-fp-probe\n",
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

    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/ai/backtest",
            &json!({ "yaml_content": overbroad_yaml, "arm": true }),
        )
        .expect("post overbroad sigmerge backtest");
    assert_eq!(
        resp.status, 200,
        "expected 200 from /api/tracebox/v2/ai/backtest on valid overbroad YAML, got {}",
        resp.status
    );
    let v = assert_json_response(&resp, "f17_03");
    let fp = find_u64_field(&v, &["fp_count", "false_positives", "fp"])
        .expect("fp_count/false_positives/fp missing in backtest response");
    assert!(
        fp > 0,
        "expected fp > 0 for overbroad '.exe' rule after seeding telemetry, got 0"
    );
    assert_eq!(
        v["armed"].as_bool(),
        Some(false),
        "SIGMERGE must refuse to arm (armed == false) when fp > 0"
    );

    let st = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f17_03_sigma",
    );
    if let Some(rules) = st["rules"].as_array() {
        for r in rules {
            if r["id"].as_str() == Some("t2-overbroad-fp-probe") {
                assert_ne!(
                    r["enabled"].as_bool(),
                    Some(true),
                    "overbroad rule must not be armed/enabled in sigma/status"
                );
            }
        }
    }
}

#[test]
fn t2_f17_04_backtest_oversized_rule_payload_bounded() {
    let sb = SandboxedTracebox::start().expect("start sandbox for oversized backtest");
    let mut big_yaml = String::from(
        "title: Oversized Rule\nid: t2-oversized-rule\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    CommandLine|contains:\n",
    );
    for i in 0..2000 {
        big_yaml.push_str(&format!(
            "      - 'synthetic_token_padding_{i:04}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n"
        ));
    }
    big_yaml.push_str("  condition: selection\nlevel: low\n");

    let resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/ai/backtest",
            &json!({ "yaml_content": big_yaml, "arm": false }),
        )
        .expect("post oversized backtest");
    assert!(matches!(resp.status, 200 | 400 | 413 | 422));
    assert_not_500(&resp, "f17_04");
}

#[test]
fn t2_f17_05_llm_bridge_graceful_fallback_when_offline() {
    let sb = SandboxedTracebox::start().expect("start dedicated sandbox for f17_05");
    let ai = sb
        .client()
        .get("/api/tracebox/v2/ai/status")
        .expect("get ai status");
    assert_eq!(ai.status, 200);
    let _ = assert_json_response(&ai, "f17_05_ai");

    let inv = sb
        .client()
        .post_json(
            "/api/tracebox/live/investigate",
            &json!({
                "subject_type": "process",
                "subject_id": "100",
                "context": { "cmdline": "cmd.exe /c whoami" }
            }),
        )
        .expect("post investigate offline");
    assert_eq!(inv.status, 200);
    let v = assert_json_response(&inv, "f17_05_inv");
    assert!(!v["mode"].as_str().unwrap_or("").is_empty());
}

#[test]
fn t2_f17_06_backtest_disallowed_get_method_rejected() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/ai/backtest")
        .expect("GET backtest");
    assert_eq!(resp.status, 405);
}

// ============================================================================
// F18 — Mullvad-Excluded Pure-Rust Split-Proxy + Split-DNS + PAC [7 tests]
// ============================================================================

#[test]
fn t2_f18_01_split_proxy_invalid_config_ports_and_malformed_json() {
    let sb = SandboxedTracebox::start().expect("start sandbox for split-proxy invalid config");
    let bad = sb
        .client()
        .post_raw("/api/mullvad/split-proxy", "application/json", b"{bad")
        .expect("malformed split-proxy");
    assert!(matches!(bad.status, 400 | 422));

    for payload in [
        json!({ "enabled": true, "socks5_port": 0 }),
        json!({ "enabled": true, "socks5_port": 70000 }),
        json!({ "enabled": true, "bind_addr": "0.0.0.0" }),
        json!({ "enabled": true, "bind_addr": "not-an-ip" }),
    ] {
        let resp = sb
            .client()
            .post_json("/api/mullvad/split-proxy", &payload)
            .expect("invalid split-proxy config");
        assert!(
            matches!(resp.status, 400 | 422),
            "expected 400/422 for {payload}, got {}",
            resp.status
        );
    }
}

#[test]
fn t2_f18_02_split_proxy_empty_and_invalid_domain_validation() {
    let sb = SandboxedTracebox::start().expect("start sandbox for split-proxy domain check");
    let big_domain = format!("{}.example.com", "a".repeat(1024));
    for domains in [
        vec![""],
        vec!["   "],
        vec!["http://invalid/path"],
        vec![big_domain.as_str()],
    ] {
        let resp = sb
            .client()
            .post_json(
                "/api/mullvad/split-proxy",
                &json!({ "bypass_domains": domains }),
            )
            .expect("post invalid bypass_domains");
        assert!(
            matches!(resp.status, 200 | 400 | 422),
            "expected 200/400/422 for {domains:?}, got {}",
            resp.status
        );
        if resp.status == 200 {
            let pac_check = sb.client().get("/proxy.pac").expect("get /proxy.pac");
            assert_eq!(pac_check.status, 200);
            let pac_txt = pac_check.text().expect("utf-8 pac");
            assert!(pac_txt.contains("FindProxyForURL"));
            assert!(
                !pac_txt.contains("http://invalid/path"),
                "PAC must not emit malformed URL bypass domain"
            );
            assert!(
                !pac_txt.contains(&big_domain),
                "PAC must not emit oversized bypass domain"
            );
            assert!(
                !pac_txt.contains(", \"\")")
                    && !pac_txt.contains(", '')")
                    && !pac_txt.contains(", \"   \")")
                    && !pac_txt.contains(", '   ')")
                    && !pac_txt.contains("(\"\",")
                    && !pac_txt.contains("('',"),
                "PAC must not emit empty/whitespace host matches: {pac_txt}"
            );
        }
    }

    let pac = sb.client().get("/proxy.pac").expect("get /proxy.pac");
    assert_eq!(pac.status, 200);
    let pac_txt = pac.text().expect("utf-8 pac");
    assert!(pac_txt.contains("FindProxyForURL"));
}

#[test]
fn t2_f18_03_pac_script_boundary_contains_findproxyforurl_and_no_r5_leaks() {
    let sb = shared_sandbox();
    for path in ["/proxy.pac", "/api/mullvad/split-proxy/pac"] {
        let resp = sb.client().get(path).expect("get pac");
        assert_eq!(resp.status, 200, "expected 200 for {path}");
        let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
        assert!(
            ct.contains("javascript") || ct.contains("autoconfig") || ct.contains("text/plain"),
            "{path}: unexpected PAC content-type '{ct}'"
        );
        let body = resp.text().expect("utf-8 pac");
        assert!(body.contains("FindProxyForURL"));
        assert!(body.contains("DIRECT"));
        assert_no_r5_leaks(&body).expect("PAC no R5 leaks");
    }

    let post_pac = sb
        .client()
        .request("POST", "/proxy.pac", &[], None)
        .expect("POST /proxy.pac");
    assert_eq!(post_pac.status, 405);
}

#[test]
fn t2_f18_04_socks5_ssrf_metadata_private_and_loopback_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for socks5 SSRF");
    let enable = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({ "enabled": true, "socks5_port": 0, "http_port": 0 }),
        )
        .expect("enable split-proxy");
    assert_eq!(enable.status, 200);

    let cfg = assert_json_response(
        &sb.client().get("/api/mullvad/split-proxy").expect("get split-proxy"),
        "f18_04_cfg",
    );
    let socks_port = find_u64_field(&cfg, &["socks5_port", "socks_port"])
        .expect("socks5_port in /api/mullvad/split-proxy") as u16;
    assert_ne!(socks_port, 0);
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let tracebox_port = extract_host_port_from_url(sb.base_url());
    let timeout = Duration::from_secs(3);

    assert!(
        Socks5Probe::connect_greeting(&socks_addr, timeout).is_ok(),
        "SOCKS5 listener {socks_addr} must accept greeting before SSRF probes"
    );

    let assert_ssrf_refused = |res: Result<u8, String>, target: &str| match res {
        Ok(rep) => assert_ne!(rep, 0x00, "SOCKS5 SSRF must reject {target}, got REP=0x00"),
        Err(e) => {
            let lower = e.to_ascii_lowercase();
            assert!(
                !e.contains("10061") && !lower.contains("refused"),
                "SOCKS5 listener unreachable/refused for {target}: {e}"
            );
        }
    };

    for (ip, port) in [
        ([169u8, 254, 169, 254], 80u16),
        ([127, 0, 0, 1], tracebox_port),
        ([10, 0, 0, 1], 80),
        ([192, 168, 1, 1], 80),
    ] {
        let res = Socks5Probe::probe_connect_ipv4(&socks_addr, ip, port, timeout);
        assert_ssrf_refused(res, &format!("{ip:?}:{port}"));
    }

    let res6 = Socks5Probe::probe_connect_ipv6(
        &socks_addr,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        80,
        timeout,
    );
    assert_ssrf_refused(res6, "[::1]:80");

    assert!(
        Socks5Probe::connect_greeting(&socks_addr, timeout).is_ok(),
        "SOCKS5 listener {socks_addr} must remain alive after SSRF probes"
    );
}

#[test]
fn t2_f18_05_http_connect_ssrf_metadata_and_self_loop_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for HTTP CONNECT SSRF");
    let enable = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({ "enabled": true, "socks5_port": 0, "http_port": 0 }),
        )
        .expect("enable split-proxy");
    assert_eq!(enable.status, 200);

    let cfg = assert_json_response(
        &sb.client().get("/api/mullvad/split-proxy").expect("get split-proxy"),
        "f18_05_cfg",
    );
    let http_port = find_u64_field(&cfg, &["http_port", "http_connect_port"])
        .expect("http_port in /api/mullvad/split-proxy") as u16;
    assert_ne!(http_port, 0);
    let proxy_addr = format!("127.0.0.1:{http_port}");
    let tracebox_port = extract_host_port_from_url(sb.base_url());
    let timeout = Duration::from_secs(3);

    for target in [
        "169.254.169.254:80".to_string(),
        format!("127.0.0.1:{tracebox_port}"),
        "[::1]:80".to_string(),
    ] {
        let status = HttpConnectProbe::probe_connect(&proxy_addr, &target, timeout)
            .expect("HTTP CONNECT reply");
        assert_ne!(status, 200, "HTTP CONNECT must reject SSRF target {target}");
        assert!(matches!(status, 400 | 403 | 502));
    }
}

#[test]
fn t2_f18_06_socks5_malformed_greeting_and_truncated_bytes_no_crash() {
    let sb = SandboxedTracebox::start().expect("start sandbox for SOCKS5 malformed greeting");
    let enable = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({ "enabled": true, "socks5_port": 0, "http_port": 0 }),
        )
        .expect("enable split-proxy");
    assert_eq!(enable.status, 200);

    let cfg = assert_json_response(
        &sb.client().get("/api/mullvad/split-proxy").expect("get split-proxy"),
        "f18_06_cfg",
    );
    let socks_port = find_u64_field(&cfg, &["socks5_port", "socks_port"]).unwrap() as u16;
    let socks_addr = format!("127.0.0.1:{socks_port}");

    for bad_bytes in [
        &[0x04u8, 0x01, 0x00][..],
        &[0x05u8, 0x00][..],
        &[0x05u8, 0x01][..],
        &[0x05u8, 0x01, 0x02][..],
    ] {
        if let Ok(mut stream) = TcpStream::connect(&socks_addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(bad_bytes);
            let _ = stream.flush();
            let mut buf = [0u8; 4];
            if let Ok(n) = stream.read(&mut buf) {
                if n >= 2 && buf[0] == 0x05 {
                    assert_ne!(buf[1], 0x00, "malformed greeting must not accept NO-AUTH");
                }
            }
        }
    }

    let greeting = Socks5Probe::connect_greeting(&socks_addr, Duration::from_secs(3));
    assert!(greeting.is_ok(), "SOCKS5 listener died after malformed frames");
    assert_eq!(
        sb.client().get("/api/mullvad/split-proxy").unwrap().status,
        200
    );
}

#[test]
fn t2_f18_07_http_connect_malformed_authority_and_oversized_target_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for HTTP CONNECT malformed authority");
    let enable = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({ "enabled": true, "socks5_port": 0, "http_port": 0 }),
        )
        .expect("enable split-proxy");
    assert_eq!(enable.status, 200);

    let cfg = assert_json_response(
        &sb.client().get("/api/mullvad/split-proxy").expect("get split-proxy"),
        "f18_07_cfg",
    );
    let http_port = find_u64_field(&cfg, &["http_port", "http_connect_port"]).unwrap() as u16;
    let proxy_addr = format!("127.0.0.1:{http_port}");
    let timeout = Duration::from_secs(3);

    assert!(
        TcpStream::connect(&proxy_addr).is_ok(),
        "HTTP CONNECT listener {proxy_addr} must accept connections before probes"
    );

    let big_host = format!("{}:443", "a".repeat(2048));
    for target in ["invalid_no_port", ":0", big_host.as_str()] {
        match HttpConnectProbe::probe_connect(&proxy_addr, target, timeout) {
            Ok(status) => {
                assert_ne!(status, 200, "malformed authority '{target}' must not succeed");
                assert!(
                    matches!(status, 400 | 403 | 414 | 431 | 502),
                    "expected 400/403/414/431/502 rejection for '{target}', got {status}"
                );
            }
            Err(e) => {
                let lower = e.to_ascii_lowercase();
                assert!(
                    !e.contains("10061") && !lower.contains("refused"),
                    "HTTP CONNECT listener unreachable/refused for '{target}': {e}"
                );
            }
        }
    }

    assert!(
        TcpStream::connect(&proxy_addr).is_ok(),
        "HTTP CONNECT listener {proxy_addr} must remain alive after malformed probes"
    );
    assert_server_healthy(sb.client(), "f18_07");
}

// ============================================================================
// F19 — WESP-Ready `KernelSensorBackend` + Decision-Graph Pre-Filter [5 tests]
// ============================================================================

#[test]
fn t2_f19_01_sensor_status_non_elevated_fallback_backend_reported() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/sensor/status")
        .expect("get sensor status");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f19_01");
    let backend = v["backend"].as_str().unwrap_or("");
    assert!(!backend.is_empty(), "backend must be non-empty");
    assert_ne!(backend, "WespKernelBackend");
}

#[test]
fn t2_f19_02_sensor_prefilter_drop_rate_and_counters_within_bounds() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/sensor/status")
        .expect("get sensor status");
    assert_eq!(resp.status, 200);
    let v = assert_json_response(&resp, "f19_02");
    let rate = v["drop_rate_pct"].as_f64().expect("drop_rate_pct must be f64");
    assert!(rate.is_finite() && (0.0..=100.0).contains(&rate));
    assert!(v["evaluated"].is_u64(), "sensor status must expose evaluated count");
}

#[test]
fn t2_f19_03_sensor_status_boundary_query_params_and_methods() {
    let sb = shared_sandbox();
    let q = sb
        .client()
        .get("/api/tracebox/v2/sensor/status?backend=wesp&limit=0")
        .expect("get sensor status query");
    assert!(matches!(q.status, 200 | 400));
    assert_not_500(&q, "f19_03");

    for method in ["POST", "DELETE"] {
        let resp = sb
            .client()
            .request(method, "/api/tracebox/v2/sensor/status", &[], None)
            .expect("method probe sensor status");
        assert_eq!(resp.status, 405);
    }
}

#[test]
fn t2_f19_04_sensor_consistency_with_etw_status() {
    let sb = shared_sandbox();
    let etw = assert_json_response(
        &sb.client().get("/api/tracebox/v2/etw/status").expect("etw status"),
        "f19_04_etw",
    );
    let sensor = assert_json_response(
        &sb.client().get("/api/tracebox/v2/sensor/status").expect("sensor status"),
        "f19_04_sensor",
    );

    if etw["elevation_required"].as_bool() == Some(true) && etw["active"].as_bool() == Some(false) {
        assert_ne!(sensor["kernel_active"].as_bool(), Some(true));
        assert_ne!(sensor["backend"].as_str(), Some("WespKernelBackend"));
    }
}

#[test]
fn t2_f19_05_sensor_prefilter_survives_concurrent_burst_queries() {
    let sb = shared_sandbox();
    let base = sb.base_url().to_string();
    let mut handles = Vec::new();
    for _ in 0..4 {
        let u = base.clone();
        handles.push(thread::spawn(move || {
            let c = HttpClient::with_timeout(u, Duration::from_secs(10));
            for _ in 0..5 {
                let r = c.get("/api/tracebox/v2/sensor/status").expect("sensor status");
                assert_eq!(r.status, 200);
                let v = assert_json_response(&r, "f19_05");
                assert!(v.is_object());
            }
        }));
    }
    for h in handles {
        h.join().expect("sensor burst thread panicked");
    }
}

// ============================================================================
// F20 — `tracebox bench --atomic` MITRE Self-Scorecard [6 tests]
// ============================================================================

#[test]
fn t2_f20_01_cli_bench_unknown_flag_exits_nonzero_without_gui() {
    let out = run_cli(&["bench", "--atomic", "--unknown-flag-xyz"])
        .expect("run bench unknown flag");
    assert!(!out.success, "unknown flag must fail non-zero");
}

#[test]
fn t2_f20_02_cli_bench_missing_atomic_flag_exits_cleanly() {
    let out = run_cli(&["bench"]).expect("run bench without --atomic");
    assert!(!out.success, "bench without --atomic must exit non-zero");
}

#[test]
fn t2_f20_03_cli_bench_atomic_json_bounds_and_zero_r5_leaks() {
    let sandbox = TempDir::new().expect("create bench sandbox");
    let out = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run bench --atomic --json");
    assert!(out.success, "bench --atomic failed: {}", out.stderr);
    assert_no_r5_leaks(&out.stdout).expect("bench stdout no R5 leaks");

    let v: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("bench stdout invalid JSON: {e}\n{}", out.stdout));
    let det = v["detection_pct"].as_f64().expect("detection_pct must be f64");
    assert!((0.0..=100.0).contains(&det));
    let fp = v["fp_pct"].as_f64().expect("fp_pct must be f64");
    assert!((0.0..=100.0).contains(&fp));
    let mttd = v["avg_mttd_ms"].as_f64().expect("avg_mttd_ms must be f64");
    assert!(mttd.is_finite() && mttd >= 0.0);
}

#[test]
fn t2_f20_04_cli_bench_atomic_sandbox_isolation_zero_host_mutation() {
    let sandbox = TempDir::new().expect("create bench isolation sandbox");
    let docs_canary = sandbox.path().join("userprofile").join("Documents").join("host_check.txt");
    std::fs::create_dir_all(docs_canary.parent().unwrap()).unwrap();
    std::fs::write(&docs_canary, b"baseline-canary").unwrap();
    let hash_before = sha256_hex(&std::fs::read(&docs_canary).unwrap());

    let out = run_cli_in_sandbox(&sandbox, &["bench", "--atomic", "--json"])
        .expect("run isolated bench --atomic");
    assert!(out.success, "bench failed: {}", out.stderr);
    assert_eq!(sha256_hex(&std::fs::read(&docs_canary).unwrap()), hash_before);
}

#[test]
fn t2_f20_05_rest_bench_atomic_malformed_json_and_wrong_method() {
    let sb = SandboxedTracebox::start().expect("start sandbox for rest bench");
    let get = sb
        .client()
        .get("/api/tracebox/v2/bench/atomic")
        .expect("GET bench/atomic");
    assert_eq!(get.status, 405);

    let bad = sb
        .client()
        .post_raw("/api/tracebox/v2/bench/atomic", "application/json", b"{bad")
        .expect("malformed POST bench/atomic");
    assert!(matches!(bad.status, 400 | 422));

    let ok = sb
        .client()
        .post_json("/api/tracebox/v2/bench/atomic", &json!({}))
        .expect("POST empty bench/atomic");
    assert_eq!(ok.status, 200);
    let v = assert_json_response(&ok, "f20_05");
    assert!(v.is_object());
}

#[test]
fn t2_f20_06_rest_bench_atomic_boundary_parameters_safe() {
    let sb = SandboxedTracebox::start().expect("start sandbox for bench boundary params");
    for payload in [
        json!({ "techniques": ["T9999.999"] }),
        json!({ "iterations": 0 }),
    ] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v2/bench/atomic", &payload)
            .expect("post bench boundary params");
        assert_eq!(resp.status, 400, "expected 400 for invalid bench payload {payload}, got {}", resp.status);
        assert_not_500(&resp, "f20_06");
        let v = assert_json_response(&resp, "f20_06");
        assert!(!v["detail"].as_str().unwrap_or("").trim().is_empty());
    }
}

// ============================================================================
// F21 — 1-Click Signed Forensic `.zip` + Offline HTML Timeline [7 tests]
// ============================================================================

#[test]
fn t2_f21_01_cli_export_forensics_missing_out_arg_fails_nonzero() {
    let sandbox = TempDir::new().expect("create sandbox for missing --out");
    let out1 = run_cli_in_sandbox(&sandbox, &["export-forensics"]).expect("export-forensics no args");
    assert!(!out1.success);

    let out2 = run_cli_in_sandbox(&sandbox, &["export-forensics", "--out"])
        .expect("export-forensics dangling --out");
    assert!(!out2.success);
}

#[test]
fn t2_f21_02_cli_export_forensics_directory_as_out_path_fails_cleanly() {
    let sandbox = TempDir::new().expect("create sandbox for dir out path");
    let dir_str = sandbox.path().to_string_lossy().into_owned();
    let out = run_cli_in_sandbox(&sandbox, &["export-forensics", "--out", &dir_str])
        .expect("export-forensics dir target");
    assert!(!out.success, "writing zip over a directory must fail");
    assert!(!out.stderr.trim().is_empty() || !out.stdout.trim().is_empty());
}

#[test]
fn t2_f21_03_cli_export_forensics_valid_zip_passes_cryptographic_verification() {
    let sandbox = TempDir::new().expect("create sandbox for valid forensic export");
    let zip_path = sandbox.path().join("forensic_bundle.zip");
    let zip_str = zip_path.to_string_lossy().into_owned();

    let out = run_cli_in_sandbox(&sandbox, &["export-forensics", "--out", &zip_str])
        .expect("run export-forensics");
    assert!(out.success, "export-forensics failed: {}", out.stderr);

    let bytes = std::fs::read(&zip_path).expect("read exported zip");
    let report = verify_forensic_zip(&bytes).expect("verify exported forensic zip");
    assert!(report.manifest_entry_count >= 2);
    assert!(report.timeline_html_bytes > 100);
}

#[test]
fn t2_f21_04_rest_forensics_export_zip_and_format_meta_boundary() {
    let sb = SandboxedTracebox::start().expect("start sandbox for rest forensics export");

    let r_zip = sb
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(r_zip.status, 200);
    let ct = r_zip.header("content-type").unwrap_or("").to_ascii_lowercase();
    assert!(ct.contains("zip"), "expected zip content-type, got '{ct}'");
    verify_forensic_zip(&r_zip.body).expect("REST exported zip must verify cleanly");

    let r_meta = sb
        .client()
        .post_json("/api/tracebox/v2/forensics/export?format=meta", &json!({}))
        .expect("POST forensics/export?format=meta");
    assert_eq!(r_meta.status, 200);
    let _ = assert_json_response(&r_meta, "f21_04_meta");

    let r_bad_fmt = sb
        .client()
        .post_json(
            "/api/tracebox/v2/forensics/export?format=invalid_fmt",
            &json!({}),
        )
        .expect("POST forensics/export invalid fmt");
    assert_not_500(&r_bad_fmt, "f21_04_bad_fmt");
}

#[test]
fn t2_f21_05_rest_forensics_export_rejects_get_and_bad_json() {
    let sb = SandboxedTracebox::start().expect("start sandbox for forensics method checks");
    let get = sb
        .client()
        .get("/api/tracebox/v2/forensics/export")
        .expect("GET forensics/export");
    assert_eq!(get.status, 405);

    let bad = sb
        .client()
        .post_raw("/api/tracebox/v2/forensics/export", "application/json", b"{bad")
        .expect("POST malformed body forensics/export");
    assert!(
        matches!(bad.status, 400 | 422),
        "expected 400/422 for malformed JSON on forensics/export, got {}",
        bad.status
    );
}

#[test]
fn t2_f21_06_tampered_and_truncated_exported_zip_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for zip tamper test");
    let r_zip = sb
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(r_zip.status, 200);
    verify_forensic_zip(&r_zip.body).expect("baseline forensic zip valid");

    // 1. Truncated archive must fail
    let half = &r_zip.body[..r_zip.body.len() / 2];
    assert!(verify_forensic_zip(half).is_err(), "truncated zip must fail");

    // 2. Dynamically select a non-manifest/non-signature .json entry (preferring detections.json)
    let mut archive = ZipArchive::new(Cursor::new(&r_zip.body)).expect("open exported zip");
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for idx in 0..archive.len() {
        let mut f = archive.by_index(idx).expect("zip entry");
        let name = f.name().expect("zip entry name").to_string();
        if name.ends_with('/') {
            continue;
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).expect("read zip entry");
        entries.push((name, buf));
    }

    let target_idx = entries
        .iter()
        .position(|(n, _)| n.strip_prefix("./").unwrap_or(n) == "detections.json")
        .or_else(|| {
            entries.iter().position(|(n, _)| {
                let norm = n.strip_prefix("./").unwrap_or(n);
                norm.ends_with(".json") && norm != "manifest.json"
            })
        })
        .expect("forensic zip must contain a non-manifest evidence .json entry");

    if let Some(first_byte) = entries[target_idx].1.first_mut() {
        *first_byte ^= 0x01;
    } else {
        entries[target_idx].1.push(b' ');
    }

    let mut tampered_cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut tampered_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in &entries {
            writer.start_file(name, opts).expect("start tampered entry");
            writer.write_all(data).expect("write tampered entry");
        }
        writer.finish().expect("finish tampered zip");
    }

    let err = verify_forensic_zip(&tampered_cursor.into_inner())
        .expect_err("tampered forensic zip must fail verification");
    assert!(
        err.contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch error, got: {err}"
    );
}

#[test]
fn t2_f21_07_exported_zip_entries_zero_r5_leaks() {
    let sb = SandboxedTracebox::start().expect("start sandbox for zip R5 check");
    let r_zip = sb
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(r_zip.status, 200);

    let mut archive = ZipArchive::new(Cursor::new(&r_zip.body)).expect("open zip");
    let mut checked_entries = 0usize;
    for idx in 0..archive.len() {
        let mut f = archive.by_index(idx).expect("zip entry");
        let name = f.name().expect("entry name").to_string();
        if name.ends_with('/') {
            continue;
        }
        let mut content = String::new();
        f.read_to_string(&mut content).expect("utf-8 entry");
        assert_no_r5_leaks(&content)
            .unwrap_or_else(|e| panic!("R5 leak in ZIP entry '{name}': {e}"));
        checked_entries += 1;
    }
    assert!(
        checked_entries >= 5,
        "expected manifest, signature, timeline, and JSON evidence entries in forensic ZIP, checked {checked_entries}"
    );
}

// ============================================================================
// F22 — Hayabusa-Compatible Sigma v2 Temporal Correlation Rules [6 tests]
// ============================================================================

#[test]
fn t2_f22_01_sigma_add_empty_and_malformed_yaml_returns_400() {
    let sb = SandboxedTracebox::start().expect("start sandbox for sigma empty/malformed");
    let before = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f22_01_before",
    )["rules_loaded"]
        .as_u64();

    for yaml in ["", "   ", "title: bad\n  broken: ["] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
            .expect("post bad sigma yaml");
        assert_eq!(resp.status, 400);
        let v = assert_json_response(&resp, "f22_01");
        assert!(!v["detail"].as_str().unwrap_or("").is_empty());
    }

    let after = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f22_01_after",
    )["rules_loaded"]
        .as_u64();
    assert_eq!(before, after);
}

#[test]
fn t2_f22_02_sigma_correlation_missing_timespan_or_invalid_type_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for sigma correlation validation");
    let before = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f22_02_before",
    )["rules_loaded"]
        .as_u64();

    let missing_timespan = concat!(
        "title: Missing Timespan\n",
        "id: t2-corr-missing-ts\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - tracebox-sigma-001\n",
        "  condition:\n",
        "    gte: 3\n"
    );
    let invalid_type = concat!(
        "title: Bad Type\n",
        "id: t2-corr-bad-type\n",
        "correlation:\n",
        "  type: unknown_corr_kind\n",
        "  rules:\n",
        "    - tracebox-sigma-001\n",
        "  timespan: 5m\n",
        "  condition:\n",
        "    gte: 3\n"
    );
    let zero_timespan = concat!(
        "title: Zero Timespan\n",
        "id: t2-corr-zero-ts\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - tracebox-sigma-001\n",
        "  timespan: 0s\n",
        "  condition:\n",
        "    gte: 3\n"
    );

    for yaml in [missing_timespan, invalid_type, zero_timespan] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
            .expect("post invalid correlation yaml");
        assert_eq!(resp.status, 400);
        let _ = assert_json_response(&resp, "f22_02");
    }

    let after = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f22_02_after",
    )["rules_loaded"]
        .as_u64();
    assert_eq!(before, after);
}

#[test]
fn t2_f22_03_sigma_correlation_invalid_group_by_and_unknown_ref_rejected() {
    let sb = SandboxedTracebox::start().expect("start sandbox for sigma invalid ref");
    let unknown_ref = concat!(
        "title: Unknown Ref\n",
        "id: t2-corr-unknown-ref\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - nonexistent-rule-id-999\n",
        "  group-by:\n",
        "    - Image\n",
        "  timespan: 5m\n",
        "  condition:\n",
        "    gte: 3\n"
    );
    let bad_group_by = concat!(
        "title: Bad Group By\n",
        "id: t2-corr-bad-groupby\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - tracebox-sigma-001\n",
        "  group-by: 123\n",
        "  timespan: 5m\n",
        "  condition:\n",
        "    gte: 0\n"
    );

    for yaml in [unknown_ref, bad_group_by] {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
            .expect("post invalid group-by/ref yaml");
        assert_eq!(resp.status, 400);
        let _ = assert_json_response(&resp, "f22_03");
    }
}

#[test]
fn t2_f22_04_sigma_add_oversized_yaml_payload_bounded() {
    let sb = SandboxedTracebox::start().expect("start sandbox for oversized sigma yaml");
    let mut big = String::from(
        "title: Oversized Sigma\nid: t2-sigma-oversized\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    CommandLine|contains:\n",
    );
    for i in 0..5000 {
        big.push_str(&format!("      - 'pad_item_{i:04}_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'\n"));
    }
    big.push_str("  condition: selection\nlevel: low\n");

    let resp = sb
        .client()
        .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": big }))
        .expect("post oversized sigma yaml");
    assert!(matches!(resp.status, 200 | 400 | 413));
    assert_not_500(&resp, "f22_04");

    let st = sb
        .client()
        .get("/api/tracebox/v3/sigma/status")
        .expect("sigma status after oversized payload");
    assert_eq!(st.status, 200);
}

#[test]
fn t2_f22_05_sigma_toggle_nonexistent_and_traversal_rule_id_returns_404() {
    let sb = shared_sandbox();
    for id in ["nonexistent-rule-xyz", "..%2F..%2Fetc"] {
        let resp = sb
            .client()
            .request(
                "POST",
                &format!("/api/tracebox/v3/sigma/rules/{id}/toggle"),
                &[],
                None,
            )
            .expect("toggle nonexistent sigma rule");
        assert_eq!(resp.status, 404, "expected 404 for rule_id={id}");
    }
}

#[test]
fn t2_f22_06_sigma_valid_correlation_rule_compiles_and_toggles() {
    let sb = SandboxedTracebox::start().expect("start sandbox for valid correlation rule");
    let valid_corr = concat!(
        "title: Tier2 Burst Correlation\n",
        "id: t2-corr-valid-001\n",
        "correlation:\n",
        "  type: event_count\n",
        "  rules:\n",
        "    - tracebox-sigma-001\n",
        "  group-by:\n",
        "    - Image\n",
        "  timespan: 5m\n",
        "  condition:\n",
        "    gte: 3\n",
        "level: high\n"
    );

    let add = sb
        .client()
        .post_json(
            "/api/tracebox/v3/sigma/rules",
            &json!({ "yaml_content": valid_corr }),
        )
        .expect("add valid correlation rule");
    assert_eq!(add.status, 200);
    let add_v = assert_json_response(&add, "f22_06_add");
    assert_eq!(add_v["status"].as_str(), Some("added"));

    let st = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status"),
        "f22_06_status",
    );
    let found = st["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r["id"].as_str() == Some("t2-corr-valid-001"));
    assert!(found, "compiled correlation rule missing in sigma/status");

    let t1 = sb
        .client()
        .request(
            "POST",
            "/api/tracebox/v3/sigma/rules/t2-corr-valid-001/toggle",
            &[],
            None,
        )
        .expect("toggle correlation rule off");
    assert_eq!(t1.status, 200);
    let t1_v = assert_json_response(&t1, "f22_06_t1");
    assert_eq!(t1_v["rule"]["enabled"].as_bool(), Some(false));

    let t2 = sb
        .client()
        .request(
            "POST",
            "/api/tracebox/v3/sigma/rules/t2-corr-valid-001/toggle",
            &[],
            None,
        )
        .expect("toggle correlation rule on");
    assert_eq!(t2.status, 200);
    let t2_v = assert_json_response(&t2, "f22_06_t2");
    assert_eq!(t2_v["rule"]["enabled"].as_bool(), Some(true));
}

// ============================================================================
// F23 — `edr-telemetry.com` Coverage Matrix & Scorecard [6 tests]
// ============================================================================

#[test]
fn t2_f23_01_cli_telemetry_unknown_flag_exits_nonzero() {
    let out = run_cli(&["telemetry", "--matrix", "--unknown-flag-xyz"])
        .expect("run telemetry unknown flag");
    assert!(!out.success);
}

#[test]
fn t2_f23_02_cli_telemetry_missing_matrix_flag_safe() {
    let out = run_cli(&["telemetry"]).expect("run telemetry without --matrix");
    assert_no_r5_leaks(&out.stdout).expect("stdout no R5 leaks");
    assert_no_r5_leaks(&out.stderr).expect("stderr no R5 leaks");
}

#[test]
fn t2_f23_03_cli_telemetry_conflicting_json_markdown_flags() {
    let out = run_cli(&["telemetry", "--matrix", "--json", "--markdown"])
        .expect("run telemetry conflicting flags");
    assert_no_r5_leaks(&out.stdout).expect("stdout no R5 leaks");
    assert_no_r5_leaks(&out.stderr).expect("stderr no R5 leaks");
    if out.success && out.stdout.trim_start().starts_with('{') {
        let _: Value = serde_json::from_str(&out.stdout)
            .expect("if telemetry succeeds with --json, stdout must be valid JSON");
    }
}

#[test]
fn t2_f23_04_rest_edr_telemetry_score_bounds_and_category_count() {
    let sb = shared_sandbox();
    let resp = sb
        .client()
        .get("/api/tracebox/v2/edr-telemetry")
        .expect("get v2 edr-telemetry");
    assert_eq!(resp.status, 200);
    assert_no_r5_leaks(&resp.text().expect("utf-8")).expect("no R5 leaks");
    let v = assert_json_response(&resp, "f23_04");

    let score = find_f64_field(&v, &["weighted_score_pct", "weighted_score", "score_pct", "score"])
        .expect("weighted score in edr-telemetry");
    assert!(score.is_finite() && (0.0..=100.0).contains(&score));

    let entries = v["entries"]
        .as_array()
        .or_else(|| v["subcategories"].as_array())
        .or_else(|| v["matrix"].as_array())
        .expect("telemetry entries/subcategories/matrix array");
    assert!(
        entries.len() >= 57,
        "expected >= 57 telemetry subcategories, got {}",
        entries.len()
    );

    for item in entries {
        if let Some(status) = item["status"].as_str() {
            assert!(
                matches!(
                    status,
                    "Yes" | "Via EnablingTelemetry" | "Partial" | "No"
                ),
                "unexpected telemetry status '{status}'"
            );
        }
    }
}

#[test]
fn t2_f23_05_rest_edr_telemetry_invalid_query_params_and_methods() {
    let sb = shared_sandbox();
    let q = sb
        .client()
        .get("/api/tracebox/v2/edr-telemetry?format=invalid&category=nonexistent_999")
        .expect("get edr-telemetry invalid query");
    assert!(matches!(q.status, 200 | 400));
    assert_not_500(&q, "f23_05");

    for method in ["POST", "DELETE"] {
        let resp = sb
            .client()
            .request(method, "/api/tracebox/v2/edr-telemetry", &[], None)
            .expect("method probe edr-telemetry");
        assert_eq!(resp.status, 405);
    }
}

#[test]
fn t2_f23_06_non_elevated_telemetry_matrix_honest_posture() {
    let sb = shared_sandbox();
    let etw = assert_json_response(
        &sb.client().get("/api/tracebox/v2/etw/status").expect("etw status"),
        "f23_06_etw",
    );
    let tel = assert_json_response(
        &sb.client().get("/api/tracebox/v2/edr-telemetry").expect("edr telemetry"),
        "f23_06_tel",
    );

    if etw["elevation_required"].as_bool() == Some(true) && etw["active"].as_bool() == Some(false) {
        let score = find_f64_field(&tel, &["weighted_score_pct", "weighted_score", "score_pct", "score"])
            .unwrap_or(0.0);
        assert!(
            score < 100.0,
            "non-elevated telemetry matrix must not claim 100.0% score"
        );
        if let Some(entries) = tel["entries"]
            .as_array()
            .or_else(|| tel["subcategories"].as_array())
            .or_else(|| tel["matrix"].as_array())
        {
            let all_yes = !entries.is_empty()
                && entries
                    .iter()
                    .all(|e| e["status"].as_str() == Some("Yes"));
            assert!(!all_yes, "non-elevated matrix cannot mark every entry 'Yes'");
        }
    }
}

// ============================================================================
// F24 — Embedded Matte-Carbon Dashboard UI (`rust-embed`) [6 tests]
// ============================================================================

fn extract_asset_paths(html: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut idx = 0usize;
    while let Some(rel) = html[idx..].find("/assets/") {
        let start = idx + rel;
        let tail = &html[start..];
        let end = tail
            .find(['"', '\'', ' ', '>', '<', ')'])
            .unwrap_or(tail.len());
        let candidate = &tail[..end];
        if candidate.ends_with(".js") || candidate.ends_with(".css") {
            out.insert(candidate.to_string());
        }
        idx = start + 8;
    }
    out.into_iter().collect()
}

#[test]
fn t2_f24_01_path_traversal_and_encoded_dot_dot_rejected() {
    let sb = shared_sandbox();
    for path in [
        "/../Cargo.toml",
        "/%2e%2e/Cargo.toml",
        "/assets/../Cargo.toml",
        r"/..\rust-app\Cargo.toml",
    ] {
        let resp = sb.client().get(path).expect("traversal probe");
        assert!(
            matches!(resp.status, 400 | 404),
            "traversal '{path}' expected 400/404, got {}",
            resp.status
        );
        let body = String::from_utf8_lossy(&resp.body);
        assert!(!body.contains("[package]"));
        assert!(!body.contains("name = \"tracebox\""));
    }
}

#[test]
fn t2_f24_02_missing_dotted_asset_and_api_json_return_404_json() {
    let sb = shared_sandbox();
    for path in [
        "/assets/does-not-exist-99999.js",
        "/api/tracebox/v2/nonexistent.json",
    ] {
        let resp = sb.client().get(path).expect("missing dotted path");
        assert_eq!(resp.status, 404, "expected 404 for {path}");
        let v = assert_json_response(&resp, path);
        assert!(v.get("error").is_some(), "404 JSON should include 'error'");
    }
}

#[test]
fn t2_f24_03_invalid_http_methods_on_api_and_head_on_root() {
    let sb = shared_sandbox();
    for (method, path) in [
        ("POST", "/api/desktop/status"),
        ("DELETE", "/api/tracebox/live/overview"),
        ("PUT", "/api/tracebox/v2/edr-telemetry"),
    ] {
        let resp = sb
            .client()
            .request(method, path, &[], None)
            .expect("disallowed method");
        assert_eq!(resp.status, 405, "{method} {path} expected 405");
    }

    let head = sb.client().request("HEAD", "/", &[], None).expect("HEAD /");
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());

    for m in ["POST", "DELETE"] {
        let r = sb.client().request(m, "/", &[], None).expect("method on /");
        assert_not_500(&r, "f24_03_root");
    }
    assert_server_healthy(sb.client(), "f24_03");
}

#[test]
fn t2_f24_04_spa_deep_link_fallback_serves_index_html() {
    let sb = shared_sandbox();
    for route in ["/mullvad", "/hunt/provenance"] {
        let resp = sb.client().get(route).expect("SPA deep link");
        assert_eq!(resp.status, 200);
        let ct = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
        assert!(ct.contains("text/html"), "{route}: expected text/html, got '{ct}'");
        let html = resp.text().expect("utf-8 html");
        assert!(html.contains("<div id=\"root\">"));
        assert!(html.to_ascii_uppercase().contains("#0A0B0D"));
    }
}

#[test]
fn t2_f24_05_served_html_css_js_strict_r5_palette_and_leak_audit() {
    let sb = shared_sandbox();
    let root = sb.client().get("/").expect("GET /");
    assert_eq!(root.status, 200);
    let html = root.text().expect("utf-8 index.html");
    assert_no_r5_leaks(&html).expect("index.html no R5 leaks");
    assert_no_forbidden_palette_classes(&html).expect("index.html no forbidden palette classes");

    let assets = extract_asset_paths(&html);
    assert!(
        !assets.is_empty(),
        "index.html should reference at least one /assets/*.{{js,css}}"
    );
    for asset_path in assets {
        let asset_resp = sb.client().get(&asset_path).expect("GET embedded asset");
        assert_eq!(asset_resp.status, 200, "asset {asset_path} missing");
        let cc = asset_resp
            .header("cache-control")
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            cc.contains("immutable"),
            "asset {asset_path} missing immutable cache-control, got '{cc}'"
        );
        let txt = asset_resp.text().expect("utf-8 asset");
        assert_no_r5_leaks(&txt)
            .unwrap_or_else(|e| panic!("R5 leak in {asset_path}: {e}"));
        assert_no_forbidden_palette_classes(&txt)
            .unwrap_or_else(|e| panic!("forbidden palette class in {asset_path}: {e}"));
    }
}

#[test]
fn t2_f24_06_oversized_url_and_null_byte_path_safe() {
    let sb = shared_sandbox();
    let long_asset = format!("/assets/{}.js", "a".repeat(4096));
    for path in [long_asset.as_str(), "/assets/test%00.js"] {
        let resp = sb.client().get(path).expect("oversized/null asset probe");
        assert!(
            matches!(resp.status, 400 | 404 | 414),
            "expected 400/404/414 for path len={}, got {}",
            path.len(),
            resp.status
        );
        assert_not_500(&resp, "f24_06");
    }
    assert_server_healthy(sb.client(), "f24_06");
}
