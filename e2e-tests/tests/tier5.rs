//! Tier 5 White-Box Adversarial Coverage Hardening E2E Tests (`t5_01`..`t5_06`).
//!
//! Exercises all security boundaries, parser edge cases, strict JSON rejection,
//! path-traversal guards, SSRF / Split-DNS hardening, Sigma validation, and R5
//! hygiene across the compiled `tracebox.exe` binary inside isolated `TempDir`
//! sandboxes.

use std::io::{Cursor, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

use serde_json::{json, Value};
use tracebox_e2e_tests::{
    assert_no_forbidden_palette_classes, assert_no_r5_leaks, verify_forensic_zip,
    HttpConnectProbe, HttpResponse, SandboxedTracebox, Socks5Probe,
};
use zip::ZipArchive;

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

fn extract_host_port(url: &str) -> u16 {
    url.trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .unwrap_or(url)
        .rsplit_once(':')
        .and_then(|(_, p)| p.trim_end_matches('/').parse::<u16>().ok())
        .expect("valid host:port URL")
}

#[test]
fn t5_01_malformed_json_rejected_on_profile99_and_process_control() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_01");

    // 1. Malformed raw JSON & mismatched types on profile99/arm must return 400/422, never 200
    let bad_raw = sb
        .client()
        .post_raw(
            "/api/tracebox/v2/deception/profile99/arm",
            "application/json",
            b"{bad",
        )
        .expect("POST malformed profile99/arm");
    assert!(
        matches!(bad_raw.status, 400 | 422),
        "expected 400/422 for malformed JSON on profile99/arm, got {}",
        bad_raw.status
    );
    let _ = assert_json_response(&bad_raw, "t5_01_p99_bad_raw");

    let bad_type = sb
        .client()
        .post_json(
            "/api/tracebox/v2/deception/profile99/arm",
            &json!({ "browser": 123 }),
        )
        .expect("POST wrong-type profile99/arm");
    assert!(
        matches!(bad_type.status, 400 | 422),
        "expected 400/422 for wrong field type on profile99/arm, got {}",
        bad_type.status
    );
    let _ = assert_json_response(&bad_type, "t5_01_p99_bad_type");

    // Status must remain unarmed after rejected requests
    let st_unarmed = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("GET profile99/status");
    assert_eq!(st_unarmed.status, 200);
    assert_eq!(
        assert_json_response(&st_unarmed, "t5_01_p99_st_unarmed")["armed"].as_bool(),
        Some(false)
    );

    // 2. Malformed JSON & mismatched types on process control endpoints must reject with 400/422 BEFORE containment
    for action in ["suspend", "resume", "kill"] {
        let path = format!("/api/tracebox/runtime/process/999999/{action}");
        let r_bad = sb
            .client()
            .post_raw(&path, "application/json", b"{bad")
            .expect("POST malformed process control");
        assert!(
            matches!(r_bad.status, 400 | 422),
            "expected 400/422 for malformed JSON on {path}, got {}",
            r_bad.status
        );
        let _ = assert_json_response(&r_bad, &format!("t5_01_{action}_bad"));

        let r_type = sb
            .client()
            .post_json(&path, &json!({ "reason": 12345 }))
            .expect("POST wrong-type process control");
        assert!(
            matches!(r_type.status, 400 | 422),
            "expected 400/422 for wrong field type on {path}, got {}",
            r_type.status
        );
        let _ = assert_json_response(&r_type, &format!("t5_01_{action}_type"));
    }

    // 3. Truly empty body on profile99/arm must still default cleanly to 200 inside sandbox
    let ok_empty = sb
        .client()
        .post_raw("/api/tracebox/v2/deception/profile99/arm", "text/plain", b"")
        .expect("POST empty body profile99/arm");
    assert_eq!(ok_empty.status, 200);
    let ok_json = assert_json_response(&ok_empty, "t5_01_p99_empty_ok");
    assert_eq!(ok_json["armed"].as_bool(), Some(true));
    assert_eq!(ok_json["local_state_untouched"].as_bool(), Some(true));
}

#[test]
fn t5_02_profile99_custom_dir_blocks_traversal_and_unc_paths() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_02");
    let escaped_sibling = sb
        .sandbox_dir()
        .parent()
        .unwrap_or(sb.sandbox_dir())
        .join("t5_02_outside_p99");
    let _ = std::fs::remove_dir_all(&escaped_sibling);

    let traversal_inside = format!("{}\\sub\\..\\..\\outside_p99", sb.root_dir().display());
    for bad_dir in [
        r"..\t5_02_outside_p99",
        r"..\..\outside_p99",
        traversal_inside.as_str(),
        r"\\127.0.0.1\c$\temp\p99",
        r"\\?\C:\Temp\p99",
        r"\\.\pipe\p99",
        r"//127.0.0.1/share/p99",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files\Evil",
        r"C:\Windows.\p99_test",
        r"C:\Windows \p99_test",
        r"C:\Program Files.\p99_test",
        r"C:\Progra~1\p99_test",
        r"C:\ProgramData.\p99_test",
        r"C:\$Recycle.Bin.\p99_test",
        "relative_p99_dir",
    ] {
        let resp = sb
            .client()
            .post_json(
                "/api/tracebox/v2/deception/profile99/arm",
                &json!({ "browser": "chrome", "custom_dir": bad_dir }),
            )
            .expect("POST profile99/arm traversal probe");
        assert!(
            matches!(resp.status, 400 | 403),
            "custom_dir '{bad_dir}' must be rejected with 400/403, got {} ({})",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        let _ = assert_json_response(&resp, "t5_02_rejected");
    }

    assert!(
        !escaped_sibling.exists(),
        "outside directory '{}' must NOT be created",
        escaped_sibling.display()
    );
    let st = sb
        .client()
        .get("/api/tracebox/v2/deception/profile99/status")
        .expect("GET profile99/status");
    assert_eq!(
        assert_json_response(&st, "t5_02_st")["armed"].as_bool(),
        Some(false)
    );
}

#[test]
fn t5_03_split_proxy_blocks_ipv6_transition_ssrf_raw_ip_and_qdcount2_dns() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_03");
    let enable = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({
                "enabled": true,
                "socks5_port": 0,
                "http_port": 0,
                "split_dns_port": 0,
                "domains": ["stream.example.com"]
            }),
        )
        .expect("enable split-proxy");
    assert_eq!(enable.status, 200);
    let cfg = assert_json_response(&enable, "t5_03_enable");
    let socks_port = cfg["socks5_port"].as_u64().expect("socks5_port") as u16;
    let http_port = cfg["http_port"].as_u64().expect("http_port") as u16;
    let dns_port = cfg["split_dns_port"].as_u64().expect("split_dns_port") as u16;
    assert!(socks_port > 0 && http_port > 0 && dns_port > 0);

    let socks_addr = format!("127.0.0.1:{socks_port}");
    let http_addr = format!("127.0.0.1:{http_port}");
    let dns_addr = format!("127.0.0.1:{dns_port}");
    let timeout = Duration::from_secs(3);

    // 0. upstream_dns must reject IPv4-translated ::ffff:0:0:0/96 SSRF
    let bad_up = sb
        .client()
        .post_json(
            "/api/mullvad/split-proxy",
            &json!({ "upstream_dns": "[::ffff:0:127.0.0.1]:53" }),
        )
        .expect("POST split-proxy ipv4-translated upstream_dns");
    assert_eq!(
        bad_up.status, 400,
        "upstream_dns '[::ffff:0:127.0.0.1]:53' must be rejected with 400, got {}",
        bad_up.status
    );
    let _ = assert_json_response(&bad_up, "t5_03_bad_upstream_v4trans");

    // 1. HTTP CONNECT must return 403 (never 502) on IPv6 transition SSRF & raw external IPs
    for target in [
        "[64:ff9b::127.0.0.1]:443",
        "[2002:7f00:0001::]:443",
        "[::127.0.0.1]:443",
        "[::ffff:0:127.0.0.1]:443",
        "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]:443",
        "93.184.216.34:443",
        "8.8.8.8:443",
    ] {
        let status = HttpConnectProbe::probe_connect(&http_addr, target, timeout)
            .unwrap_or_else(|e| panic!("HTTP CONNECT {target} probe failed: {e}"));
        assert_eq!(
            status, 403,
            "HTTP CONNECT '{target}' must be blocked with 403 Forbidden, got {status}"
        );
    }

    // 2. SOCKS5 must return REP=0x02 (not allowed by ruleset) on IPv6 transition SSRF & raw external IPs
    let nat64_loopback: [u8; 16] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1];
    let sixto4_loopback: [u8; 16] = [0x20, 0x02, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let v4compat_loopback: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1];
    let v4trans_loopback: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 127, 0, 0, 1];
    for ip6 in [nat64_loopback, sixto4_loopback, v4compat_loopback, v4trans_loopback] {
        let rep = Socks5Probe::probe_connect_ipv6(&socks_addr, ip6, 443, timeout)
            .expect("SOCKS5 IPv6 transition probe");
        assert_eq!(rep, 0x02, "SOCKS5 IPv6 SSRF must reply REP=0x02, got 0x{rep:02x}");
    }

    let rep_v4 = Socks5Probe::probe_connect_ipv4(&socks_addr, [93, 184, 216, 34], 443, timeout)
        .expect("SOCKS5 raw IPv4 probe");
    assert_eq!(rep_v4, 0x02, "SOCKS5 raw IPv4 allowlist bypass must reply REP=0x02");

    let rep_dom_ip = Socks5Probe::probe_connect_domain(&socks_addr, "93.184.216.34", 443, timeout)
        .expect("SOCKS5 ATYP=0x03 raw IP probe");
    assert_eq!(
        rep_dom_ip, 0x02,
        "SOCKS5 ATYP=0x03 raw IP allowlist bypass must reply REP=0x02"
    );

    // 3. Split-DNS must refuse qdcount=2 smuggling (Q1=allowlisted, Q2=internal)
    let mut qd2 = vec![
        0x55, 0xAA, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    qd2.extend_from_slice(b"\x06stream\x07example\x03com\x00\x00\x01\x00\x01");
    qd2.extend_from_slice(b"\x06secret\x08internal\x04corp\x00\x00\x01\x00\x01");
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind UDP client");
    udp.set_read_timeout(Some(timeout)).unwrap();
    udp.send_to(&qd2, &dns_addr).expect("send qdcount=2 DNS query");
    let mut rbuf = [0u8; 256];
    let (rn, _) = udp.recv_from(&mut rbuf).expect("recv Split-DNS reply");
    assert!(rn >= 12);
    assert_eq!(rbuf[3] & 0x0F, 5, "qdcount=2 DNS query must return RCODE=5 REFUSED");

    // 4. Verify counters incremented accurately
    let st = assert_json_response(
        &sb.client().get("/api/mullvad/split-proxy").expect("GET split-proxy"),
        "t5_03_counters",
    );
    assert!(st["ssrf_blocked_count"].as_u64().unwrap_or(0) >= 7);
    assert!(st["allowlist_blocked_count"].as_u64().unwrap_or(0) >= 4);
    assert!(st["dns_queries_refused"].as_u64().unwrap_or(0) >= 1);
}

#[test]
fn t5_04_sigma_rest_rejects_empty_all_and_unsupported_modifiers() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_04");
    let before = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status before"),
        "t5_04_before",
    )["rules_loaded"]
        .as_u64()
        .expect("rules_loaded");

    let invalid_rules = [
        ("empty_all", "title: EmptyAll\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    Image|contains|all: []\n  condition: sel\n"),
        ("base64_mod", "title: BadBase64\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    CommandLine|base64: foo\n  condition: sel\n"),
        ("base64offset_mod", "title: BadBase64Offset\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    CommandLine|base64offset: foo\n  condition: sel\n"),
        ("windash_mod", "title: BadWindash\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    CommandLine|windash: -enc\n  condition: sel\n"),
        ("chained_corr", "title: ChainedCorr\ncorrelation:\n  type: event_count\n  rules:\n    - tracebox-sigma-v2-001\n  timespan: 60s\n  condition:\n    gte: 2\n"),
    ];

    for (name, yaml) in invalid_rules {
        let resp = sb
            .client()
            .post_json("/api/tracebox/v3/sigma/rules", &json!({ "yaml_content": yaml }))
            .unwrap_or_else(|e| panic!("POST invalid sigma {name}: {e}"));
        assert_eq!(
            resp.status, 400,
            "Sigma rule '{name}' must be rejected with 400, got {} ({})",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        let _ = assert_json_response(&resp, &format!("t5_04_{name}"));
    }

    let after = assert_json_response(
        &sb.client().get("/api/tracebox/v3/sigma/status").expect("sigma status after"),
        "t5_04_after",
    )["rules_loaded"]
        .as_u64()
        .expect("rules_loaded");
    assert_eq!(after, before, "rejected Sigma rules must not alter rules_loaded");
}

#[test]
fn t5_05_server_path_traversal_and_r5_sweep() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_05");
    let port = extract_host_port(sb.base_url());

    // Raw TCP traversal probes against embedded UI server (preserves un-normalized %2e%2e / ..%2f)
    for raw_path in [
        "/%2e%2e/Cargo.toml",
        "/..%2fCargo.toml",
        "/%5c..%5cCargo.toml",
        "/nonexistent_asset_t5.js",
    ] {
        let mut tcp = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect raw TCP");
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!("GET {raw_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        tcp.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        let _ = tcp.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 404") || text.starts_with("HTTP/1.1 400"),
            "traversal/missing UI path '{raw_path}' must return 404/400, got: {text}"
        );
    }

    // Query parameter validation boundaries (must never 500)
    for bad_q in [
        "/api/tracebox/v2/wire/status?limit=abc",
        "/api/tracebox/v2/wire/status?pqc_only=maybe",
        "/api/tracebox/v2/wire/status?min_rtt_ratio=NaN",
        "/api/tracebox/v2/wire/status?min_rtt_ratio=-1",
        "/api/tracebox/v2/sensor/status?limit=notanint",
        "/api/tracebox/v2/edr-telemetry?format=xml",
        "/api/tracebox/live/processes?min_risk=NaN",
        "/api/tracebox/live/processes?min_risk=inf",
        "/api/tracebox/live/processes?min_risk=-1",
    ] {
        let resp = sb.client().get(bad_q).expect("GET bad query");
        assert_eq!(resp.status, 400, "invalid query '{bad_q}' must return 400, got {}", resp.status);
    }

    // R5 leak sweep across v2/v3 endpoints
    for ep in [
        "/api/desktop/status",
        "/api/tracebox/v2/wfp/status",
        "/api/tracebox/v2/etw/status",
        "/api/tracebox/v2/integrity/processes",
        "/api/tracebox/v2/wire/status",
        "/api/tracebox/v2/memory/anti-evasion",
        "/api/tracebox/v2/byovd",
        "/api/tracebox/v2/surveillance",
        "/api/tracebox/v3/provenance/graph",
        "/api/tracebox/v2/ai/status",
        "/api/tracebox/v2/sensor/status",
        "/api/tracebox/v2/edr-telemetry",
        "/api/tracebox/v3/sigma/status",
    ] {
        let resp = sb.client().get(ep).unwrap_or_else(|e| panic!("GET {ep}: {e}"));
        assert_eq!(resp.status, 200, "GET {ep} expected 200, got {}", resp.status);
        let body = resp.text().expect("utf-8 body");
        assert_no_r5_leaks(&body).unwrap_or_else(|e| panic!("R5 leak on {ep}: {e}"));
    }
}

#[test]
fn t5_06_forensic_export_timeline_escapes_script_breakout_and_all_json_entries_r5_clean() {
    let sb = SandboxedTracebox::start().expect("start sandbox for t5_06");

    // Populate state via atomic bench & Profile 99 arm inside sandbox
    let bench_resp = sb
        .client()
        .post_json("/api/tracebox/v2/bench/atomic", &json!({}))
        .expect("POST bench/atomic");
    assert_eq!(bench_resp.status, 200);

    let p99_dir = sb.sandbox_dir().join("p99_t5_06");
    std::fs::create_dir_all(&p99_dir).unwrap();
    let p99_resp = sb
        .client()
        .post_json(
            "/api/tracebox/v2/deception/profile99/arm",
            &json!({ "browser": "chrome", "custom_dir": p99_dir.to_string_lossy() }),
        )
        .expect("POST profile99/arm");
    assert_eq!(p99_resp.status, 200);

    let zip_resp = sb
        .client()
        .post_json("/api/tracebox/v2/forensics/export", &json!({}))
        .expect("POST forensics/export");
    assert_eq!(zip_resp.status, 200);

    let report = verify_forensic_zip(&zip_resp.body).expect("verify forensic zip");
    assert!(report.manifest_entry_count >= 5);

    let mut archive = ZipArchive::new(Cursor::new(&zip_resp.body)).expect("open forensic zip");
    let mut saw_timeline = false;
    let mut checked_entries = 0usize;
    for idx in 0..archive.len() {
        let mut f = archive.by_index(idx).expect("zip entry");
        let name = f.name().expect("entry name").to_string();
        if name.ends_with('/') {
            continue;
        }
        let mut content = String::new();
        f.read_to_string(&mut content).expect("utf-8 zip entry");
        assert_no_r5_leaks(&content)
            .unwrap_or_else(|e| panic!("R5 leak in forensic ZIP entry '{name}': {e}"));
        if name.strip_prefix("./").unwrap_or(&name) == "timeline.html" {
            saw_timeline = true;
            assert_no_forbidden_palette_classes(&content)
                .unwrap_or_else(|e| panic!("forbidden palette class in timeline.html: {e}"));
            // Embedded JSON inside <script> must have exactly one </script> closing tag (no unescaped breakout)
            assert_eq!(
                content.matches("</script>").count(),
                1,
                "timeline.html must contain only its single closing </script> tag"
            );
        }
        checked_entries += 1;
    }
    assert!(saw_timeline, "forensic ZIP must contain timeline.html");
    assert!(checked_entries >= 5);
}
