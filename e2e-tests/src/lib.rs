pub mod forensics;
pub mod http;
pub mod proxy;
pub mod r5;
pub mod sandbox;
pub mod ws;

pub use forensics::{sha256_hex, verify_forensic_zip, ForensicZipReport};
pub use http::{HttpClient, HttpResponse};
pub use proxy::{HttpConnectProbe, HttpConnectReply, Socks5Probe};
pub use r5::{
    assert_json_fields, assert_no_forbidden_palette_classes, assert_no_r5_leaks,
    contains_forbidden_palette_class, contains_r5_leak,
};
pub use sandbox::{
    resolve_tracebox_bin, run_cli, run_cli_in_sandbox, ChildJobGuard, CliOutput, SandboxedTracebox,
};
pub use ws::{base64_encode, compute_ws_accept, sha1_digest, WsClient, WsEnvelope, WsMessage};

/// Complete Wave 1–4 feature identifiers covered by the E2E suite (`F02`–`F24`).
pub const WAVE_FEATURES: [&str; 23] = [
    "F02", "F03", "F04", "F05", "F06", "F07", "F08", "F09", "F10", "F11", "F12", "F13", "F14",
    "F15", "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24",
];

/// Returns all 23 Wave 1–4 feature IDs (`F02` through `F24`).
pub fn all_wave_features() -> &'static [&'static str] {
    &WAVE_FEATURES
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::io::{Cursor, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::json;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    fn read_http_req(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        buf
    }

    #[test]
    fn http_client_parses_content_length_chunked_eof_and_204() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http listener");
        let addr = listener.local_addr().expect("listener addr");

        let server = thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().expect("accept client");
                let raw = read_http_req(&mut stream);
                let req_str = String::from_utf8_lossy(&raw);
                let first_line = req_str.lines().next().unwrap_or("");

                if first_line.starts_with("GET /cl ") {
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Length: 11\r\n",
                        "X-Trace: alpha\r\n",
                        "Connection: close\r\n\r\n",
                        "hello world"
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if first_line.starts_with("GET /chunked ") {
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Transfer-Encoding: chunked\r\n",
                        "Connection: close\r\n\r\n",
                        "5;ext=1\r\nhello\r\n",
                        "6\r\n world\r\n",
                        "0\r\nX-Trailer: ok\r\n\r\n"
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if first_line.starts_with("GET /eof ") {
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Connection: close\r\n\r\n",
                        "eof-payload"
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if first_line.starts_with("GET /empty ") {
                    let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if first_line.starts_with("POST /echo ") {
                    let body_pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let req_body = &raw[body_pos..];
                    let hdr = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        req_body.len()
                    );
                    stream.write_all(hdr.as_bytes()).unwrap();
                    stream.write_all(req_body).unwrap();
                }
                let _ = stream.flush();
            }
        });

        let client = HttpClient::with_timeout(format!("http://{addr}"), Duration::from_secs(5));

        let r1 = client.get("/cl").expect("GET /cl");
        assert_eq!(r1.status, 200);
        assert_eq!(r1.header("x-trace"), Some("alpha"));
        assert_eq!(r1.text().unwrap(), "hello world");

        let r2 = client.get("/chunked").expect("GET /chunked");
        assert_eq!(r2.status, 200);
        assert_eq!(r2.text().unwrap(), "hello world");

        let r3 = client.get("/eof").expect("GET /eof");
        assert_eq!(r3.status, 200);
        assert_eq!(r3.text().unwrap(), "eof-payload");

        let r4 = client.get("/empty").expect("GET /empty");
        assert_eq!(r4.status, 204);
        assert!(r4.body.is_empty());

        let r5 = client
            .post_json("/echo", &json!({ "probe": "ok", "count": 2 }))
            .expect("POST /echo");
        assert_eq!(r5.status, 201);
        let parsed: serde_json::Value = r5.json().expect("parse echoed json");
        assert_eq!(parsed["probe"], "ok");
        assert_eq!(parsed["count"], 2);

        server.join().expect("mock http server joined cleanly");
    }

    fn read_masked_server_frame(stream: &mut TcpStream) -> (bool, u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).expect("read ws frame head");
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        assert!(masked, "client WS frame must be masked per RFC 6455");
        let len7 = hdr[1] & 0x7F;
        let len = match len7 {
            0..=125 => len7 as usize,
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).unwrap();
                u16::from_be_bytes(ext) as usize
            }
            _ => panic!("unexpected 64-bit length in unit test"),
        };
        let mut key = [0u8; 4];
        stream.read_exact(&mut key).unwrap();
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
        (fin, opcode, payload)
    }

    fn encode_server_ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        assert!(payload.len() <= 125);
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn ws_client_verifies_rfc6455_accept_masked_frames_ping_pong_and_close() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ws listener");
        let addr = listener.local_addr().expect("listener addr");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept ws client");
            let req = read_http_req(&mut stream);
            let req_str = String::from_utf8_lossy(&req);
            let client_key = req_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("client Sec-WebSocket-Key");

            let accept = compute_ws_accept(&client_key);
            let mut handshake_and_first = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            // Coalesce an immediate server frame right after \r\n\r\n to test leftover buffering.
            handshake_and_first.extend_from_slice(&encode_server_ws_frame(true, 0x1, b"welcome"));
            stream.write_all(&handshake_and_first).unwrap();
            stream.flush().unwrap();

            let (fin, opcode, payload) = read_masked_server_frame(&mut stream);
            assert!(fin);
            assert_eq!(opcode, 0x1);
            assert_eq!(payload, b"hello-ws");

            // Send Ping and verify automatic Pong from WsClient.
            stream
                .write_all(&encode_server_ws_frame(true, 0x9, b"hb"))
                .unwrap();
            stream.flush().unwrap();

            let (pong_fin, pong_op, pong_payload) = read_masked_server_frame(&mut stream);
            assert!(pong_fin);
            assert_eq!(pong_op, 0xA);
            assert_eq!(pong_payload, b"hb");

            // Send fragmented WsEnvelope across two frames.
            let f1 = encode_server_ws_frame(false, 0x1, b"{\"type\":\"metrics_");
            let f2 = encode_server_ws_frame(true, 0x0, b"tick\",\"payload\":{\"ok\":true}}");
            stream.write_all(&f1).unwrap();
            stream.write_all(&f2).unwrap();
            stream.write_all(&encode_server_ws_frame(true, 0x8, &1000u16.to_be_bytes())).unwrap();
            stream.flush().unwrap();
        });

        let mut ws = WsClient::connect(&format!("ws://{addr}/ws/live"), Duration::from_secs(5))
            .expect("WsClient connect");
        assert_eq!(ws.read_message().unwrap(), WsMessage::Text("welcome".to_string()));

        ws.send_text("hello-ws").expect("send_text");
        assert_eq!(ws.read_message().unwrap(), WsMessage::Ping(b"hb".to_vec()));

        let env = ws.read_json_envelope().expect("read fragmented WsEnvelope");
        assert_eq!(env.msg_type, "metrics_tick");
        assert_eq!(env.payload["ok"], true);

        assert_eq!(ws.read_message().unwrap(), WsMessage::Close(Some(1000)));
        server.join().expect("mock ws server joined");
    }

    #[test]
    fn socks5_and_http_connect_probes_encode_and_parse_replies() {
        let socks_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let socks_addr = socks_listener.local_addr().unwrap();

        let socks_server = thread::spawn(move || {
            for idx in 0..4 {
                let (mut stream, _) = socks_listener.accept().unwrap();
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [0x05, 0x01, 0x00]);
                stream.write_all(&[0x05, 0x00]).unwrap();

                let mut head = [0u8; 4];
                stream.read_exact(&mut head).unwrap();
                assert_eq!(head[0], 0x05);
                assert_eq!(head[1], 0x01);

                match idx {
                    0 => {
                        assert_eq!(head[3], 0x01);
                        let mut rest = [0u8; 6];
                        stream.read_exact(&mut rest).unwrap();
                        assert_eq!(&rest[..4], &[93, 184, 216, 34]);
                        assert_eq!(u16::from_be_bytes([rest[4], rest[5]]), 443);
                        stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                            .unwrap();
                    }
                    1 => {
                        assert_eq!(head[3], 0x01);
                        let mut rest = [0u8; 6];
                        stream.read_exact(&mut rest).unwrap();
                        stream
                            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .unwrap();
                    }
                    2 => {
                        assert_eq!(head[3], 0x03);
                        let mut dlen = [0u8; 1];
                        stream.read_exact(&mut dlen).unwrap();
                        let mut rest = vec![0u8; (dlen[0] as usize) + 2];
                        stream.read_exact(&mut rest).unwrap();
                        assert_eq!(&rest[..rest.len() - 2], b"example.com");
                        assert_eq!(u16::from_be_bytes([rest[rest.len() - 2], rest[rest.len() - 1]]), 443);
                        stream
                            .write_all(&[0x05, 0x00, 0x00, 0x03, 9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 80])
                            .unwrap();
                    }
                    _ => {
                        assert_eq!(head[3], 0x04);
                        let mut rest = [0u8; 18];
                        stream.read_exact(&mut rest).unwrap();
                        stream
                            .write_all(&[
                                0x05, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                0, 1, 0x01, 0xBB,
                            ])
                            .unwrap();
                    }
                }
                let _ = stream.flush();
            }
        });

        let timeout = Duration::from_secs(5);
        let addr_str = socks_addr.to_string();
        assert_eq!(
            Socks5Probe::probe_connect_ipv4(&addr_str, [93, 184, 216, 34], 443, timeout).unwrap(),
            0x00
        );
        assert_eq!(
            Socks5Probe::probe_connect_ipv4(&addr_str, [127, 0, 0, 1], 8080, timeout).unwrap(),
            0x02
        );
        assert_eq!(
            Socks5Probe::probe_connect_domain(&addr_str, "example.com", 443, timeout).unwrap(),
            0x00
        );
        assert_eq!(
            Socks5Probe::probe_connect_ipv6(&addr_str, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443, timeout).unwrap(),
            0x00
        );
        socks_server.join().unwrap();

        let http_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http connect");
        let http_addr = http_listener.local_addr().unwrap();
        let http_server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = http_listener.accept().unwrap();
                let req = read_http_req(&mut stream);
                let req_str = String::from_utf8_lossy(&req);
                if idx == 0 {
                    assert!(req_str.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
                    stream
                        .write_all(
                            b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: tracebox\r\n\r\n",
                        )
                        .unwrap();
                } else {
                    assert!(req_str.starts_with("CONNECT 169.254.169.254:80 HTTP/1.1\r\n"));
                    stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nX-Reason: ssrf-blocked\r\n\r\n")
                        .unwrap();
                }
                let _ = stream.flush();
            }
        });

        let http_proxy_str = http_addr.to_string();
        let ok_reply =
            HttpConnectProbe::probe_connect_reply(&http_proxy_str, "example.com:443", timeout)
                .unwrap();
        assert_eq!(ok_reply.status, 200);
        assert_eq!(
            ok_reply.headers.get("proxy-agent").map(String::as_str),
            Some("tracebox")
        );
        assert_eq!(
            HttpConnectProbe::probe_connect(&http_proxy_str, "169.254.169.254:80", timeout)
                .unwrap(),
            403
        );
        http_server.join().unwrap();
    }

    fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn build_valid_forensic_entries() -> BTreeMap<String, Vec<u8>> {
        let detections = br#"[{"id":"det-1","severity":"high"}]"#.to_vec();
        let audit = br#"{"posture":"ok","filters":3}"#.to_vec();
        let html = concat!(
            "<!doctype html><html><head><style>",
            "body{background:#0A0B0D;color:#E4E7EC;}",
            ".panel{background:#111317;border:1px solid #22262E;}",
            "</style></head><body><main class=\"panel\">Offline Timeline</main></body></html>"
        )
        .as_bytes()
        .to_vec();

        let mut files_map = BTreeMap::new();
        files_map.insert("detections.json".to_string(), detections.clone());
        files_map.insert("audit.json".to_string(), audit.clone());
        files_map.insert("timeline.html".to_string(), html.clone());

        let mut manifest_digests = BTreeMap::new();
        for (name, content) in &files_map {
            manifest_digests.insert(name.clone(), sha256_hex(content));
        }
        let manifest_bytes = serde_json::to_vec_pretty(&json!({
            "schema_version": 2,
            "files": manifest_digests,
        }))
        .unwrap();
        let sig_bytes = format!("{}  manifest.json\n", sha256_hex(&manifest_bytes)).into_bytes();

        files_map.insert("manifest.json".to_string(), manifest_bytes);
        files_map.insert("SIGNATURE.sha256".to_string(), sig_bytes);
        files_map
    }

    #[test]
    fn forensic_zip_verifier_accepts_valid_and_rejects_tampered_or_cdn_html() {
        let valid_map = build_valid_forensic_entries();
        let valid_refs: Vec<(&str, &[u8])> = valid_map
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let valid_zip = build_zip_bytes(&valid_refs);

        let report = verify_forensic_zip(&valid_zip).expect("valid forensic zip should pass");
        assert_eq!(report.manifest_entry_count, 3);
        assert_eq!(report.entry_names.len(), 5);
        assert!(report.timeline_html_bytes > 50);

        // 1. Tamper detections.json without updating manifest.json.
        let mut tampered_entry = valid_map.clone();
        tampered_entry.insert("detections.json".to_string(), br#"[{"tampered":true}]"#.to_vec());
        let tampered_refs: Vec<(&str, &[u8])> = tampered_entry
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&tampered_refs)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "unexpected err: {err}");

        // 2. Tamper SIGNATURE.sha256.
        let mut bad_sig = valid_map.clone();
        bad_sig.insert("SIGNATURE.sha256".to_string(), vec![b'0'; 64]);
        let bad_sig_refs: Vec<(&str, &[u8])> = bad_sig
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&bad_sig_refs)).unwrap_err();
        assert!(err.contains("SIGNATURE.sha256 mismatch"), "unexpected err: {err}");

        // 3. Inject unmanifested entry.
        let mut extra = valid_map.clone();
        extra.insert("rogue.txt".to_string(), b"injected".to_vec());
        let extra_refs: Vec<(&str, &[u8])> = extra
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&extra_refs)).unwrap_err();
        assert!(err.contains("unmanifested"), "unexpected err: {err}");

        // 4. External https:// CDN in timeline.html (re-signed properly to verify HTML check triggers).
        let mut cdn_html = valid_map.clone();
        let bad_html = concat!(
            "<!doctype html><html><head>",
            "<script src=\"https://cdn.example.invalid/chart.js\"></script>",
            "<style>body{background:#0A0B0D;}.p{background:#111317;}</style>",
            "</head><body></body></html>"
        )
        .as_bytes()
        .to_vec();
        cdn_html.insert("timeline.html".to_string(), bad_html);
        let re_manifest = serde_json::to_vec(&json!({
            "files": {
                "detections.json": sha256_hex(&cdn_html["detections.json"]),
                "audit.json": sha256_hex(&cdn_html["audit.json"]),
                "timeline.html": sha256_hex(&cdn_html["timeline.html"]),
            }
        }))
        .unwrap();
        cdn_html.insert(
            "SIGNATURE.sha256".to_string(),
            sha256_hex(&re_manifest).into_bytes(),
        );
        cdn_html.insert("manifest.json".to_string(), re_manifest);
        let cdn_refs: Vec<(&str, &[u8])> = cdn_html
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&cdn_refs)).unwrap_err();
        assert!(err.contains("external"), "unexpected err: {err}");

        // 5. Missing Matte-Carbon palette (#0A0B0D / #111317).
        let mut no_palette = valid_map.clone();
        let plain_html = b"<!doctype html><html><body>plain</body></html>".to_vec();
        no_palette.insert("timeline.html".to_string(), plain_html);
        let re_manifest_2 = serde_json::to_vec(&json!({
            "files": {
                "detections.json": sha256_hex(&no_palette["detections.json"]),
                "audit.json": sha256_hex(&no_palette["audit.json"]),
                "timeline.html": sha256_hex(&no_palette["timeline.html"]),
            }
        }))
        .unwrap();
        no_palette.insert(
            "SIGNATURE.sha256".to_string(),
            sha256_hex(&re_manifest_2).into_bytes(),
        );
        no_palette.insert("manifest.json".to_string(), re_manifest_2);
        let np_refs: Vec<(&str, &[u8])> = no_palette
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&np_refs)).unwrap_err();
        assert!(err.contains("Matte-Carbon"), "unexpected err: {err}");

        // 6. Forbidden Tailwind palette class in timeline.html.
        let mut bad_class = valid_map;
        let cyan_html = concat!(
            "<!doctype html><html><head><style>body{background:#0A0B0D;}.p{background:#111317;}</style></head>",
            "<body class=\"bg-cyan-500\">bad</body></html>"
        )
        .as_bytes()
        .to_vec();
        bad_class.insert("timeline.html".to_string(), cyan_html);
        let re_manifest_3 = serde_json::to_vec(&json!({
            "files": {
                "detections.json": sha256_hex(&bad_class["detections.json"]),
                "audit.json": sha256_hex(&bad_class["audit.json"]),
                "timeline.html": sha256_hex(&bad_class["timeline.html"]),
            }
        }))
        .unwrap();
        bad_class.insert(
            "SIGNATURE.sha256".to_string(),
            sha256_hex(&re_manifest_3).into_bytes(),
        );
        bad_class.insert("manifest.json".to_string(), re_manifest_3);
        let bc_refs: Vec<(&str, &[u8])> = bad_class
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        let err = verify_forensic_zip(&build_zip_bytes(&bc_refs)).unwrap_err();
        assert!(err.contains("forbidden palette class"), "unexpected err: {err}");
    }

    #[test]
    fn r5_leak_and_palette_checkers_detect_dynamic_patterns_without_false_positives() {
        let host = Some("TESTHOST-99X");
        let profile = Some(r"C:\Users\Alice");
        let subnet = Some("172.16.42.");

        assert!(
            r5::contains_r5_leak_with_context(
                "tracebox pure-rust sensor active on 127.0.0.1:5178",
                host,
                profile,
                subnet,
            )
            .is_none()
        );
        assert!(
            r5::contains_r5_leak_with_context(r"c:\users\alice_other\docs", host, profile, subnet)
                .is_none()
        );
        assert!(
            r5::contains_r5_leak_with_context("172.16.43.5", host, profile, subnet).is_none()
        );
        assert!(
            r5::contains_r5_leak_with_context("s-1-5-18 system account", host, profile, subnet)
                .is_none()
        );

        assert!(
            r5::contains_r5_leak_with_context("host=TESTHOST-99X", host, profile, subnet).is_some()
        );
        assert!(
            r5::contains_r5_leak_with_context(
                r"path=C:\Users\Alice\AppData",
                host,
                profile,
                subnet,
            )
            .is_some()
        );
        assert!(
            r5::contains_r5_leak_with_context("path=c:/users/alice/docs", host, profile, subnet)
                .is_some()
        );
        assert!(
            r5::contains_r5_leak_with_context("ip=172.16.42.112", host, profile, subnet).is_some()
        );
        assert!(
            r5::contains_r5_leak_with_context(
                "sid=S-1-5-21-100001-200002-300003-1001",
                host,
                profile,
                subnet,
            )
            .is_some()
        );

        assert_no_r5_leaks("tracebox pure-rust sensor active on 127.0.0.1:5178").unwrap();
        assert!(contains_r5_leak("sid=S-1-5-21-100001-200002-300003-1001").is_some());

        assert_no_forbidden_palette_classes("bg-[#0A0B0D] text-[#E4E7EC] skylight").unwrap();
        for bad in [
            "class=\"bg-cyan-500\"",
            "class=\"shadow-glow-md\"",
            "class=\"hover:text-indigo-400\"",
            "class=\"border-sky-300\"",
            "class=\"rose-500\"",
        ] {
            assert!(
                contains_forbidden_palette_class(bad).is_some(),
                "expected forbidden palette match for {bad}"
            );
        }

        let obj = json!({ "runtime": "pure-rust", "status": "ok" });
        assert_json_fields(&obj, &["runtime", "status"]).unwrap();
        let missing = assert_json_fields(&obj, &["runtime", "missing_key"]).unwrap_err();
        assert!(missing.contains("missing_key"));
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<OsString>,
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn resolve_tracebox_bin_errors_on_missing_explicit_env_and_wave_features_are_complete() {
        let tmp = TempDir::new().expect("create temp dir");
        let missing_path = tmp.path().join("nonexistent-tracebox.exe");

        let direct_err = sandbox::resolve_tracebox_bin_with(
            Some(OsStr::new(&missing_path)),
            Path::new(env!("CARGO_MANIFEST_DIR")),
        )
        .unwrap_err();
        assert!(direct_err.contains("TRACEBOX_BIN"));

        let _guard = EnvVarGuard {
            key: "TRACEBOX_BIN",
            prev: std::env::var_os("TRACEBOX_BIN"),
        };
        std::env::set_var("TRACEBOX_BIN", &missing_path);
        let pub_err = resolve_tracebox_bin().unwrap_err();
        assert!(pub_err.contains("TRACEBOX_BIN"));

        let features = all_wave_features();
        assert_eq!(features.len(), 23);
        assert_eq!(features.first().copied(), Some("F02"));
        assert_eq!(features.last().copied(), Some("F24"));
        for (idx, feat) in features.iter().enumerate() {
            assert_eq!(*feat, format!("F{:02}", idx + 2));
        }
    }

    #[test]
    fn http_chunked_overflow_size_returns_err_without_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock chunk overflow listener");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut stream);
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n\r\n",
                "ffffffffffffffff\r\nhi"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        let client = HttpClient::with_timeout(format!("http://{addr}"), Duration::from_secs(5));
        let err = client
            .get("/overflow")
            .expect_err("chunked usize::MAX must return Err rather than panicking");
        assert!(
            err.contains("overflow"),
            "expected chunk size overflow error, got: {err}"
        );
        server.join().unwrap();
    }

    #[test]
    fn ipv6_literal_urls_without_port_default_to_port_80() {
        assert_eq!(
            http::parse_http_url("http://[::1]").unwrap(),
            ("[::1]:80".to_string(), "".to_string())
        );
        assert_eq!(
            http::parse_http_url("http://[::1]/api/desktop/status").unwrap(),
            ("[::1]:80".to_string(), "/api/desktop/status".to_string())
        );
        assert_eq!(
            http::parse_http_url("http://[::1]:8080/v2").unwrap(),
            ("[::1]:8080".to_string(), "/v2".to_string())
        );
        assert_eq!(
            ws::parse_ws_url("ws://[::1]/ws/live").unwrap(),
            ("[::1]:80".to_string(), "/ws/live".to_string())
        );
        assert_eq!(
            ws::parse_ws_url("ws://[::1]:9000").unwrap(),
            ("[::1]:9000".to_string(), "/".to_string())
        );
        assert!(http::parse_http_url("http://[::1").is_err());
        assert!(ws::parse_ws_url("ws://[::1]:bad/ws").is_err());

        // Verify HttpClient attempts port 80 instead of failing with `invalid port value`.
        if let Err(err) = HttpClient::with_timeout("http://[::1]", Duration::from_millis(80)).get("/") {
            assert!(
                !err.contains("invalid port value"),
                "IPv6 URL without port should default to :80, got: {err}"
            );
        }

        // If IPv6 loopback is available on this host, exercise a real HTTP + WS round-trip on [::1].
        if let Ok(listener) = TcpListener::bind("[::1]:0") {
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_http_req(&mut stream);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                let _ = stream.flush();
            });

            let client =
                HttpClient::with_timeout(format!("http://[::1]:{port}"), Duration::from_secs(5));
            let resp = client.get("/ping").expect("IPv6 HTTP GET");
            assert_eq!(resp.status, 200);
            assert_eq!(resp.json::<serde_json::Value>().unwrap()["ok"], true);
            server.join().unwrap();
        }
    }

    #[test]
    fn ws_interleaved_ping_and_pong_preserve_fragmented_message() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ws interleaved ping");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            // Connection 1: fragmented message interrupted by Ping and Pong, then a clean second message.
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_http_req(&mut stream);
            let req_str = String::from_utf8_lossy(&req);
            let client_key = req_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap();
            let accept = compute_ws_accept(&client_key);
            let hs = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(hs.as_bytes()).unwrap();

            // Send initial fragment (FIN=0, opcode=0x1) followed by Ping (0x9).
            stream
                .write_all(&encode_server_ws_frame(false, 0x1, b"hello-"))
                .unwrap();
            stream
                .write_all(&encode_server_ws_frame(true, 0x9, b"mid-hb"))
                .unwrap();
            stream.flush().unwrap();

            // Client must auto-reply Pong with payload "mid-hb" while keeping fragment buffer.
            let (pong_fin, pong_op, pong_payload) = read_masked_server_frame(&mut stream);
            assert!(pong_fin);
            assert_eq!(pong_op, 0xA);
            assert_eq!(pong_payload, b"mid-hb");

            // Send unsolicited Pong (0xA) then final continuation (FIN=1, opcode=0x0).
            stream
                .write_all(&encode_server_ws_frame(true, 0xA, b"unsolicited"))
                .unwrap();
            stream
                .write_all(&encode_server_ws_frame(true, 0x0, b"world"))
                .unwrap();
            // Send a second complete message to prove fragmentation state was cleared on FIN=1.
            stream
                .write_all(&encode_server_ws_frame(true, 0x1, b"after-frag"))
                .unwrap();
            stream.flush().unwrap();

            // Connection 2: illegal new data frame (0x1) while fragmented message is active.
            let (mut stream2, _) = listener.accept().unwrap();
            let req2 = read_http_req(&mut stream2);
            let req2_str = String::from_utf8_lossy(&req2);
            let key2 = req2_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap();
            let accept2 = compute_ws_accept(&key2);
            let hs2 = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept2}\r\n\r\n"
            );
            stream2.write_all(hs2.as_bytes()).unwrap();
            stream2
                .write_all(&encode_server_ws_frame(false, 0x1, b"incomplete"))
                .unwrap();
            stream2
                .write_all(&encode_server_ws_frame(true, 0x1, b"unexpected"))
                .unwrap();
            stream2.flush().unwrap();
        });

        let mut ws = WsClient::connect(&format!("ws://{addr}/ws/live"), Duration::from_secs(5))
            .expect("WsClient connect");
        assert_eq!(ws.read_text().unwrap(), "hello-world");
        assert_eq!(ws.read_text().unwrap(), "after-frag");

        let mut ws2 = WsClient::connect(&format!("ws://{addr}/ws/live"), Duration::from_secs(5))
            .expect("WsClient connect 2");
        let err = ws2
            .read_text()
            .expect_err("new data frame mid-fragment must be rejected per RFC 6455 §5.4");
        assert!(err.contains("fragmented"), "unexpected err: {err}");

        server.join().unwrap();
    }

    #[test]
    fn sandbox_start_with_timeout_bounds_stalled_tcp_reads() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalled tcp listener");
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                while !stop_srv.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(20));
                }
                drop(stream);
            }
        });

        let started = Instant::now();
        let err = SandboxedTracebox::start_with_external_url(
            &format!("http://{addr}"),
            Duration::from_millis(350),
        )
        .err()
        .expect("stalled readiness server must time out");
        let elapsed = started.elapsed();

        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();

        assert!(err.contains("timed out"), "unexpected err: {err}");
        assert!(
            elapsed < Duration::from_millis(1200),
            "start_with_external_url(350ms) took too long ({elapsed:?})"
        );

        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(
            sandbox::extended_limit_info_size(),
            144,
            "JOBOBJECT_EXTENDED_LIMIT_INFORMATION x64 ABI size must be 144 bytes"
        );

        #[cfg(windows)]
        {
            use std::process::{Command, Stdio};
            let mut sleeper = Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleeping child for ChildJobGuard verification");
            let job = ChildJobGuard::assign_new(&mut sleeper)
                .expect("ChildJobGuard::assign_new must succeed on running child");
            assert!(
                sleeper.try_wait().expect("try_wait alive").is_none(),
                "sleeping child must still be running before dropping ChildJobGuard"
            );

            // Drop the Job guard without calling `sleeper.kill()`: kernel KILL_ON_JOB_CLOSE must terminate it.
            let drop_started = Instant::now();
            drop(job);
            let mut exited = false;
            while drop_started.elapsed() < Duration::from_secs(3) {
                if let Ok(Some(_)) = sleeper.try_wait() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if !exited {
                let _ = sleeper.kill();
                let _ = sleeper.wait();
            }
            assert!(
                exited,
                "dropping ChildJobGuard must promptly terminate un-killed child via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"
            );
        }
    }

    #[test]
    fn forensic_zip_verifier_rejects_protocol_relative_and_object_data_external_urls() {
        let valid_map = build_valid_forensic_entries();
        let bad_snippets = [
            "<script src=\"//cdn.example.invalid/app.js\"></script>",
            "<link rel=\"stylesheet\" href=//cdn.example.invalid/site.css>",
            "<object data=\"http://cdn.example.invalid/report.pdf\"></object>",
            "<img src=http://cdn.example.invalid/pixel.png>",
        ];

        for snippet in bad_snippets {
            let mut bundle = valid_map.clone();
            let html = format!(
                "<!doctype html><html><head><style>body{{background:#0A0B0D;}}.p{{background:#111317;}}</style></head><body>{snippet}</body></html>"
            )
            .into_bytes();
            bundle.insert("timeline.html".to_string(), html);
            let manifest = serde_json::to_vec(&json!({
                "files": {
                    "detections.json": sha256_hex(&bundle["detections.json"]),
                    "audit.json": sha256_hex(&bundle["audit.json"]),
                    "timeline.html": sha256_hex(&bundle["timeline.html"]),
                }
            }))
            .unwrap();
            bundle.insert(
                "SIGNATURE.sha256".to_string(),
                sha256_hex(&manifest).into_bytes(),
            );
            bundle.insert("manifest.json".to_string(), manifest);
            let refs: Vec<(&str, &[u8])> = bundle
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            let err = verify_forensic_zip(&build_zip_bytes(&refs))
                .expect_err(&format!("expected external URL rejection for {snippet}"));
            assert!(
                err.contains("external"),
                "expected external error for {snippet}, got: {err}"
            );
        }
    }
}
