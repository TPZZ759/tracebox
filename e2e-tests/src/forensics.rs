use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Cursor, Read};

use serde_json::Value;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::r5::{assert_no_forbidden_palette_classes, assert_no_r5_leaks};

/// Verified summary of a signed `tracebox` forensic `.zip` export.
#[derive(Debug, Clone)]
pub struct ForensicZipReport {
    pub entry_names: Vec<String>,
    pub entry_sha256: BTreeMap<String, String>,
    pub manifest_entry_count: usize,
    pub signature_sha256: String,
    pub timeline_html_bytes: usize,
}

/// Computes lowercase hex SHA-256 digest using pure standard formatting.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Validates a signed forensic `.zip` bundle produced by `tracebox`:
/// - `manifest.json` + `SIGNATURE.sha256` integrity
/// - SHA-256 digests of every listed entry and no unmanifested extra files
/// - Valid JSON for every `.json` evidence entry (and required core evidence entries)
/// - Offline zero-CDN Matte-Carbon `timeline.html` (`#0A0B0D` + `#111317`, zero R5/palette violations)
pub fn verify_forensic_zip(bytes: &[u8]) -> Result<ForensicZipReport, String> {
    let cursor = Cursor::new(bytes);
    let mut archive =
        ZipArchive::new(cursor).map_err(|e| format!("invalid forensic ZIP archive: {e}"))?;

    let mut raw_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut entry_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut entry_names = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let mut file = archive
            .by_index(idx)
            .map_err(|e| format!("failed to read ZIP entry #{idx}: {e}"))?;
        let raw_name = file
            .name()
            .map_err(|e| format!("invalid ZIP entry name at #{idx}: {e}"))?
            .to_string();
        if raw_name.ends_with('/') {
            continue;
        }
        let norm_name = raw_name.strip_prefix("./").unwrap_or(&raw_name).to_string();
        if raw_entries.contains_key(&norm_name) {
            return Err(format!("duplicate forensic ZIP entry: {norm_name}"));
        }

        let mut content = Vec::new();
        file.read_to_end(&mut content)
            .map_err(|e| format!("failed reading ZIP entry '{norm_name}': {e}"))?;
        let digest = sha256_hex(&content);
        entry_names.push(norm_name.clone());
        entry_sha256.insert(norm_name.clone(), digest);
        raw_entries.insert(norm_name, content);
    }

    let manifest_bytes = raw_entries
        .get("manifest.json")
        .ok_or_else(|| "forensic ZIP missing required 'manifest.json'".to_string())?;
    let sig_bytes = raw_entries
        .get("SIGNATURE.sha256")
        .ok_or_else(|| "forensic ZIP missing required 'SIGNATURE.sha256'".to_string())?;
    let html_bytes = raw_entries
        .get("timeline.html")
        .ok_or_else(|| "forensic ZIP missing required 'timeline.html'".to_string())?;

    let actual_manifest_sha = entry_sha256
        .get("manifest.json")
        .ok_or_else(|| "missing manifest digest".to_string())?;

    let sig_text = std::str::from_utf8(sig_bytes)
        .map_err(|e| format!("SIGNATURE.sha256 is not valid UTF-8: {e}"))?;
    let sig_token = sig_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !is_sha256_hex(&sig_token) {
        return Err(format!(
            "SIGNATURE.sha256 does not contain a valid 64-hex SHA-256 digest: '{}'",
            sig_text.trim()
        ));
    }
    if sig_token != *actual_manifest_sha {
        return Err(format!(
            "SIGNATURE.sha256 mismatch: expected '{actual_manifest_sha}', got '{sig_token}'"
        ));
    }

    let manifest_json: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("manifest.json is not valid JSON: {e}"))?;
    let manifest_map = extract_manifest_digests(&manifest_json)?;
    if manifest_map.is_empty() {
        return Err("manifest.json contains zero file digest entries".to_string());
    }

    for (name, expected_sha) in &manifest_map {
        let actual = entry_sha256
            .get(name)
            .ok_or_else(|| format!("manifest references missing ZIP entry '{name}'"))?;
        if actual != expected_sha {
            return Err(format!(
                "SHA-256 mismatch for '{name}': manifest='{expected_sha}', actual='{actual}'"
            ));
        }
    }

    for name in &entry_names {
        if name == "manifest.json" || name == "SIGNATURE.sha256" {
            continue;
        }
        if !manifest_map.contains_key(name) {
            return Err(format!(
                "unmanifested entry present in forensic ZIP: '{name}'"
            ));
        }
    }

    let mut evidence_json_count = 0usize;
    for (name, content) in &raw_entries {
        if name.ends_with(".json") {
            let _: Value = serde_json::from_slice(content)
                .map_err(|e| format!("ZIP entry '{name}' is not valid JSON: {e}"))?;
            if name != "manifest.json" {
                evidence_json_count += 1;
            }
        }
    }
    if !raw_entries.contains_key("detections.json") {
        return Err("forensic ZIP missing required 'detections.json'".to_string());
    }
    if evidence_json_count < 2 {
        return Err(format!(
            "forensic ZIP expected at least 2 evidence JSON files besides manifest.json, found {evidence_json_count}"
        ));
    }

    let html_text = std::str::from_utf8(html_bytes)
        .map_err(|e| format!("timeline.html is not valid UTF-8: {e}"))?;
    verify_offline_timeline_html(html_text)?;

    Ok(ForensicZipReport {
        entry_names,
        entry_sha256,
        manifest_entry_count: manifest_map.len(),
        signature_sha256: sig_token,
        timeline_html_bytes: html_bytes.len(),
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_manifest_entry_name(raw: &str) -> String {
    raw.trim().strip_prefix("./").unwrap_or(raw.trim()).to_string()
}

fn extract_manifest_digests(manifest: &Value) -> Result<BTreeMap<String, String>, String> {
    let obj = manifest
        .as_object()
        .ok_or_else(|| "manifest.json root must be a JSON object".to_string())?;

    let mut out = BTreeMap::new();

    for container_key in ["files", "entries", "artifacts"] {
        if let Some(container) = obj.get(container_key) {
            match container {
                Value::Object(map) => {
                    for (name, val) in map {
                        let hex = match val {
                            Value::String(s) => s.to_ascii_lowercase(),
                            Value::Object(entry_obj) => entry_obj
                                .get("sha256")
                                .or_else(|| entry_obj.get("digest"))
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    format!("manifest entry '{name}' missing string 'sha256'")
                                })?
                                .to_ascii_lowercase(),
                            _ => {
                                return Err(format!(
                                    "manifest entry '{name}' has unsupported value type"
                                ));
                            }
                        };
                        if !is_sha256_hex(&hex) {
                            return Err(format!(
                                "manifest entry '{name}' has invalid sha256 '{hex}'"
                            ));
                        }
                        out.insert(normalize_manifest_entry_name(name), hex);
                    }
                    return Ok(out);
                }
                Value::Array(items) => {
                    for (idx, item) in items.iter().enumerate() {
                        let item_obj = item.as_object().ok_or_else(|| {
                            format!("manifest.{container_key}[{idx}] must be an object")
                        })?;
                        let name = item_obj
                            .get("path")
                            .or_else(|| item_obj.get("name"))
                            .or_else(|| item_obj.get("file"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                format!("manifest.{container_key}[{idx}] missing path/name")
                            })?;
                        let hex = item_obj
                            .get("sha256")
                            .or_else(|| item_obj.get("digest"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                format!("manifest.{container_key}[{idx}] missing sha256")
                            })?
                            .to_ascii_lowercase();
                        if !is_sha256_hex(&hex) {
                            return Err(format!(
                                "manifest.{container_key}[{idx}] has invalid sha256 '{hex}'"
                            ));
                        }
                        out.insert(normalize_manifest_entry_name(name), hex);
                    }
                    return Ok(out);
                }
                _ => {
                    return Err(format!(
                        "manifest.{container_key} must be an object or array"
                    ));
                }
            }
        }
    }

    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            if is_sha256_hex(s) {
                out.insert(normalize_manifest_entry_name(k), s.to_ascii_lowercase());
            }
        }
    }

    Ok(out)
}

fn verify_offline_timeline_html(html: &str) -> Result<(), String> {
    let lower = html.to_ascii_lowercase();
    if !lower.contains("<html") {
        return Err("timeline.html missing '<html' root element".to_string());
    }
    if !lower.contains("#0a0b0d") || !lower.contains("#111317") {
        return Err(
            "timeline.html missing required Matte-Carbon palette (#0A0B0D and #111317)".to_string(),
        );
    }

    if let Some(reason) = find_external_asset_url(&lower) {
        return Err(reason);
    }

    assert_no_r5_leaks(html)?;
    assert_no_forbidden_palette_classes(html)?;
    Ok(())
}

fn find_external_asset_url(lower_html: &str) -> Option<String> {
    let compact: String = lower_html
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();

    let ref_markers = [
        "src=\"http://",
        "src=\"https://",
        "src='http://",
        "src='https://",
        "src=http://",
        "src=https://",
        "src=\"//",
        "src='//",
        "href=\"http://",
        "href=\"https://",
        "href='http://",
        "href='https://",
        "href=http://",
        "href=https://",
        "href=\"//",
        "href='//",
        "data=\"http://",
        "data=\"https://",
        "data='http://",
        "data='https://",
        "data=http://",
        "data=https://",
        "data=\"//",
        "data='//",
        "action=\"http://",
        "action=\"https://",
        "action='http://",
        "action='https://",
        "action=http://",
        "action=https://",
        "poster=\"http://",
        "poster=\"https://",
        "poster='http://",
        "poster='https://",
        "poster=http://",
        "poster=https://",
        "url(http://",
        "url(https://",
        "url(\"http://",
        "url(\"https://",
        "url('http://",
        "url('https://",
        "url(//",
        "url(\"//",
        "url('//",
        "@import\"http://",
        "@import\"https://",
        "@import'http://",
        "@import'https://",
        "@import\"//",
        "@import'//",
        "fetch(\"http://",
        "fetch(\"https://",
        "fetch('http://",
        "fetch('https://",
        "fetch(`http://",
        "fetch(`https://",
        "fetch(\"//",
        "fetch('//",
        "fetch(`//",
        "newwebsocket(\"ws://",
        "newwebsocket(\"wss://",
        "newwebsocket('ws://",
        "newwebsocket('wss://",
    ];

    for marker in ref_markers {
        if compact.contains(marker) {
            return Some(format!(
                "timeline.html contains forbidden external network reference matching '{marker}'"
            ));
        }
    }

    for tag_prefix in [
        "<script", "<link", "<object", "<iframe", "<img", "<embed", "<source", "<a", "<form",
    ] {
        let mut start = 0usize;
        while let Some(rel) = lower_html[start..].find(tag_prefix) {
            let tag_start = start + rel;
            let after_prefix = lower_html.as_bytes().get(tag_start + tag_prefix.len()).copied();
            let valid_tag_boundary = after_prefix.is_some_and(|b| {
                b.is_ascii_whitespace() || b == b'>' || b == b'/'
            });
            if !valid_tag_boundary {
                start = tag_start + tag_prefix.len();
                continue;
            }
            if let Some(end_rel) = lower_html[tag_start..].find('>') {
                let tag_slice = &lower_html[tag_start..tag_start + end_rel + 1];
                let compact_tag: String = tag_slice
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if compact_tag.contains("http://")
                    || compact_tag.contains("https://")
                    || compact_tag.contains("ws://")
                    || compact_tag.contains("wss://")
                    || compact_tag.contains("=\"//")
                    || compact_tag.contains("='//")
                    || compact_tag.contains("=//")
                {
                    return Some(format!(
                        "timeline.html contains external URL inside {tag_prefix}> tag"
                    ));
                }
                start = tag_start + end_rel + 1;
            } else {
                break;
            }
        }
    }

    None
}
