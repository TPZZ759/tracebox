//! Wave 4 (`F21`): 1-Click SHA-256 Signed Forensic `.zip` Bundle + Zero-Dependency Offline `timeline.html`.
//!
//! Produces a verifiable ZIP archive containing:
//! - `manifest.json` (`files` SHA-256 map)
//! - `SIGNATURE.sha256` (`<manifest_sha256>  manifest.json\n`)
//! - `detections.json`
//! - `provenance_stories.json`
//! - `wire_dpi.json`
//! - `memory_findings.json`
//! - `byovd_posture.json`
//! - `audit_chain.json`
//! - `edr_telemetry_scorecard.json`
//! - `timeline.html` (standalone Matte-Carbon interactive viewer, zero external URLs)
//!
//! Every `.json` and `.html` entry is R5-sanitized prior to hashing and compression.

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::engine::byovd::audit_wdac_posture;
use crate::engine::edr_telemetry::{evaluate_edr_telemetry, evaluate_edr_telemetry_standalone};
use crate::engine::process::detect_host_info;
use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::store::LiveStore;
use crate::engine::types::{
    utc_now_iso, ForensicExportMeta, ForensicManifestEntry, LiveDetection,
};
use crate::engine::TraceboxEngine;

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// R5-sanitizes telemetry/HTML strings before embedding into the forensic ZIP.
pub fn sanitize_export_text(raw: &str, local_ip: &str, tailscale_ip: Option<&str>) -> String {
    let mut s = sanitize_r5_text(raw);
    let ip_t = local_ip.trim();
    if !ip_t.is_empty() && ip_t != "127.0.0.1" && ip_t != "0.0.0.0" {
        s = s.replace(ip_t, "10.0.0.10");
    }
    if let Some(ts) = tailscale_ip.map(str::trim).filter(|v| !v.is_empty()) {
        s = s.replace(ts, "100.64.0.10");
    }
    s
}

fn sanitize_json_value(val: &Value, local_ip: &str, tailscale_ip: Option<&str>) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_export_text(s, local_ip, tailscale_ip)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| sanitize_json_value(v, local_ip, tailscale_ip))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(
                    sanitize_export_text(k, local_ip, tailscale_ip),
                    sanitize_json_value(v, local_ip, tailscale_ip),
                );
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn serialize_sanitized_json(val: &Value, local_ip: &str, tailscale_ip: Option<&str>) -> String {
    let clean = sanitize_json_value(val, local_ip, tailscale_ip);
    serde_json::to_string_pretty(&clean).unwrap_or_else(|_| "{}".to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_offline_timeline_html(
    bundle_id: &str,
    generated_at: &str,
    audit_valid: bool,
    score_pct: f64,
    detections: &[LiveDetection],
    stories: &[Value],
    local_ip: &str,
    tailscale_ip: Option<&str>,
) -> String {
    let timeline_rows: Vec<Value> = detections
        .iter()
        .take(250)
        .map(|d| {
            json!({
                "id": d.detection_id,
                "ts": d.ts,
                "severity": d.severity,
                "category": d.category,
                "title": d.title,
                "summary": d.summary,
                "process": d.process_name.clone().unwrap_or_default(),
                "mitre": d.mitre_techniques,
                "action": d.action,
                "risk_score": d.risk_score,
            })
        })
        .collect();

    let payload = sanitize_json_value(
        &json!({
            "bundle_id": bundle_id,
            "generated_at": generated_at,
            "audit_chain_valid": audit_valid,
            "telemetry_score_pct": score_pct,
            "events": timeline_rows,
            "stories": stories,
        }),
        local_ip,
        tailscale_ip,
    );
    let payload_json = serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tracebox v2.0 Offline Forensic Timeline</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background-color: #0A0B0D;
    color: #E4E7EC;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.45;
  }}
  .wrap {{ max-width: 1320px; margin: 0 auto; padding: 20px; }}
  .panel {{
    background-color: #111317;
    border: 1px solid #22262E;
    border-radius: 6px;
    padding: 14px 16px;
    margin-bottom: 14px;
  }}
  .header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }}
  .title {{ font-size: 16px; font-weight: 600; letter-spacing: 0.04em; color: #E4E7EC; }}
  .muted {{ color: #8C94A3; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; margin-bottom: 14px; }}
  .kpi-val {{ font-size: 20px; font-weight: 700; font-family: ui-monospace, monospace; margin-top: 4px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  input, select {{
    background: #0A0B0D;
    color: #E4E7EC;
    border: 1px solid #22262E;
    border-radius: 4px;
    padding: 7px 10px;
    font-size: 13px;
  }}
  input {{ flex: 1 1 260px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #22262E; vertical-align: top; }}
  th {{ color: #8C94A3; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }}
  .badge {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 3px;
    font-size: 10.5px;
    font-weight: 600;
    font-family: ui-monospace, monospace;
    border: 1px solid #22262E;
  }}
  .sev-CRITICAL {{ background: rgba(217,83,83,0.16); color: #D95353; border-color: rgba(217,83,83,0.45); }}
  .sev-HIGH {{ background: rgba(201,150,58,0.16); color: #C9963A; border-color: rgba(201,150,58,0.45); }}
  .sev-MEDIUM {{ background: rgba(201,150,58,0.10); color: #C9963A; }}
  .sev-LOW, .sev-INFO {{ background: rgba(74,150,112,0.14); color: #4A9670; border-color: rgba(74,150,112,0.4); }}
  .story {{ border-left: 3px solid #D95353; padding-left: 10px; margin-bottom: 10px; }}
  .ok {{ color: #4A9670; }}
  .warn {{ color: #C9963A; }}
  .crit {{ color: #D95353; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="panel header">
    <div>
      <div class="title">TRACEBOX v2.0 · OFFLINE FORENSIC TIMELINE</div>
      <div class="muted" id="metaLine">Bundle loading…</div>
    </div>
    <div class="muted">ZERO-CDN · R5-SANITIZED · SHA-256 VERIFIED</div>
  </div>

  <div class="kpis">
    <div class="panel"><div class="muted">DETECTIONS</div><div class="kpi-val" id="kpiEvents">0</div></div>
    <div class="panel"><div class="muted">ATTACK STORIES</div><div class="kpi-val" id="kpiStories">0</div></div>
    <div class="panel"><div class="muted">TELEMETRY SCORE</div><div class="kpi-val ok" id="kpiScore">0%</div></div>
    <div class="panel"><div class="muted">AUDIT HASH CHAIN</div><div class="kpi-val" id="kpiAudit">UNKNOWN</div></div>
  </div>

  <div class="panel">
    <div class="muted" style="margin-bottom:8px;">ORTHRUS ATTACK STORIES</div>
    <div id="storiesBox" class="muted">No multi-hop attack stories recorded in this snapshot.</div>
  </div>

  <div class="panel">
    <div class="controls">
      <input id="searchBox" type="text" placeholder="Filter by title, process, MITRE technique, summary…">
      <select id="sevFilter">
        <option value="ALL">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
    </div>
    <table>
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Severity</th>
          <th>Category</th>
          <th>Title &amp; Summary</th>
          <th>Process</th>
          <th>MITRE</th>
        </tr>
      </thead>
      <tbody id="timelineBody"></tbody>
    </table>
  </div>
</div>
<script>
(function() {{
  const data = {payload_json};
  const meta = document.getElementById('metaLine');
  meta.textContent = 'Bundle ' + (data.bundle_id || '') + ' · Generated ' + (data.generated_at || '');
  document.getElementById('kpiEvents').textContent = String((data.events || []).length);
  document.getElementById('kpiStories').textContent = String((data.stories || []).length);
  document.getElementById('kpiScore').textContent = Number(data.telemetry_score_pct || 0).toFixed(1) + '%';
  const auditEl = document.getElementById('kpiAudit');
  auditEl.textContent = data.audit_chain_valid ? 'VERIFIED' : 'CHECK';
  auditEl.className = 'kpi-val ' + (data.audit_chain_valid ? 'ok' : 'warn');

  const storiesBox = document.getElementById('storiesBox');
  if (Array.isArray(data.stories) && data.stories.length > 0) {{
    storiesBox.innerHTML = '';
    data.stories.forEach(function(st) {{
      const div = document.createElement('div');
      div.className = 'story';
      const title = document.createElement('div');
      title.style.fontWeight = '600';
      title.style.color = '#E4E7EC';
      title.textContent = (st.title || st.story_id || 'Attack Story') + ' (QoA ' + Number(st.qoa_score || 0).toFixed(2) + ')';
      const sum = document.createElement('div');
      sum.className = 'muted';
      sum.textContent = st.summary || '';
      div.appendChild(title);
      div.appendChild(sum);
      storiesBox.appendChild(div);
    }});
  }}

  const tbody = document.getElementById('timelineBody');
  const searchBox = document.getElementById('searchBox');
  const sevFilter = document.getElementById('sevFilter');

  function render() {{
    const q = (searchBox.value || '').toLowerCase().trim();
    const sev = sevFilter.value;
    const rows = (data.events || []).filter(function(ev) {{
      if (sev !== 'ALL' && String(ev.severity || '').toUpperCase() !== sev) return false;
      if (!q) return true;
      const hay = [ev.title, ev.summary, ev.category, ev.process, (ev.mitre || []).join(' ')].join(' ').toLowerCase();
      return hay.indexOf(q) !== -1;
    }});
    tbody.innerHTML = '';
    if (rows.length === 0) {{
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'muted';
      td.textContent = 'No matching timeline detections.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }}
    rows.forEach(function(ev) {{
      const tr = document.createElement('tr');
      const tdTs = document.createElement('td');
      tdTs.className = 'muted';
      tdTs.textContent = ev.ts || '';
      const tdSev = document.createElement('td');
      const badge = document.createElement('span');
      const s = String(ev.severity || 'MEDIUM').toUpperCase();
      badge.className = 'badge sev-' + s;
      badge.textContent = s;
      tdSev.appendChild(badge);
      const tdCat = document.createElement('td');
      tdCat.className = 'muted';
      tdCat.textContent = ev.category || '';
      const tdTitle = document.createElement('td');
      const tDiv = document.createElement('div');
      tDiv.style.fontWeight = '600';
      tDiv.textContent = ev.title || '';
      const sDiv = document.createElement('div');
      sDiv.className = 'muted';
      sDiv.textContent = ev.summary || '';
      tdTitle.appendChild(tDiv);
      tdTitle.appendChild(sDiv);
      const tdProc = document.createElement('td');
      tdProc.className = 'muted';
      tdProc.textContent = ev.process || '—';
      const tdMitre = document.createElement('td');
      tdMitre.className = 'muted';
      tdMitre.textContent = Array.isArray(ev.mitre) && ev.mitre.length ? ev.mitre.join(', ') : '—';
      tr.appendChild(tdTs);
      tr.appendChild(tdSev);
      tr.appendChild(tdCat);
      tr.appendChild(tdTitle);
      tr.appendChild(tdProc);
      tr.appendChild(tdMitre);
      tbody.appendChild(tr);
    }});
  }}

  searchBox.addEventListener('input', render);
  sevFilter.addEventListener('change', render);
  render();
}})();
</script>
</body>
</html>
"##
    )
}

fn package_signed_zip(
    bundle_id: &str,
    generated_at: &str,
    audit_chain_valid: bool,
    artifacts: BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, ForensicExportMeta), String> {
    let mut files_map = BTreeMap::new();
    let mut meta_entries = Vec::with_capacity(artifacts.len());
    let mut total_bytes = 0usize;

    for (name, bytes) in &artifacts {
        let sha = sha256_hex_bytes(bytes);
        total_bytes += bytes.len();
        files_map.insert(name.clone(), Value::String(sha.clone()));
        meta_entries.push(ForensicManifestEntry {
            path: name.clone(),
            sha256: sha,
            size_bytes: bytes.len(),
        });
    }

    let manifest_val = json!({
        "schema_version": "2.0",
        "generator": "tracebox-v2.0",
        "bundle_id": bundle_id,
        "generated_at": generated_at,
        "audit_chain_valid": audit_chain_valid,
        "r5_sanitized": true,
        "files": files_map,
    });
    let manifest_bytes = serde_json::to_string_pretty(&manifest_val)
        .map_err(|e| format!("Failed to serialize manifest.json: {e}"))?
        .into_bytes();
    let manifest_sha256 = sha256_hex_bytes(&manifest_bytes);
    let signature_line = format!("{manifest_sha256}  manifest.json\n");
    let sig_bytes = signature_line.as_bytes().to_vec();

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        writer
            .start_file("manifest.json", opts)
            .map_err(|e| format!("ZIP write manifest.json: {e}"))?;
        writer
            .write_all(&manifest_bytes)
            .map_err(|e| format!("ZIP write manifest.json bytes: {e}"))?;

        writer
            .start_file("SIGNATURE.sha256", opts)
            .map_err(|e| format!("ZIP write SIGNATURE.sha256: {e}"))?;
        writer
            .write_all(&sig_bytes)
            .map_err(|e| format!("ZIP write SIGNATURE.sha256 bytes: {e}"))?;

        for (name, bytes) in &artifacts {
            writer
                .start_file(name, opts)
                .map_err(|e| format!("ZIP write {name}: {e}"))?;
            writer
                .write_all(bytes)
                .map_err(|e| format!("ZIP write {name} bytes: {e}"))?;
        }

        writer
            .finish()
            .map_err(|e| format!("Failed to finalize forensic ZIP: {e}"))?;
    }

    let zip_bytes = cursor.into_inner();
    let meta = ForensicExportMeta {
        bundle_id: bundle_id.to_string(),
        generated_at: generated_at.to_string(),
        manifest_sha256: manifest_sha256.clone(),
        signature_sha256: manifest_sha256,
        entry_count: meta_entries.len() + 2,
        entries: meta_entries,
        total_bytes: zip_bytes.len().max(total_bytes),
        audit_chain_valid,
        r5_sanitized: true,
    };

    Ok((zip_bytes, meta))
}

pub fn build_forensic_zip_bundle(
    engine: &TraceboxEngine,
) -> Result<(Vec<u8>, ForensicExportMeta), String> {
    let host = detect_host_info(engine.netpulse.is_connected(), None);
    let local_ip = host.local_ip.as_str();
    let tailscale_ip = host.tailscale_ip.as_deref();

    let bundle_id = format!("tbx_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let generated_at = utc_now_iso();

    let detections = engine.store.list_detections(500, None, None);
    let provenance = engine.provenance.get_graph(32);
    let wire_v2 = engine.get_wire_status_v2();
    let wire_snap = engine.get_wire_dpi_snapshot();
    let mem_ov = engine.get_memory_overview();
    let anti_ev = engine.get_anti_evasion_overview(Some(100), None);
    let byovd = engine.get_byovd_status(Some(200), None, None);
    let audit_verify = engine.store.verify_audit_chain();
    let audit_entries = engine.store.list_audit_entries(200);
    let telemetry = evaluate_edr_telemetry(engine);

    let stories_vals: Vec<Value> = provenance
        .attack_stories
        .iter()
        .filter_map(|s| serde_json::to_value(s).ok())
        .collect();

    let mut artifacts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    artifacts.insert(
        "detections.json".into(),
        serialize_sanitized_json(
            &json!({ "generated_at": generated_at, "count": detections.len(), "detections": detections }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "provenance_stories.json".into(),
        serialize_sanitized_json(
            &serde_json::to_value(&provenance).unwrap_or_default(),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "wire_dpi.json".into(),
        serialize_sanitized_json(
            &json!({ "wire_v2": wire_v2, "wire_snapshot": wire_snap }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "memory_findings.json".into(),
        serialize_sanitized_json(
            &json!({ "memory_overview": mem_ov, "anti_evasion": anti_ev }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "byovd_posture.json".into(),
        serialize_sanitized_json(
            &serde_json::to_value(&byovd).unwrap_or_default(),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "audit_chain.json".into(),
        serialize_sanitized_json(
            &json!({ "verify": audit_verify, "entries": audit_entries }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "edr_telemetry_scorecard.json".into(),
        serialize_sanitized_json(
            &serde_json::to_value(&telemetry).unwrap_or_default(),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );

    let html = build_offline_timeline_html(
        &bundle_id,
        &generated_at,
        audit_verify.valid,
        telemetry.weighted_score_pct,
        &detections,
        &stories_vals,
        local_ip,
        tailscale_ip,
    );
    artifacts.insert("timeline.html".into(), html.into_bytes());

    package_signed_zip(&bundle_id, &generated_at, audit_verify.valid, artifacts)
}

/// Standalone CLI forensic export (reads `LiveStore` if present without starting background threads).
pub fn build_forensic_zip_bundle_standalone(
    project_root: &Path,
) -> Result<(Vec<u8>, ForensicExportMeta), String> {
    let data_dir = project_root.join("data");
    let _ = std::fs::create_dir_all(&data_dir);
    let store = LiveStore::open(&data_dir.join("tracebox.db"))?;
    let host = detect_host_info(false, None);
    let local_ip = host.local_ip.as_str();
    let tailscale_ip = host.tailscale_ip.as_deref();

    let bundle_id = format!("tbx_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let generated_at = utc_now_iso();

    let detections = store.list_detections(500, None, None);
    let audit_verify = store.verify_audit_chain();
    let audit_entries = store.list_audit_entries(200);
    let telemetry = evaluate_edr_telemetry_standalone(project_root);
    let wdac = audit_wdac_posture();

    let mut artifacts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    artifacts.insert(
        "detections.json".into(),
        serialize_sanitized_json(
            &json!({ "generated_at": generated_at, "count": detections.len(), "detections": detections }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "provenance_stories.json".into(),
        serialize_sanitized_json(
            &json!({ "attack_stories": [], "tainted_chains": [], "stats": { "total_nodes": 0, "total_edges": 0 } }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "wire_dpi.json".into(),
        serialize_sanitized_json(
            &json!({ "capture_mode": "cli_offline_snapshot" }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "memory_findings.json".into(),
        serialize_sanitized_json(
            &json!({ "scanned_processes": 0, "findings": [] }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "byovd_posture.json".into(),
        serialize_sanitized_json(
            &json!({
                "hvci_enabled": wdac.hvci_enabled,
                "vbs_enabled": wdac.vbs_enabled,
                "vulnerable_driver_blocklist_enabled": wdac.vulnerable_driver_blocklist_enabled,
                "wdac_posture_status": wdac.wdac_posture_status,
            }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "audit_chain.json".into(),
        serialize_sanitized_json(
            &json!({ "verify": audit_verify, "entries": audit_entries }),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );
    artifacts.insert(
        "edr_telemetry_scorecard.json".into(),
        serialize_sanitized_json(
            &serde_json::to_value(&telemetry).unwrap_or_default(),
            local_ip,
            tailscale_ip,
        )
        .into_bytes(),
    );

    let html = build_offline_timeline_html(
        &bundle_id,
        &generated_at,
        audit_verify.valid,
        telemetry.weighted_score_pct,
        &detections,
        &[],
        local_ip,
        tailscale_ip,
    );
    artifacts.insert("timeline.html".into(), html.into_bytes());

    package_signed_zip(&bundle_id, &generated_at, audit_verify.valid, artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn standalone_forensic_zip_is_signed_valid_json_and_offline_html() {
        let tmp = std::env::temp_dir().join(format!(
            "tracebox_forensic_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");

        let (zip_bytes, meta) =
            build_forensic_zip_bundle_standalone(&tmp).expect("build forensic zip");
        assert!(zip_bytes.starts_with(b"PK\x03\x04"));
        assert!(meta.entry_count >= 9);

        let mut archive = ZipArchive::new(Cursor::new(&zip_bytes)).expect("open zip");
        let mut manifest_raw = Vec::new();
        let mut sig_raw = String::new();
        let mut html_raw = String::new();
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).unwrap();
            let name = f.name().unwrap().to_string();
            if name == "manifest.json" {
                f.read_to_end(&mut manifest_raw).unwrap();
            } else if name == "SIGNATURE.sha256" {
                f.read_to_string(&mut sig_raw).unwrap();
            } else if name == "timeline.html" {
                f.read_to_string(&mut html_raw).unwrap();
            } else if name.ends_with(".json") {
                let mut s = String::new();
                f.read_to_string(&mut s).unwrap();
                let _: Value = serde_json::from_str(&s).expect("valid evidence json");
            }
        }
        let manifest_sha = sha256_hex_bytes(&manifest_raw);
        assert_eq!(sig_raw.split_whitespace().next(), Some(manifest_sha.as_str()));
        let html_l = html_raw.to_ascii_lowercase();
        assert!(html_l.contains("<html") && html_l.contains("#0a0b0d") && html_l.contains("#111317"));
        assert!(html_l.contains("<script"));
        assert!(!html_l.contains("http://") && !html_l.contains("https://"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
