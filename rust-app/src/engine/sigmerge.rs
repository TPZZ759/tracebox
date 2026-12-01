//! SIGMERGE: 24h SQLite Zero-FP Closed-Loop Sigma/YARA-X Rule Backtester.
//!
//! Backtests candidate Sigma YAML or YARA-X rules against archived SQLite `telemetry_events`
//! in `<500 ms`, optionally refines up to 3 `filter_benign` exclusion clauses on narrow rules
//! (`<= 3` distinct benign processes and `< 50%` of process events), refuses to arm overbroad
//! or nonzero-FP rules (`armed = false` whenever `fp_count > 0`), sanitizes R5 host patterns,
//! and records a SHA-256 audit ledger entry.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Value};
use serde_yaml_ng::{Mapping, Value as YamlValue};
use yara_x::{Compiler, Scanner, SourceCode};

use crate::engine::memory_yara::YaraXEngine;
use crate::engine::sigma::{compile_sigma_yaml_docs, LiveSigmaEngine};
use crate::engine::store::LiveStore;
use crate::engine::types::{
    BacktestReport, BacktestRequest, BacktestSampleMatch, SigmergeStatus, TelemetryArchiveEvent,
};

const MAX_RULE_BYTES: usize = 262_144; // 256 KB
const MAX_REFINEMENT_PASSES: usize = 3;
const MAX_ARCHIVE_QUERY_ROWS: usize = 5_000;

fn user_profile_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)[a-z]:[/\\]users[/\\][^/\\\s\x22'`]+").expect("user_profile_regex")
    })
}

fn windows_sid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)S-1-5-21-\d+-\d+-\d+(?:-\d+)?").expect("sid_regex"))
}

struct LocalIpRedactor {
    exact_regexes: Vec<Regex>,
    subnet_regexes: Vec<Regex>,
}

fn is_ignored_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || ip.octets() == [10, 0, 0, 10]
}

fn build_local_ip_redactor(ips: &[Ipv4Addr]) -> LocalIpRedactor {
    let mut exact_regexes = Vec::new();
    let mut subnet_regexes = Vec::new();
    let mut seen_ips = HashSet::new();
    let mut seen_prefixes = HashSet::new();

    for &ip in ips {
        if is_ignored_local_ipv4(ip) {
            continue;
        }
        let o = ip.octets();
        let is_private_non_10_0_0 = ip.is_private() && !(o[0] == 10 && o[1] == 0 && o[2] == 0);
        if is_private_non_10_0_0 {
            if seen_prefixes.insert((o[0], o[1], o[2])) {
                let pat = format!(r"{}\.{}\.{}\.\d{{1,3}}", o[0], o[1], o[2]);
                if let Ok(re) = Regex::new(&pat) {
                    subnet_regexes.push(re);
                }
            }
        } else if seen_ips.insert(ip) {
            let pat = format!(r"{}\.{}\.{}\.{}", o[0], o[1], o[2], o[3]);
            if let Ok(re) = Regex::new(&pat) {
                exact_regexes.push(re);
            }
        }
    }

    LocalIpRedactor {
        exact_regexes,
        subnet_regexes,
    }
}

fn replace_non_digit_boundary(text: &str, re: &Regex, replacement: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Option<String> = None;
    let mut last_end = 0usize;

    for m in re.find_iter(text) {
        let prev_ok = m.start() == 0 || !bytes[m.start() - 1].is_ascii_digit();
        let next_ok = m.end() >= bytes.len() || !bytes[m.end()].is_ascii_digit();
        if prev_ok && next_ok {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_end..m.start()]);
            buf.push_str(replacement);
            last_end = m.end();
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&text[last_end..]);
            buf
        }
        None => text.to_string(),
    }
}

fn local_ip_redactor() -> &'static LocalIpRedactor {
    static REDACTOR: OnceLock<LocalIpRedactor> = OnceLock::new();
    REDACTOR.get_or_init(|| {
        let mut ips = Vec::new();
        if let Some(ip) = crate::engine::process::detect_primary_local_ipv4() {
            ips.push(ip);
        }
        if let Some(ip) = crate::engine::wire_dpi::detect_primary_local_ipv4() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        build_local_ip_redactor(&ips)
    })
}

fn sanitize_r5_text_with_redactor(raw: &str, redactor: &LocalIpRedactor) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut s = user_profile_regex()
        .replace_all(raw, "%USERPROFILE%")
        .into_owned();
    s = windows_sid_regex()
        .replace_all(&s, "S-1-5-21-REDACTED")
        .into_owned();
    if let Ok(comp) = std::env::var("COMPUTERNAME") {
        let c = comp.trim();
        if !c.is_empty() && s.to_ascii_lowercase().contains(&c.to_ascii_lowercase()) {
            let pat = regex::escape(c);
            if let Ok(re) = Regex::new(&format!("(?i){pat}")) {
                s = re.replace_all(&s, "WORKSTATION").into_owned();
            }
        }
    }
    if let Ok(user) = std::env::var("USERNAME") {
        let u = user.trim();
        if u.len() >= 3 {
            let pat = format!(r"(?i)\\{}(?:\\|$)", regex::escape(u));
            if let Ok(re) = Regex::new(&pat) {
                s = re.replace_all(&s, r"\Analyst\").into_owned();
            }
        }
    }
    for re in &redactor.subnet_regexes {
        s = replace_non_digit_boundary(&s, re, "10.0.0.10");
    }
    for re in &redactor.exact_regexes {
        s = replace_non_digit_boundary(&s, re, "10.0.0.10");
    }
    s
}

/// R5-sanitizes telemetry strings before returning them in HTTP responses without embedding personal literals.
pub fn sanitize_r5_text(raw: &str) -> String {
    sanitize_r5_text_with_redactor(raw, local_ip_redactor())
}

/// Recursively R5-sanitizes string keys and string values within a JSON `Value`.
pub fn sanitize_r5_value(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_r5_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_r5_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(sanitize_r5_text(k), sanitize_r5_value(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub struct SigmergeEngine {
    backtests_total: AtomicU64,
    passed_backtests: AtomicU64,
    armed_rules: AtomicU64,
    rejected_rules: AtomicU64,
    last_backtest_us: AtomicU64,
    last_armed: AtomicBool,
}

impl Default for SigmergeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SigmergeEngine {
    pub fn new() -> Self {
        Self {
            backtests_total: AtomicU64::new(0),
            passed_backtests: AtomicU64::new(0),
            armed_rules: AtomicU64::new(0),
            rejected_rules: AtomicU64::new(0),
            last_backtest_us: AtomicU64::new(0),
            last_armed: AtomicBool::new(false),
        }
    }

    pub fn status(&self, store: &LiveStore) -> SigmergeStatus {
        let last_us = self.last_backtest_us.load(Ordering::Relaxed);
        SigmergeStatus {
            ready: true,
            max_refinement_passes: MAX_REFINEMENT_PASSES,
            backtests_total: self.backtests_total.load(Ordering::Relaxed),
            passed_backtests: self.passed_backtests.load(Ordering::Relaxed),
            armed_rules: self.armed_rules.load(Ordering::Relaxed),
            rejected_rules: self.rejected_rules.load(Ordering::Relaxed),
            archived_telemetry_events: store.count_telemetry_events(),
            retention_window_hours: 24,
            last_backtest_ms: ((last_us as f64) / 1000.0 * 1000.0).round() / 1000.0,
            last_armed: self.last_armed.load(Ordering::Relaxed),
        }
    }

    pub fn backtest_and_maybe_arm(
        &self,
        store: &LiveStore,
        sigma: &LiveSigmaEngine,
        yarax: &YaraXEngine,
        req: &BacktestRequest,
    ) -> Result<BacktestReport, (u16, String)> {
        let t0 = Instant::now();

        let (raw_rule, explicit_yara) = if let Some(ref yc) = req.yara_content {
            (yc.as_str(), true)
        } else if let Some(ref yc) = req.yaml_content {
            (yc.as_str(), false)
        } else if let Some(ref rc) = req.rule_content {
            (rc.as_str(), false)
        } else if let Some(ref r) = req.rule {
            (r.as_str(), false)
        } else {
            return Err((
                400,
                "Missing 'yaml_content', 'yara_content', or 'rule_content' field".to_string(),
            ));
        };

        let trimmed = raw_rule.trim();
        if trimmed.is_empty() {
            return Err((400, "Rule content cannot be empty".to_string()));
        }
        if trimmed.len() > MAX_RULE_BYTES {
            return Err((
                413,
                format!(
                    "Rule payload ({} bytes) exceeds {} byte limit",
                    trimmed.len(),
                    MAX_RULE_BYTES
                ),
            ));
        }

        let is_yara = explicit_yara
            || req
                .rule_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("yara") || t.eq_ignore_ascii_case("yara-x"))
            || (trimmed.starts_with("rule ")
                && trimmed.contains("condition:")
                && !trimmed.contains("logsource:"));

        let arm = req.arm.unwrap_or(true);
        let auto_refine = req.auto_refine.unwrap_or(true);
        let window_hours = req.window_hours.unwrap_or(24).clamp(1, 168);

        let archived = store.query_telemetry_events(window_hours, MAX_ARCHIVE_QUERY_ROWS);
        let tested_events = archived.len();

        let mut report = if is_yara {
            self.backtest_yara(yarax, trimmed, &archived, arm)?
        } else {
            self.backtest_sigma(sigma, trimmed, &archived, arm, auto_refine)?
        };

        let elapsed_us = t0.elapsed().as_micros().max(1) as u64;
        report.elapsed_ms = ((t0.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
        report.tested_events = tested_events;

        self.backtests_total.fetch_add(1, Ordering::Relaxed);
        self.last_backtest_us.store(elapsed_us, Ordering::Relaxed);
        self.last_armed.store(report.armed, Ordering::Relaxed);
        if report.zero_fp {
            self.passed_backtests.fetch_add(1, Ordering::Relaxed);
            if report.armed {
                self.armed_rules.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.rejected_rules.fetch_add(1, Ordering::Relaxed);
        }

        let audit = store.append_audit(
            "sigmerge_backtest",
            "sigmerge_engine",
            &report.rule_id,
            &format!(
                "SIGMERGE {} backtest ({}) tested={} fp={} armed={}",
                report.rule_type, report.rule_id, report.tested_events, report.fp_count, report.armed
            ),
            json!({
                "rule_id": report.rule_id,
                "rule_type": report.rule_type,
                "tested_events": report.tested_events,
                "fp_count": report.fp_count,
                "armed": report.armed,
                "refinement_passes": report.refinement_passes,
                "elapsed_ms": report.elapsed_ms,
            }),
        );
        report.audit_hash = Some(audit.entry_hash);
        Ok(report)
    }

    fn backtest_sigma(
        &self,
        sigma: &LiveSigmaEngine,
        yaml_str: &str,
        archived: &[TelemetryArchiveEvent],
        arm: bool,
        auto_refine: bool,
    ) -> Result<BacktestReport, (u16, String)> {
        let initial_rules = compile_sigma_yaml_docs(yaml_str).map_err(|e| (400, e))?;
        let primary = initial_rules
            .first()
            .ok_or_else(|| (400, "No Sigma rule compiled".to_string()))?;
        let rule_id = primary.id.clone();
        let rule_title = primary.title.clone();

        let prepared: Vec<(Value, &TelemetryArchiveEvent)> = archived
            .iter()
            .map(|ev| (archive_event_to_json(ev), ev))
            .collect();
        let total_proc_events = archived
            .iter()
            .filter(|e| e.source_type == "process" || e.event_id == Some(1))
            .count();

        let mut working_yaml = yaml_str.to_string();
        let mut current_rules = initial_rules;
        let mut filter_clauses: Vec<String> = Vec::new();
        let mut iterations_used = 0usize;

        let mut matches = evaluate_sigma_batch(&current_rules, &prepared);

        if !matches.is_empty() && auto_refine && current_rules.len() == 1 {
            let mut working_doc = current_rules[0].raw_yaml.clone();
            for pass in 1..=MAX_REFINEMENT_PASSES {
                if matches.is_empty() {
                    break;
                }
                // Refuse to neutralize degenerate/overbroad rules (like `.exe`)
                let distinct_procs: HashSet<String> = matches
                    .iter()
                    .map(|m| {
                        if !m.image.is_empty() {
                            m.image.to_ascii_lowercase()
                        } else {
                            m.process_name.to_ascii_lowercase()
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                if distinct_procs.len() > 3
                    || (total_proc_events > 0 && matches.len() * 2 >= total_proc_events)
                    || matches.len() > 6
                {
                    break;
                }

                let target_ev = matches[0];
                let Some((filter_key, clause_desc)) =
                    append_sigma_filter_benign(&mut working_doc, pass, target_ev)
                else {
                    break;
                };

                let Ok(next_yaml) = serde_yaml_ng::to_string(&working_doc) else {
                    break;
                };
                let Ok(recompiled) = compile_sigma_yaml_docs(&next_yaml) else {
                    break;
                };

                iterations_used = pass;
                filter_clauses.push(sanitize_r5_text(&format!("{filter_key}: {clause_desc}")));
                working_yaml = next_yaml;
                current_rules = recompiled;
                matches = evaluate_sigma_batch(&current_rules, &prepared);
            }
        }

        let fp_count = matches.len();
        let sample_matches: Vec<BacktestSampleMatch> = matches
            .iter()
            .take(5)
            .map(|ev| BacktestSampleMatch {
                ts: ev.ts.clone(),
                source_type: ev.source_type.clone(),
                process_name: sanitize_r5_text(&ev.process_name),
                image: sanitize_r5_text(&ev.image),
                command_line: sanitize_r5_text(&ev.command_line.chars().take(180).collect::<String>()),
            })
            .collect();

        let (armed, message) = if fp_count == 0 {
            if arm {
                match sigma.add_rule_yaml(&working_yaml) {
                    Ok(_) => (
                        true,
                        format!(
                            "Zero-FP Sigma backtest passed (0/{} FPs, {} refinement passes); rule armed.",
                            archived.len(),
                            iterations_used
                        ),
                    ),
                    Err(e) => return Err((400, format!("Failed to arm Sigma rule: {e}"))),
                }
            } else {
                (
                    false,
                    format!(
                        "Zero-FP Sigma backtest passed (0/{} FPs); arm=false so rule left unarmed.",
                        archived.len()
                    ),
                )
            }
        } else {
            (
                false,
                format!(
                    "SIGMERGE refused to arm rule '{rule_id}': matched {fp_count} archived benign event(s)."
                ),
            )
        };

        Ok(BacktestReport {
            rule_id,
            rule_title,
            rule_type: "sigma".to_string(),
            tested_events: archived.len(),
            fp_count,
            false_positives: fp_count,
            fp: fp_count,
            zero_fp: fp_count == 0,
            passed: fp_count == 0,
            armed,
            refinement_passes: iterations_used,
            iterations_used,
            filter_benign_clauses: filter_clauses,
            elapsed_ms: 0.0,
            sample_matches,
            refined_rule_content: if iterations_used > 0 {
                Some(sanitize_r5_text(&working_yaml))
            } else {
                None
            },
            message,
            audit_hash: None,
        })
    }

    fn backtest_yara(
        &self,
        yarax: &YaraXEngine,
        source: &str,
        archived: &[TelemetryArchiveEvent],
        arm: bool,
    ) -> Result<BacktestReport, (u16, String)> {
        let rule_names = YaraXEngine::compile_check_source(source).map_err(|e| (400, e))?;
        let rule_id = rule_names
            .first()
            .cloned()
            .unwrap_or_else(|| "custom_yara".to_string());

        let mut compiler = Compiler::new();
        compiler.new_namespace("sigmerge_bt");
        compiler
            .add_source(SourceCode::from(source).with_origin("sigmerge_bt.yar"))
            .map_err(|e| (400, format!("YARA-X compile error: {e}")))?;
        let compiled = compiler.build();
        let mut scanner = Scanner::new(&compiled);
        scanner.set_timeout(Duration::from_secs(2));

        let mut matched_events = Vec::new();
        for ev in archived {
            let hay = format!(
                "{} {} {} {} {}",
                ev.process_name, ev.image, ev.command_line, ev.target_filename, ev.query_name
            );
            if hay.trim().is_empty() {
                continue;
            }
            if let Ok(res) = scanner.scan(hay.as_bytes()) {
                if res.matching_rules().len() > 0 {
                    matched_events.push(ev);
                }
            }
        }

        let fp_count = matched_events.len();
        let sample_matches: Vec<BacktestSampleMatch> = matched_events
            .iter()
            .take(5)
            .map(|ev| BacktestSampleMatch {
                ts: ev.ts.clone(),
                source_type: ev.source_type.clone(),
                process_name: sanitize_r5_text(&ev.process_name),
                image: sanitize_r5_text(&ev.image),
                command_line: sanitize_r5_text(&ev.command_line.chars().take(180).collect::<String>()),
            })
            .collect();

        let (armed, message) = if fp_count == 0 {
            if arm {
                yarax
                    .add_rule_source("sigmerge_custom", source)
                    .map_err(|e| (400, e))?;
                (
                    true,
                    format!(
                        "Zero-FP YARA-X backtest passed (0/{} FPs); rule armed.",
                        archived.len()
                    ),
                )
            } else {
                (
                    false,
                    format!(
                        "Zero-FP YARA-X backtest passed (0/{} FPs); arm=false.",
                        archived.len()
                    ),
                )
            }
        } else {
            (
                false,
                format!(
                    "SIGMERGE refused to arm YARA-X rule '{rule_id}': matched {fp_count} archived event(s)."
                ),
            )
        };

        Ok(BacktestReport {
            rule_id: rule_id.clone(),
            rule_title: rule_id,
            rule_type: "yara-x".to_string(),
            tested_events: archived.len(),
            fp_count,
            false_positives: fp_count,
            fp: fp_count,
            zero_fp: fp_count == 0,
            passed: fp_count == 0,
            armed,
            refinement_passes: 0,
            iterations_used: 0,
            filter_benign_clauses: Vec::new(),
            elapsed_ms: 0.0,
            sample_matches,
            refined_rule_content: None,
            message,
            audit_hash: None,
        })
    }
}

fn archive_event_to_json(ev: &TelemetryArchiveEvent) -> Value {
    let mut base = if !ev.payload_json.is_empty() && ev.payload_json != "{}" {
        serde_json::from_str::<Value>(&ev.payload_json).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if let Some(obj) = base.as_object_mut() {
        if !ev.process_name.is_empty() {
            obj.entry("process_name".to_string())
                .or_insert_with(|| json!(ev.process_name));
        }
        if !ev.image.is_empty() {
            obj.entry("image".to_string()).or_insert_with(|| json!(ev.image));
        }
        if !ev.parent_image.is_empty() {
            obj.entry("parent_image".to_string())
                .or_insert_with(|| json!(ev.parent_image));
        }
        if !ev.command_line.is_empty() {
            obj.entry("command_line".to_string())
                .or_insert_with(|| json!(ev.command_line));
        }
        if !ev.target_filename.is_empty() {
            obj.entry("target_filename".to_string())
                .or_insert_with(|| json!(ev.target_filename));
        }
        if !ev.query_name.is_empty() {
            obj.entry("query_name".to_string())
                .or_insert_with(|| json!(ev.query_name));
        }
        if !ev.destination_ip.is_empty() {
            obj.entry("destination_ip".to_string())
                .or_insert_with(|| json!(ev.destination_ip));
        }
        if let Some(port) = ev.destination_port {
            obj.entry("destination_port".to_string())
                .or_insert_with(|| json!(port));
        }
        if let Some(eid) = ev.event_id {
            obj.entry("event_id".to_string()).or_insert_with(|| json!(eid));
        }
    }
    base
}

fn evaluate_sigma_batch<'a>(
    rules: &[crate::engine::sigma::CompiledSigmaRule],
    events: &[(Value, &'a TelemetryArchiveEvent)],
) -> Vec<&'a TelemetryArchiveEvent> {
    let mut hits = Vec::new();
    for (val, ev) in events {
        if rules.iter().any(|r| r.eval_raw_event(val, &ev.source_type)) {
            hits.push(*ev);
        }
    }
    hits
}

fn append_sigma_filter_benign(
    doc: &mut YamlValue,
    pass: usize,
    ev: &TelemetryArchiveEvent,
) -> Option<(String, String)> {
    let img = ev.image.trim();
    let pname = ev.process_name.trim();
    let cmd = ev.command_line.trim();
    if img.is_empty() && pname.is_empty() {
        return None;
    }

    let root_map = doc.as_mapping_mut()?;
    let det_val = root_map.get_mut(YamlValue::String("detection".to_string()))?;
    let det_map = det_val.as_mapping_mut()?;

    let orig_cond = det_map
        .get(YamlValue::String("condition".to_string()))
        .and_then(YamlValue::as_str)?
        .trim()
        .to_string();

    let mut clause_map = Mapping::new();
    let mut desc_parts = Vec::new();
    if !img.is_empty() {
        clause_map.insert(
            YamlValue::String("Image".to_string()),
            YamlValue::String(img.to_string()),
        );
        desc_parts.push(format!("Image='{img}'"));
    } else {
        clause_map.insert(
            YamlValue::String("Image|endswith".to_string()),
            YamlValue::String(format!("\\{pname}")),
        );
        desc_parts.push(format!("Image|endswith='\\{pname}'"));
    }

    if !cmd.is_empty() {
        clause_map.insert(
            YamlValue::String("CommandLine".to_string()),
            YamlValue::String(cmd.to_string()),
        );
        desc_parts.push(format!("CommandLine='{cmd}'"));
    } else if !ev.parent_image.trim().is_empty() {
        clause_map.insert(
            YamlValue::String("ParentImage".to_string()),
            YamlValue::String(ev.parent_image.trim().to_string()),
        );
        desc_parts.push(format!("ParentImage='{}'", ev.parent_image.trim()));
    } else {
        // Require a second discriminating field so we never neutralize a wildcard rule on a single basename alone
        return None;
    }

    let filter_key = format!("filter_benign_{pass}");
    det_map.insert(YamlValue::String(filter_key.clone()), YamlValue::Mapping(clause_map));

    let base_cond = if let Some((head, _)) = orig_cond.split_once(" and not (1 of filter_benign_*)") {
        head.trim().to_string()
    } else {
        format!("({orig_cond})")
    };
    let new_cond = format!("{base_cond} and not (1 of filter_benign_*)");
    det_map.insert(
        YamlValue::String("condition".to_string()),
        YamlValue::String(new_cond),
    );

    Some((filter_key, desc_parts.join(" AND ")))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::types::utc_now_iso;

    fn temp_store(name: &str) -> (std::path::PathBuf, LiveStore) {
        let p = std::env::temp_dir().join(format!(
            "tracebox_sigmerge_{name}_{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let st = LiveStore::open(&p).expect("open temp store");
        (p, st)
    }

    fn cleanup_db(p: &std::path::Path) {
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(p.with_extension("db-wal"));
        let _ = std::fs::remove_file(p.with_extension("db-shm"));
    }

    #[test]
    fn sigmerge_zero_fp_arms_sigma_and_preserves_audit_chain() {
        let (dbp, store) = temp_store("zero_fp");
        let sigma = LiveSigmaEngine::new(None);
        let yarax = YaraXEngine::new(None).unwrap();
        let engine = SigmergeEngine::new();

        let now_ep = chrono::Utc::now().timestamp();
        store.archive_telemetry_events(
            &[TelemetryArchiveEvent {
                ts: utc_now_iso(),
                ts_epoch: now_ep,
                source_type: "process".to_string(),
                process_name: "svchost.exe".to_string(),
                image: r"C:\Windows\System32\svchost.exe".to_string(),
                command_line: "svchost.exe -k netsvcs".to_string(),
                dedupe_hash: "seed_1".to_string(),
                ..Default::default()
            }],
            24,
        );

        let yaml = r#"
title: Specific Synthetic Beacon
id: sigmerge-unit-specific-001
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\nonexistent_unit_beacon.exe'
    CommandLine|contains: '--unit-c2'
  condition: selection
level: high
"#;
        let report = engine
            .backtest_and_maybe_arm(
                &store,
                &sigma,
                &yarax,
                &BacktestRequest {
                    yaml_content: Some(yaml.to_string()),
                    arm: Some(true),
                    ..Default::default()
                },
            )
            .expect("backtest ok");

        assert_eq!(report.fp_count, 0);
        assert!(report.zero_fp);
        assert!(report.armed);
        assert!(report.elapsed_ms < 500.0);
        assert!(store.verify_audit_chain().valid);
        assert!(sigma
            .status()
            .rules
            .iter()
            .any(|r| r.id == "sigmerge-unit-specific-001" && r.enabled));

        cleanup_db(&dbp);
    }

    #[test]
    fn sigmerge_auto_refines_narrow_fp_rule_within_3_passes() {
        let (dbp, store) = temp_store("refine");
        let sigma = LiveSigmaEngine::new(None);
        let yarax = YaraXEngine::new(None).unwrap();
        let engine = SigmergeEngine::new();

        let now_ep = chrono::Utc::now().timestamp();
        store.archive_telemetry_events(
            &[
                TelemetryArchiveEvent {
                    ts: utc_now_iso(),
                    ts_epoch: now_ep,
                    source_type: "process".to_string(),
                    process_name: "admin_tool.exe".to_string(),
                    image: r"C:\Program Files\Vendor\admin_tool.exe".to_string(),
                    command_line: "admin_tool.exe --healthcheck-token".to_string(),
                    dedupe_hash: "seed_narrow_1".to_string(),
                    ..Default::default()
                },
                TelemetryArchiveEvent {
                    ts: utc_now_iso(),
                    ts_epoch: now_ep,
                    source_type: "process".to_string(),
                    process_name: "svchost.exe".to_string(),
                    image: r"C:\Windows\System32\svchost.exe".to_string(),
                    command_line: "svchost.exe -k netsvcs".to_string(),
                    dedupe_hash: "seed_narrow_2".to_string(),
                    ..Default::default()
                },
                TelemetryArchiveEvent {
                    ts: utc_now_iso(),
                    ts_epoch: now_ep,
                    source_type: "process".to_string(),
                    process_name: "explorer.exe".to_string(),
                    image: r"C:\Windows\explorer.exe".to_string(),
                    command_line: "explorer.exe".to_string(),
                    dedupe_hash: "seed_narrow_3".to_string(),
                    ..Default::default()
                },
            ],
            24,
        );

        let yaml = r#"
title: Narrow Rule With One Accidental Benign Hit
id: sigmerge-unit-narrow-002
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: '--healthcheck-token'
  condition: selection
level: medium
"#;
        let report = engine
            .backtest_and_maybe_arm(
                &store,
                &sigma,
                &yarax,
                &BacktestRequest {
                    yaml_content: Some(yaml.to_string()),
                    arm: Some(true),
                    auto_refine: Some(true),
                    ..Default::default()
                },
            )
            .expect("narrow refinement ok");

        assert_eq!(report.fp_count, 0);
        assert!(report.armed);
        assert_eq!(report.refinement_passes, 1);
        assert!(!report.filter_benign_clauses.is_empty());

        cleanup_db(&dbp);
    }

    #[test]
    fn sigmerge_refuses_to_arm_overbroad_exe_rule() {
        let (dbp, store) = temp_store("overbroad");
        let sigma = LiveSigmaEngine::new(None);
        let yarax = YaraXEngine::new(None).unwrap();
        let engine = SigmergeEngine::new();

        let now_ep = chrono::Utc::now().timestamp();
        let mut batch = Vec::new();
        for (i, name) in ["svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "wininit.exe"]
            .iter()
            .enumerate()
        {
            batch.push(TelemetryArchiveEvent {
                ts: utc_now_iso(),
                ts_epoch: now_ep,
                source_type: "process".to_string(),
                process_name: (*name).to_string(),
                image: format!(r"C:\Windows\System32\{name}"),
                command_line: format!("{name} --arg"),
                dedupe_hash: format!("ob_{i}"),
                ..Default::default()
            });
        }
        store.archive_telemetry_events(&batch, 24);

        let overbroad = r#"
title: Overbroad Exe Rule
id: sigmerge-unit-overbroad-003
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '.exe'
  condition: selection
level: medium
"#;
        let report = engine
            .backtest_and_maybe_arm(
                &store,
                &sigma,
                &yarax,
                &BacktestRequest {
                    yaml_content: Some(overbroad.to_string()),
                    arm: Some(true),
                    ..Default::default()
                },
            )
            .expect("overbroad returns structured report");

        assert!(report.fp_count > 0);
        assert!(!report.armed);
        assert!(!report.zero_fp);
        assert!(!sigma
            .status()
            .rules
            .iter()
            .any(|r| r.id == "sigmerge-unit-overbroad-003"));

        cleanup_db(&dbp);
    }

    #[test]
    fn sigmerge_yara_backtest_and_r5_sanitization() {
        let (dbp, store) = temp_store("yarax");
        let sigma = LiveSigmaEngine::new(None);
        let yarax = YaraXEngine::new(None).unwrap();
        let engine = SigmergeEngine::new();

        let now_ep = chrono::Utc::now().timestamp();
        store.archive_telemetry_events(
            &[TelemetryArchiveEvent {
                ts: utc_now_iso(),
                ts_epoch: now_ep,
                source_type: "process".to_string(),
                process_name: "app.exe".to_string(),
                image: r"C:\Users\Alice\AppData\Local\app.exe".to_string(),
                command_line: "app.exe S-1-5-21-1234567890-123456789-123456789-1001".to_string(),
                dedupe_hash: "yara_1".to_string(),
                ..Default::default()
            }],
            24,
        );

        let yara_fp = r#"
rule Unit_FP_App_Rule {
    strings:
        $a = "app.exe"
    condition:
        $a
}
"#;
        let r_fp = engine
            .backtest_and_maybe_arm(
                &store,
                &sigma,
                &yarax,
                &BacktestRequest {
                    yara_content: Some(yara_fp.to_string()),
                    arm: Some(true),
                    ..Default::default()
                },
            )
            .expect("yara fp report");
        assert_eq!(r_fp.fp_count, 1);
        assert!(!r_fp.armed);
        assert!(!r_fp.sample_matches[0].image.contains("Alice"));
        assert!(!r_fp.sample_matches[0].command_line.contains("1234567890"));

        let yara_ok = r#"
rule Unit_Clean_Specific_Rule {
    strings:
        $a = "NONEXISTENT_SYNTHETIC_YARA_MARKER_99999"
    condition:
        $a
}
"#;
        let r_ok = engine
            .backtest_and_maybe_arm(
                &store,
                &sigma,
                &yarax,
                &BacktestRequest {
                    yara_content: Some(yara_ok.to_string()),
                    arm: Some(true),
                    ..Default::default()
                },
            )
            .expect("yara clean report");
        assert_eq!(r_ok.fp_count, 0);
        assert!(r_ok.armed);
        assert!(yarax
            .status()
            .rule_names
            .iter()
            .any(|n| n == "Unit_Clean_Specific_Rule"));

        cleanup_db(&dbp);
    }

    #[test]
    fn sanitize_r5_text_redacts_detected_local_ipv4_and_preserves_loopback_and_placeholder() {
        // 1. Live detected host primary IPv4 (and /24 sibling if RFC1918 non-10.0.0.x)
        if let Some(local_ip) = crate::engine::process::detect_primary_local_ipv4() {
            if !is_ignored_local_ipv4(local_ip) {
                let ip_s = local_ip.to_string();
                let input = format!("peer={ip_s} loopback=127.0.0.1 placeholder=10.0.0.10");
                let cleaned = sanitize_r5_text(&input);
                assert!(
                    !cleaned.contains(&ip_s),
                    "expected detected local IPv4 {ip_s} to be redacted, got: {cleaned}"
                );
                assert!(cleaned.contains("peer=10.0.0.10"));
                assert!(cleaned.contains("loopback=127.0.0.1"));
                assert!(cleaned.contains("placeholder=10.0.0.10"));

                let o = local_ip.octets();
                if local_ip.is_private() && !(o[0] == 10 && o[1] == 0 && o[2] == 0) {
                    let sibling = Ipv4Addr::new(o[0], o[1], o[2], if o[3] == 1 { 2 } else { 1 });
                    let sib_s = sibling.to_string();
                    let sib_cleaned = sanitize_r5_text(&format!("gw={sib_s} self=127.0.0.1"));
                    assert!(
                        !sib_cleaned.contains(&sib_s),
                        "expected /24 sibling {sib_s} to be redacted, got: {sib_cleaned}"
                    );
                    assert!(sib_cleaned.contains("gw=10.0.0.10"));
                    assert!(sib_cleaned.contains("self=127.0.0.1"));
                }
            }
        }

        // 2. Deterministic synthetic /24, 10.0.0.x, loopback, unspecified, and placeholder cases
        let red_rfc1918 = build_local_ip_redactor(&[
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(172, 16, 42, 77),
        ]);
        let out = sanitize_r5_text_with_redactor(
            "host=172.16.42.77 gw=172.16.42.1 other=172.16.43.10 lo=127.0.0.1 ph=10.0.0.10",
            &red_rfc1918,
        );
        assert_eq!(
            out,
            "host=10.0.0.10 gw=10.0.0.10 other=172.16.43.10 lo=127.0.0.1 ph=10.0.0.10"
        );

        let red_10_0_0 = build_local_ip_redactor(&[Ipv4Addr::new(10, 0, 0, 42)]);
        let out_10 = sanitize_r5_text_with_redactor(
            "host=10.0.0.42 keep=10.0.0.99 ph=10.0.0.10",
            &red_10_0_0,
        );
        assert_eq!(out_10, "host=10.0.0.10 keep=10.0.0.99 ph=10.0.0.10");
    }

    #[test]
    fn sanitize_r5_text_redacts_non_digit_boundary_adjacent_and_preserves_extra_digits() {
        let red_rfc1918 = build_local_ip_redactor(&[Ipv4Addr::new(172, 16, 42, 77)]);
        let red_exact = build_local_ip_redactor(&[Ipv4Addr::new(10, 0, 0, 42)]);

        // Underscore-adjacent and alpha-adjacent (bypassed \b previously)
        assert_eq!(
            sanitize_r5_text_with_redactor("host_172.16.42.77", &red_rfc1918),
            "host_10.0.0.10"
        );
        assert_eq!(
            sanitize_r5_text_with_redactor("beacon_172.16.42.77_out.log", &red_rfc1918),
            "beacon_10.0.0.10_out.log"
        );
        assert_eq!(
            sanitize_r5_text_with_redactor("x172.16.42.77y", &red_rfc1918),
            "x10.0.0.10y"
        );
        assert_eq!(
            sanitize_r5_text_with_redactor("host_10.0.0.42 x10.0.0.42y", &red_exact),
            "host_10.0.0.10 x10.0.0.10y"
        );

        // Consecutive IPs separated by a 1-char delimiter must BOTH be replaced
        assert_eq!(
            sanitize_r5_text_with_redactor("172.16.42.77,172.16.42.1", &red_rfc1918),
            "10.0.0.10,10.0.0.10"
        );
        assert_eq!(
            sanitize_r5_text_with_redactor("10.0.0.42,10.0.0.42", &red_exact),
            "10.0.0.10,10.0.0.10"
        );

        // Extra leading/trailing digits must NOT match or be corrupted
        assert_eq!(
            sanitize_r5_text_with_redactor(
                "1172.16.42.77 172.16.42.1239 110.0.0.42 10.0.0.429 127.0.0.1 0.0.0.0 10.0.0.10",
                &red_rfc1918
            ),
            "1172.16.42.77 172.16.42.1239 110.0.0.42 10.0.0.429 127.0.0.1 0.0.0.0 10.0.0.10"
        );
        assert_eq!(
            sanitize_r5_text_with_redactor("110.0.0.42 10.0.0.429", &red_exact),
            "110.0.0.42 10.0.0.429"
        );

        // Live detected primary IPv4 (if non-ignored) across all non-digit boundary shapes
        if let Some(local_ip) = crate::engine::process::detect_primary_local_ipv4() {
            if !is_ignored_local_ipv4(local_ip) {
                let ip_s = local_ip.to_string();
                let o = local_ip.octets();
                let sib_s = format!("{}.{}.{}.{}", o[0], o[1], o[2], if o[3] == 1 { 2 } else { 1 });

                let adj = sanitize_r5_text(&format!("host_{ip_s} beacon_{ip_s}_out.log x{ip_s}y"));
                assert_eq!(adj, "host_10.0.0.10 beacon_10.0.0.10_out.log x10.0.0.10y");

                if local_ip.is_private() && !(o[0] == 10 && o[1] == 0 && o[2] == 0) {
                    assert_eq!(sanitize_r5_text(&format!("{ip_s},{sib_s}")), "10.0.0.10,10.0.0.10");
                    let extra_lead = format!("1{ip_s}");
                    let extra_trail = format!("{}.{}.{}.1239", o[0], o[1], o[2]);
                    assert_eq!(sanitize_r5_text(&extra_lead), extra_lead);
                    assert_eq!(sanitize_r5_text(&extra_trail), extra_trail);
                }
            }
        }

        // JSON recursive sanitizer
        let dirty = json!({
            "C:\\Users\\Alice\\file.txt": [
                "C:\\Users\\Bob\\secret",
                { "nested": "127.0.0.1", "count": 42 }
            ]
        });
        let clean = sanitize_r5_value(&dirty);
        let clean_str = clean.to_string();
        assert!(!clean_str.contains("Alice"));
        assert!(!clean_str.contains("Bob"));
        assert!(clean_str.contains("%USERPROFILE%"));
        assert!(clean_str.contains("127.0.0.1"));
        assert_eq!(clean["%USERPROFILE%\\file.txt"][1]["count"], 42);
    }
}
