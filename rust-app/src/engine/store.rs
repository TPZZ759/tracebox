use crate::engine::types::{
    utc_now_iso, AlertTestResult, AlertingConfig, AlertingConfigUpdate, AuditEntry,
    AuditVerifyResult, BinaryIntelRecord, LiveDetection, RuntimePolicy, TelemetryArchiveEvent,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const DEDUPE_WINDOW_SECS: u64 = 30;
const HTTP_TIMEOUT_SECS: u64 = 5;

// ============================================================================
// LiveStore (SQLite WAL persistence + SHA-256 Hash-Chained Audit Ledger)
// ============================================================================

pub struct LiveStore {
    conn: Mutex<Connection>,
}

impl LiveStore {
    /// Open or create the SQLite WAL database, initialize all schema tables,
    /// and seed the 6 built-in runtime policies if not already present.
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create DB directory: {e}"))?;
            }
        }

        let conn = Connection::open(db_path)
            .map_err(|e| format!("Failed to open SQLite database '{}': {e}", db_path.display()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS detections (
                detection_id TEXT PRIMARY KEY,
                dedupe_key TEXT UNIQUE,
                ts TEXT NOT NULL,
                det_type TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                source TEXT NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                risk_score REAL NOT NULL DEFAULT 0.0,
                action TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                pid INTEGER,
                process_name TEXT,
                remote_ip TEXT,
                file_path TEXT,
                policy_id TEXT,
                mitre_hint TEXT,
                mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
                audit_hash TEXT,
                hit_count INTEGER NOT NULL DEFAULT 1,
                details_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_detections_updated ON detections(updated_at DESC, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_detections_category ON detections(category);
            CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);

            CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 50,
                action TEXT NOT NULL,
                match_json TEXT NOT NULL DEFAULT '{}',
                created_from_prompt TEXT,
                windows_firewall_ps1 TEXT,
                tetragon_yaml TEXT,
                sigma_yaml TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_policies_priority ON policies(priority ASC, policy_id ASC);

            CREATE TABLE IF NOT EXISTS audit_entries (
                seq INTEGER PRIMARY KEY,
                entry_id TEXT UNIQUE NOT NULL,
                ts TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                summary TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS binary_intel_cache (
                exe_lower TEXT NOT NULL,
                mtime_secs INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                exe_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                signature_status TEXT NOT NULL,
                signer TEXT NOT NULL,
                malwarebazaar_status TEXT NOT NULL DEFAULT 'UNCHECKED',
                malwarebazaar_family TEXT,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (exe_lower, mtime_secs, size_bytes)
            );

            CREATE TABLE IF NOT EXISTS alerting_config (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS telemetry_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ts_epoch INTEGER NOT NULL,
                source_type TEXT NOT NULL,
                process_name TEXT NOT NULL DEFAULT '',
                image TEXT NOT NULL DEFAULT '',
                parent_image TEXT NOT NULL DEFAULT '',
                command_line TEXT NOT NULL DEFAULT '',
                target_filename TEXT NOT NULL DEFAULT '',
                query_name TEXT NOT NULL DEFAULT '',
                destination_ip TEXT NOT NULL DEFAULT '',
                destination_port INTEGER,
                event_id INTEGER,
                payload_json TEXT NOT NULL DEFAULT '{}',
                dedupe_hash TEXT UNIQUE
            );
            CREATE INDEX IF NOT EXISTS idx_telemetry_ts_epoch ON telemetry_events(ts_epoch DESC);
            CREATE INDEX IF NOT EXISTS idx_telemetry_source ON telemetry_events(source_type, ts_epoch DESC);
            ",
        )
        .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))?;

        let now = utc_now_iso();
        let _ = conn.execute(
            "INSERT OR IGNORE INTO meta (key, value, updated_at) VALUES ('schema_version', '5.0', ?1)",
            params![now],
        );

        let store = Self {
            conn: Mutex::new(conn),
        };
        store.seed_default_policies()?;
        Ok(store)
    }

    fn seed_default_policies(&self) -> Result<(), String> {
        let now = utc_now_iso();
        let seeds = default_runtime_policies(&now);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "LiveStore mutex poisoned".to_string())?;

        for (priority, pol) in seeds {
            let match_json = serde_json::to_string(&pol.match_spec).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT OR IGNORE INTO policies (
                    policy_id, name, description, enabled, priority, action,
                    match_json, created_from_prompt, windows_firewall_ps1,
                    tetragon_yaml, sigma_yaml, created_at, updated_at, hits
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    pol.policy_id,
                    pol.name,
                    pol.description,
                    if pol.enabled { 1i64 } else { 0i64 },
                    priority,
                    pol.action,
                    match_json,
                    pol.created_from_prompt,
                    pol.windows_firewall_ps1,
                    pol.tetragon_yaml,
                    pol.sigma_yaml,
                    pol.created_at,
                    now,
                    pol.hits as i64,
                ],
            )
            .map_err(|e| format!("Failed to seed policy '{}': {e}", pol.policy_id))?;
        }
        Ok(())
    }

    /// Insert a new detection or update an existing deduplicated detection by `dedupe_key`.
    /// Returns `(stored_detection, is_new)`.
    pub fn record_detection(&self, mut det: LiveDetection) -> (LiveDetection, bool) {
        let now = utc_now_iso();
        if det.detection_id.is_empty() && det.id.is_empty() {
            let id = format!("det_{}", &Uuid::new_v4().simple().to_string()[..12]);
            det.id = id.clone();
            det.detection_id = id;
        } else if det.detection_id.is_empty() {
            det.detection_id = det.id.clone();
        } else if det.id.is_empty() {
            det.id = det.detection_id.clone();
        }

        if det.ts.is_empty() {
            det.ts = now.clone();
        }
        if det.det_type.is_empty() && !det.category.is_empty() {
            det.det_type = det.category.clone();
        } else if det.category.is_empty() && !det.det_type.is_empty() {
            det.category = det.det_type.clone();
        }
        if det.status.is_empty() {
            det.status = "open".to_string();
        }
        if det.severity.is_empty() {
            det.severity = "MEDIUM".to_string();
        }
        if det.subject_type.is_empty() {
            det.subject_type = "detection".to_string();
        }
        if det.subject_id.is_empty() {
            det.subject_id = det.detection_id.clone();
        }
        if det.remote_ip.is_none() && det.ip.is_some() {
            det.remote_ip = det.ip.clone();
        } else if det.ip.is_none() && det.remote_ip.is_some() {
            det.ip = det.remote_ip.clone();
        }
        if det.mitre_hint.is_none() && !det.mitre_techniques.is_empty() {
            det.mitre_hint = Some(det.mitre_techniques[0].clone());
        }
        if det.hit_count == 0 {
            det.hit_count = 1;
        }

        let mitre_json =
            serde_json::to_string(&det.mitre_techniques).unwrap_or_else(|_| "[]".into());
        let details_json =
            serde_json::to_string(&det.details).unwrap_or_else(|_| "{}".into());

        let Ok(conn) = self.conn.lock() else {
            return (det, true);
        };

        let dedupe_opt: Option<&str> = if det.dedupe_key.trim().is_empty() {
            None
        } else {
            Some(det.dedupe_key.trim())
        };

        if let Some(dkey) = dedupe_opt {
            let existing: Option<(String, String)> = conn
                .query_row(
                    "SELECT detection_id, status FROM detections WHERE dedupe_key = ?1",
                    params![dkey],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .ok()
                .flatten();

            if let Some((_existing_id, existing_status)) = existing {
                let next_status = if matches!(
                    existing_status.as_str(),
                    "blocked" | "contained" | "killed" | "suspended"
                ) && det.status == "open"
                {
                    existing_status
                } else {
                    det.status.clone()
                };

                let _ = conn.execute(
                    "UPDATE detections SET
                        severity = ?1,
                        title = ?2,
                        summary = ?3,
                        risk_score = MAX(risk_score, ?4),
                        action = CASE WHEN ?5 != '' THEN ?5 ELSE action END,
                        status = ?6,
                        pid = COALESCE(?7, pid),
                        process_name = COALESCE(?8, process_name),
                        remote_ip = COALESCE(?9, remote_ip),
                        file_path = COALESCE(?10, file_path),
                        policy_id = COALESCE(?11, policy_id),
                        mitre_hint = COALESCE(?12, mitre_hint),
                        mitre_techniques_json = ?13,
                        audit_hash = COALESCE(?14, audit_hash),
                        details_json = ?15,
                        hit_count = hit_count + 1,
                        updated_at = ?16
                     WHERE dedupe_key = ?17",
                    params![
                        det.severity,
                        det.title,
                        det.summary,
                        det.risk_score,
                        det.action,
                        next_status,
                        det.pid.map(i64::from),
                        det.process_name,
                        det.remote_ip,
                        det.file_path,
                        det.policy_id,
                        det.mitre_hint,
                        mitre_json,
                        det.audit_hash,
                        details_json,
                        now,
                        dkey,
                    ],
                );

                if let Ok(updated) = conn.query_row(
                    "SELECT detection_id, dedupe_key, ts, det_type, category, severity, title,
                            summary, source, subject_type, subject_id, risk_score, action, status,
                            pid, process_name, remote_ip, file_path, policy_id, mitre_hint,
                            mitre_techniques_json, audit_hash, hit_count, details_json
                     FROM detections WHERE dedupe_key = ?1",
                    params![dkey],
                    row_to_detection,
                ) {
                    return (updated, false);
                }
                return (det, false);
            }
        }

        let _ = conn.execute(
            "INSERT INTO detections (
                detection_id, dedupe_key, ts, det_type, category, severity, title, summary,
                source, subject_type, subject_id, risk_score, action, status,
                pid, process_name, remote_ip, file_path, policy_id, mitre_hint,
                mitre_techniques_json, audit_hash, hit_count, details_json, updated_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25
            )",
            params![
                det.detection_id,
                dedupe_opt,
                det.ts,
                det.det_type,
                det.category,
                det.severity,
                det.title,
                det.summary,
                det.source,
                det.subject_type,
                det.subject_id,
                det.risk_score,
                det.action,
                det.status,
                det.pid.map(i64::from),
                det.process_name,
                det.remote_ip,
                det.file_path,
                det.policy_id,
                det.mitre_hint,
                mitre_json,
                det.audit_hash,
                det.hit_count as i64,
                details_json,
                now,
            ],
        );

        (det, true)
    }

    pub fn list_detections(
        &self,
        limit: usize,
        category: Option<&str>,
        severity: Option<&str>,
    ) -> Vec<LiveDetection> {
        let safe_limit = limit.clamp(1, 500) as i64;
        let cat_filter = category
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
        let sev_filter = severity
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));

        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };

        let base = "SELECT detection_id, dedupe_key, ts, det_type, category, severity, title,
                           summary, source, subject_type, subject_id, risk_score, action, status,
                           pid, process_name, remote_ip, file_path, policy_id, mitre_hint,
                           mitre_techniques_json, audit_hash, hit_count, details_json
                    FROM detections";

        let mut out = Vec::new();
        match (cat_filter, sev_filter) {
            (Some(cat), Some(sev)) => {
                let sql = format!(
                    "{base} WHERE LOWER(status) != 'suppressed'
                      AND LOWER(category) = LOWER(?1) AND UPPER(severity) = UPPER(?2)
                     ORDER BY updated_at DESC, ts DESC, rowid DESC LIMIT ?3"
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = stmt.query_map(params![cat, sev, safe_limit], row_to_detection)
                    {
                        for row in rows.flatten() {
                            out.push(row);
                        }
                    }
                }
            }
            (Some(cat), None) => {
                let sql = format!(
                    "{base} WHERE LOWER(status) != 'suppressed' AND LOWER(category) = LOWER(?1)
                     ORDER BY updated_at DESC, ts DESC, rowid DESC LIMIT ?2"
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = stmt.query_map(params![cat, safe_limit], row_to_detection) {
                        for row in rows.flatten() {
                            out.push(row);
                        }
                    }
                }
            }
            (None, Some(sev)) => {
                let sql = format!(
                    "{base} WHERE LOWER(status) != 'suppressed' AND UPPER(severity) = UPPER(?1)
                     ORDER BY updated_at DESC, ts DESC, rowid DESC LIMIT ?2"
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = stmt.query_map(params![sev, safe_limit], row_to_detection) {
                        for row in rows.flatten() {
                            out.push(row);
                        }
                    }
                }
            }
            (None, None) => {
                let sql = format!(
                    "{base} WHERE LOWER(status) != 'suppressed'
                     ORDER BY updated_at DESC, ts DESC, rowid DESC LIMIT ?1"
                );
                if let Ok(mut stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = stmt.query_map(params![safe_limit], row_to_detection) {
                        for row in rows.flatten() {
                            out.push(row);
                        }
                    }
                }
            }
        }
        out
    }

    /// Mark any active (non-suppressed) detections matching `predicate` as `'suppressed'`
    /// so allowlist additions immediately clear matching historical false positives.
    pub fn suppress_matching_detections<F>(&self, predicate: F) -> usize
    where
        F: Fn(&LiveDetection) -> bool,
    {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        let mut ids: Vec<String> = Vec::new();
        let sql = "SELECT detection_id, dedupe_key, ts, det_type, category, severity, title,
                          summary, source, subject_type, subject_id, risk_score, action, status,
                          pid, process_name, remote_ip, file_path, policy_id, mitre_hint,
                          mitre_techniques_json, audit_hash, hit_count, details_json
                   FROM detections
                   WHERE LOWER(status) != 'suppressed'";
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map([], row_to_detection) {
                for det in rows.flatten() {
                    if predicate(&det) {
                        ids.push(det.detection_id);
                    }
                }
            }
        }
        if ids.is_empty() {
            return 0;
        }
        let now = utc_now_iso();
        let mut count = 0usize;
        for id in ids {
            if let Ok(n) = conn.execute(
                "UPDATE detections SET status = 'suppressed', updated_at = ?1 WHERE detection_id = ?2",
                params![now, id],
            ) {
                count += n;
            }
        }
        count
    }

    pub fn count_detections(&self) -> usize {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row(
            "SELECT COUNT(*) FROM detections WHERE LOWER(status) NOT IN ('resolved', 'suppressed')",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
    }

    pub fn list_policies(&self) -> Vec<RuntimePolicy> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT policy_id, name, description, enabled, action, match_json,
                    created_from_prompt, windows_firewall_ps1, tetragon_yaml,
                    sigma_yaml, created_at, hits
             FROM policies
             ORDER BY priority ASC, policy_id ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], row_to_policy) {
                for row in rows.flatten() {
                    out.push(row);
                }
            }
        }
        out
    }

    pub fn upsert_policy(&self, policy: &RuntimePolicy) -> Result<(), String> {
        let policy_id = policy.policy_id.trim();
        if policy_id.is_empty() {
            return Err("policy_id must not be empty".to_string());
        }
        let now = utc_now_iso();
        let created_at = if policy.created_at.trim().is_empty() {
            now.clone()
        } else {
            policy.created_at.clone()
        };
        let match_json =
            serde_json::to_string(&policy.match_spec).unwrap_or_else(|_| "{}".into());

        let conn = self
            .conn
            .lock()
            .map_err(|_| "LiveStore mutex poisoned".to_string())?;

        let existing_hits: Option<i64> = conn
            .query_row(
                "SELECT hits FROM policies WHERE policy_id = ?1",
                params![policy_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to query existing policy: {e}"))?;

        if let Some(prev_hits) = existing_hits {
            let next_hits = if policy.hits == 0 {
                prev_hits
            } else {
                policy.hits as i64
            };
            conn.execute(
                "UPDATE policies SET
                    name = ?1,
                    description = ?2,
                    enabled = ?3,
                    action = ?4,
                    match_json = ?5,
                    created_from_prompt = ?6,
                    windows_firewall_ps1 = ?7,
                    tetragon_yaml = ?8,
                    sigma_yaml = ?9,
                    updated_at = ?10,
                    hits = ?11
                 WHERE policy_id = ?12",
                params![
                    policy.name,
                    policy.description,
                    if policy.enabled { 1i64 } else { 0i64 },
                    policy.action,
                    match_json,
                    policy.created_from_prompt,
                    policy.windows_firewall_ps1,
                    policy.tetragon_yaml,
                    policy.sigma_yaml,
                    now,
                    next_hits,
                    policy_id,
                ],
            )
            .map_err(|e| format!("Failed to update policy '{policy_id}': {e}"))?;
        } else {
            conn.execute(
                "INSERT INTO policies (
                    policy_id, name, description, enabled, priority, action,
                    match_json, created_from_prompt, windows_firewall_ps1,
                    tetragon_yaml, sigma_yaml, created_at, updated_at, hits
                ) VALUES (?1, ?2, ?3, ?4, 25, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    policy_id,
                    policy.name,
                    policy.description,
                    if policy.enabled { 1i64 } else { 0i64 },
                    policy.action,
                    match_json,
                    policy.created_from_prompt,
                    policy.windows_firewall_ps1,
                    policy.tetragon_yaml,
                    policy.sigma_yaml,
                    created_at,
                    now,
                    policy.hits as i64,
                ],
            )
            .map_err(|e| format!("Failed to insert policy '{policy_id}': {e}"))?;
        }
        Ok(())
    }

    pub fn toggle_policy(&self, policy_id: &str) -> Result<RuntimePolicy, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "LiveStore mutex poisoned".to_string())?;
        let current_enabled: Option<i64> = conn
            .query_row(
                "SELECT enabled FROM policies WHERE policy_id = ?1",
                params![policy_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to query policy '{policy_id}': {e}"))?;

        let Some(curr) = current_enabled else {
            return Err(format!("Policy not found: {policy_id}"));
        };

        let next_enabled = if curr == 0 { 1i64 } else { 0i64 };
        let now = utc_now_iso();
        conn.execute(
            "UPDATE policies SET enabled = ?1, updated_at = ?2 WHERE policy_id = ?3",
            params![next_enabled, now, policy_id],
        )
        .map_err(|e| format!("Failed to toggle policy '{policy_id}': {e}"))?;

        conn.query_row(
            "SELECT policy_id, name, description, enabled, action, match_json,
                    created_from_prompt, windows_firewall_ps1, tetragon_yaml,
                    sigma_yaml, created_at, hits
             FROM policies WHERE policy_id = ?1",
            params![policy_id],
            row_to_policy,
        )
        .map_err(|e| format!("Failed to reload toggled policy '{policy_id}': {e}"))
    }

    pub fn increment_policy_hit(&self, policy_id: &str) {
        let Ok(conn) = self.conn.lock() else {
            return;
        };
        let now = utc_now_iso();
        let _ = conn.execute(
            "UPDATE policies SET hits = hits + 1, updated_at = ?1 WHERE policy_id = ?2",
            params![now, policy_id],
        );
    }

    /// Append a tamper-evident SHA-256 hash-chained audit record.
    pub fn append_audit(
        &self,
        event_type: &str,
        actor: &str,
        subject_id: &str,
        summary: &str,
        payload: Value,
    ) -> AuditEntry {
        let entry_id = format!("aud_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let ts = utc_now_iso();
        let canonical_payload = canonical_json_string(&payload);

        let Ok(conn) = self.conn.lock() else {
            let entry_hash = compute_audit_hash(
                GENESIS_HASH,
                1,
                &ts,
                event_type,
                actor,
                subject_id,
                summary,
                &canonical_payload,
            );
            return AuditEntry {
                seq: 1,
                entry_id,
                ts,
                event_type: event_type.to_string(),
                actor: actor.to_string(),
                subject_id: subject_id.to_string(),
                summary: summary.to_string(),
                payload,
                prev_hash: GENESIS_HASH.to_string(),
                entry_hash,
            };
        };

        let head: Option<(i64, String)> = conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();

        let (next_seq, prev_hash) = match head {
            Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
            None => (1, GENESIS_HASH.to_string()),
        };

        let entry_hash = compute_audit_hash(
            &prev_hash,
            next_seq,
            &ts,
            event_type,
            actor,
            subject_id,
            summary,
            &canonical_payload,
        );

        let _ = conn.execute(
            "INSERT INTO audit_entries (
                seq, entry_id, ts, event_type, actor, subject_id,
                summary, payload_json, prev_hash, entry_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                next_seq,
                entry_id,
                ts,
                event_type,
                actor,
                subject_id,
                summary,
                canonical_payload,
                prev_hash,
                entry_hash,
            ],
        );

        AuditEntry {
            seq: next_seq,
            entry_id,
            ts,
            event_type: event_type.to_string(),
            actor: actor.to_string(),
            subject_id: subject_id.to_string(),
            summary: summary.to_string(),
            payload,
            prev_hash,
            entry_hash,
        }
    }

    /// Recompute and verify every SHA-256 link in `audit_entries` from genesis to head.
    pub fn verify_audit_chain(&self) -> AuditVerifyResult {
        let checked_at = utc_now_iso();
        let Ok(conn) = self.conn.lock() else {
            return AuditVerifyResult {
                valid: false,
                count: 0,
                head_hash: GENESIS_HASH.to_string(),
                checked_at,
                broken_at_seq: None,
                error: Some("LiveStore mutex poisoned".to_string()),
            };
        };

        let mut stmt = match conn.prepare(
            "SELECT seq, entry_id, ts, event_type, actor, subject_id,
                    summary, payload_json, prev_hash, entry_hash
             FROM audit_entries ORDER BY seq ASC",
        ) {
            Ok(s) => s,
            Err(e) => {
                return AuditVerifyResult {
                    valid: false,
                    count: 0,
                    head_hash: GENESIS_HASH.to_string(),
                    checked_at,
                    broken_at_seq: None,
                    error: Some(format!("Failed to query audit_entries: {e}")),
                };
            }
        };

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut head_hash = GENESIS_HASH.to_string();
        let mut count: usize = 0;
        let mut broken_at_seq: Option<i64> = None;
        let mut error: Option<String> = None;

        let rows_iter = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            ))
        });

        if let Ok(rows) = rows_iter {
            for row_res in rows {
                let Ok((
                    seq,
                    _entry_id,
                    ts,
                    event_type,
                    actor,
                    subject_id,
                    summary,
                    payload_json,
                    prev_hash,
                    stored_hash,
                )) = row_res
                else {
                    continue;
                };
                count += 1;

                if broken_at_seq.is_none() {
                    if prev_hash != expected_prev {
                        broken_at_seq = Some(seq);
                        error = Some(format!(
                            "Broken prev_hash link at seq={seq} (expected {}..., got {}...)",
                            &expected_prev[..expected_prev.len().min(12)],
                            &prev_hash[..prev_hash.len().min(12)],
                        ));
                    } else {
                        let recomputed = compute_audit_hash(
                            &prev_hash,
                            seq,
                            &ts,
                            &event_type,
                            &actor,
                            &subject_id,
                            &summary,
                            &payload_json,
                        );
                        if recomputed != stored_hash {
                            broken_at_seq = Some(seq);
                            error = Some(format!(
                                "Tampered entry hash mismatch at seq={seq} (expected {}..., stored {}...)",
                                &recomputed[..recomputed.len().min(12)],
                                &stored_hash[..stored_hash.len().min(12)],
                            ));
                        } else {
                            expected_prev = stored_hash.clone();
                            head_hash = stored_hash;
                        }
                    }
                }
            }
        }

        AuditVerifyResult {
            valid: broken_at_seq.is_none(),
            count,
            head_hash,
            checked_at,
            broken_at_seq,
            error,
        }
    }

    pub fn list_audit_entries(&self, limit: usize) -> Vec<AuditEntry> {
        let safe_limit = limit.clamp(1, 500) as i64;
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT seq, entry_id, ts, event_type, actor, subject_id,
                    summary, payload_json, prev_hash, entry_hash
             FROM audit_entries ORDER BY seq DESC LIMIT ?1",
        ) {
            if let Ok(rows) = stmt.query_map(params![safe_limit], |row| {
                let payload_str: String = row.get(7)?;
                let payload: Value =
                    serde_json::from_str(&payload_str).unwrap_or_else(|_| json!({}));
                Ok(AuditEntry {
                    seq: row.get(0)?,
                    entry_id: row.get(1)?,
                    ts: row.get(2)?,
                    event_type: row.get(3)?,
                    actor: row.get(4)?,
                    subject_id: row.get(5)?,
                    summary: row.get(6)?,
                    payload,
                    prev_hash: row.get(8)?,
                    entry_hash: row.get(9)?,
                })
            }) {
                for row in rows.flatten() {
                    out.push(row);
                }
            }
        }
        out
    }

    pub fn get_binary_intel(
        &self,
        exe_lower: &str,
        mtime_secs: i64,
        size_bytes: u64,
    ) -> Option<BinaryIntelRecord> {
        let key = exe_lower.trim().to_ascii_lowercase();
        let Ok(conn) = self.conn.lock() else {
            return None;
        };
        conn.query_row(
            "SELECT exe_path, sha256, signature_status, signer,
                    malwarebazaar_status, malwarebazaar_family, mtime_secs, size_bytes
             FROM binary_intel_cache
             WHERE exe_lower = ?1 AND mtime_secs = ?2 AND size_bytes = ?3",
            params![key, mtime_secs, size_bytes as i64],
            |row| {
                Ok(BinaryIntelRecord {
                    exe_path: row.get(0)?,
                    sha256: row.get(1)?,
                    signature_status: row.get(2)?,
                    signer: row.get(3)?,
                    malwarebazaar_status: row.get(4)?,
                    malwarebazaar_family: row.get(5)?,
                    mtime_secs: row.get(6)?,
                    size_bytes: row.get::<_, i64>(7)?.max(0) as u64,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn put_binary_intel(&self, rec: &BinaryIntelRecord) {
        let key = rec.exe_path.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let Ok(conn) = self.conn.lock() else {
            return;
        };
        let now = utc_now_iso();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO binary_intel_cache (
                exe_lower, mtime_secs, size_bytes, exe_path, sha256,
                signature_status, signer, malwarebazaar_status,
                malwarebazaar_family, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                key,
                rec.mtime_secs,
                rec.size_bytes as i64,
                rec.exe_path,
                rec.sha256,
                rec.signature_status,
                rec.signer,
                rec.malwarebazaar_status,
                rec.malwarebazaar_family,
                now,
            ],
        );
    }

    pub fn count_enforced_actions(&self) -> usize {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row(
            "SELECT COUNT(*) FROM audit_entries
             WHERE LOWER(event_type) IN (
                'enforcement', 'enforce', 'auto_kill', 'process_kill',
                'process_suspend', 'process_resume', 'firewall_block',
                'firewall_apply', 'containment', 'blocked_and_killed',
                'probe_kill'
             )
             OR LOWER(event_type) LIKE 'enforce%'
             OR LOWER(event_type) LIKE 'process_%'
             OR LOWER(event_type) LIKE '%_kill'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
    }

    /// Archive normalized telemetry events in a single SQLite transaction, pruning beyond `retention_hours` (24..=168) and capping at 25,000 rows.
    pub fn archive_telemetry_events(
        &self,
        events: &[TelemetryArchiveEvent],
        retention_hours: u64,
    ) -> usize {
        if events.is_empty() {
            return 0;
        }
        let mut conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return 0,
        };
        let now_epoch = chrono::Utc::now().timestamp().max(0);
        let retain_secs = (retention_hours.clamp(24, 168) as i64) * 3600;
        let cutoff = now_epoch.saturating_sub(retain_secs);

        let Ok(tx) = conn.transaction() else {
            return 0;
        };

        let mut inserted = 0usize;
        {
            let Ok(mut stmt) = tx.prepare(
                "INSERT OR IGNORE INTO telemetry_events (
                    ts, ts_epoch, source_type, process_name, image, parent_image,
                    command_line, target_filename, query_name, destination_ip,
                    destination_port, event_id, payload_json, dedupe_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            ) else {
                return 0;
            };
            for ev in events {
                let ts_ep = if ev.ts_epoch > 0 { ev.ts_epoch } else { now_epoch };
                let ts_str = if ev.ts.is_empty() {
                    utc_now_iso()
                } else {
                    ev.ts.clone()
                };
                let dedupe = if ev.dedupe_hash.is_empty() {
                    let mut h = Sha256::new();
                    h.update(
                        format!(
                            "{}|{}|{}|{}|{}|{}",
                            ev.source_type,
                            ev.process_name,
                            ev.image,
                            ev.command_line,
                            ev.target_filename,
                            ev.query_name
                        )
                        .as_bytes(),
                    );
                    hex::encode(h.finalize())
                } else {
                    ev.dedupe_hash.clone()
                };
                if let Ok(rows) = stmt.execute(params![
                    ts_str,
                    ts_ep,
                    ev.source_type,
                    ev.process_name,
                    ev.image,
                    ev.parent_image,
                    ev.command_line,
                    ev.target_filename,
                    ev.query_name,
                    ev.destination_ip,
                    ev.destination_port.map(i64::from),
                    ev.event_id.map(i64::from),
                    if ev.payload_json.is_empty() { "{}" } else { ev.payload_json.as_str() },
                    dedupe,
                ]) {
                    inserted += rows;
                }
            }
        }

        let _ = tx.execute(
            "DELETE FROM telemetry_events WHERE ts_epoch < ?1",
            params![cutoff],
        );
        let _ = tx.execute(
            "DELETE FROM telemetry_events WHERE id NOT IN (
                SELECT id FROM telemetry_events ORDER BY ts_epoch DESC, id DESC LIMIT 25000
            )",
            [],
        );

        if tx.commit().is_ok() {
            inserted
        } else {
            0
        }
    }

    pub fn query_telemetry_events(
        &self,
        window_hours: u64,
        limit: usize,
    ) -> Vec<TelemetryArchiveEvent> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let now_epoch = chrono::Utc::now().timestamp().max(0);
        let cutoff = now_epoch.saturating_sub((window_hours.clamp(1, 168) as i64) * 3600);
        let safe_lim = limit.clamp(1, 10_000) as i64;
        let mut out = Vec::new();

        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, ts, ts_epoch, source_type, process_name, image, parent_image,
                    command_line, target_filename, query_name, destination_ip,
                    destination_port, event_id, payload_json, dedupe_hash
             FROM telemetry_events
             WHERE ts_epoch >= ?1
             ORDER BY ts_epoch DESC, id DESC
             LIMIT ?2",
        ) {
            if let Ok(rows) = stmt.query_map(params![cutoff, safe_lim], |row| {
                let dport: Option<i64> = row.get(11)?;
                let eid: Option<i64> = row.get(12)?;
                Ok(TelemetryArchiveEvent {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    ts_epoch: row.get(2)?,
                    source_type: row.get(3)?,
                    process_name: row.get(4)?,
                    image: row.get(5)?,
                    parent_image: row.get(6)?,
                    command_line: row.get(7)?,
                    target_filename: row.get(8)?,
                    query_name: row.get(9)?,
                    destination_ip: row.get(10)?,
                    destination_port: dport.and_then(|v| u16::try_from(v).ok()),
                    event_id: eid.and_then(|v| u32::try_from(v).ok()),
                    payload_json: row.get(13)?,
                    dedupe_hash: row.get(14)?,
                })
            }) {
                for row in rows.flatten() {
                    out.push(row);
                }
            }
        }
        out
    }

    pub fn count_telemetry_events(&self) -> usize {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM telemetry_events", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as usize)
            .unwrap_or(0)
    }
}

fn row_to_detection(row: &rusqlite::Row<'_>) -> rusqlite::Result<LiveDetection> {
    let det_id: String = row.get(0)?;
    let dedupe_key: Option<String> = row.get(1)?;
    let ts: String = row.get(2)?;
    let det_type: String = row.get(3)?;
    let category: String = row.get(4)?;
    let severity: String = row.get(5)?;
    let title: String = row.get(6)?;
    let summary: String = row.get(7)?;
    let source: String = row.get(8)?;
    let subject_type: String = row.get(9)?;
    let subject_id: String = row.get(10)?;
    let risk_score: f64 = row.get(11)?;
    let action: String = row.get(12)?;
    let status: String = row.get(13)?;
    let pid: Option<i64> = row.get(14)?;
    let process_name: Option<String> = row.get(15)?;
    let remote_ip: Option<String> = row.get(16)?;
    let file_path: Option<String> = row.get(17)?;
    let policy_id: Option<String> = row.get(18)?;
    let mitre_hint: Option<String> = row.get(19)?;
    let mitre_json: String = row.get(20)?;
    let audit_hash: Option<String> = row.get(21)?;
    let hit_count: i64 = row.get(22)?;
    let details_json: String = row.get(23)?;

    let mitre_techniques: Vec<String> = serde_json::from_str(&mitre_json).unwrap_or_default();
    let details: Value = serde_json::from_str(&details_json).unwrap_or_else(|_| json!({}));

    Ok(LiveDetection {
        id: det_id.clone(),
        detection_id: det_id,
        ts,
        det_type,
        category,
        severity,
        title,
        summary,
        source,
        subject_type,
        subject_id,
        risk_score,
        action,
        status,
        pid: pid.and_then(|v| u32::try_from(v).ok()),
        process_name,
        ip: remote_ip.clone(),
        remote_ip,
        file_path,
        policy_id,
        mitre_hint,
        mitre_techniques,
        audit_hash,
        dedupe_key: dedupe_key.unwrap_or_default(),
        hit_count: hit_count.max(1) as u64,
        details,
    })
}

fn row_to_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<RuntimePolicy> {
    let match_json: String = row.get(5)?;
    let match_spec: Value = serde_json::from_str(&match_json).unwrap_or_else(|_| json!({}));
    Ok(RuntimePolicy {
        policy_id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        action: row.get(4)?,
        match_spec,
        created_from_prompt: row.get(6)?,
        windows_firewall_ps1: row.get(7)?,
        tetragon_yaml: row.get(8)?,
        sigma_yaml: row.get(9)?,
        created_at: row.get(10)?,
        hits: row.get::<_, i64>(11)?.max(0) as u64,
    })
}

fn canonicalize_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize_value(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn canonical_json_string(v: &Value) -> String {
    serde_json::to_string(&canonicalize_value(v)).unwrap_or_else(|_| "{}".into())
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    prev_hash: &str,
    seq: i64,
    ts: &str,
    event_type: &str,
    actor: &str,
    subject_id: &str,
    summary: &str,
    canonical_payload: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(ts.as_bytes());
    hasher.update(b"|");
    hasher.update(event_type.as_bytes());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(subject_id.as_bytes());
    hasher.update(b"|");
    hasher.update(summary.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_payload.as_bytes());
    hex::encode(hasher.finalize())
}

fn default_runtime_policies(now: &str) -> Vec<(i64, RuntimePolicy)> {
    vec![
        (
            10,
            RuntimePolicy {
                policy_id: "pol_canary_auto_alert".into(),
                name: "Canary Vault Zero-Tolerance Tripwire".into(),
                description: "Raises CRITICAL detection on any real OS file modification/access inside Tracebox-Canary and auto-terminates any non-protected matching exfil probe process.".into(),
                enabled: true,
                action: "BLOCK_KILL".into(),
                match_spec: json!({
                    "canary_trip": true,
                    "watched_paths": ["Tracebox-Canary"],
                    "auto_kill_cmdline": ["tracebox_live_exfil_probe"]
                }),
                created_from_prompt: Some("Built-in live Canary Vault zero-tolerance tripwire".into()),
                windows_firewall_ps1: Some("# Audit & protect Tracebox-Canary via Windows Defender Controlled Folder Access\nAdd-MpPreference -ControlledFolderAccessProtectedFolders \"$env:USERPROFILE\\Documents\\Tracebox-Canary\"".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-canary-vault-zero-tolerance\nspec:\n  kprobes:\n  - call: security_file_open\n    syscall: false\n    selectors:\n    - matchArgs:\n      - index: 0\n        operator: Substring\n        values:\n        - Tracebox-Canary\n      matchActions:\n      - action: Sigkill\n".into()),
                sigma_yaml: Some("title: tracebox Canary Vault Decoy File Access\nstatus: production\nlevel: critical\nlogsource:\n  product: windows\n  category: file_event\ndetection:\n  selection:\n    TargetFilename|contains: 'Tracebox-Canary'\n  condition: selection\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
        (
            15,
            RuntimePolicy {
                policy_id: "pol_unauthorized_probe_kill".into(),
                name: "Unauthorized Exfil Probe & Canary Staging Auto-Kill".into(),
                description: "Instantly terminates any live Windows process whose command line matches `tracebox_live_exfil_probe` or `rclone` targeting `Tracebox-Canary`.".into(),
                enabled: true,
                action: "BLOCK_KILL".into(),
                match_spec: json!({
                    "cmdline_contains": ["tracebox_live_exfil_probe", "tracebox_live_exfil_probe.py"],
                    "canary_scoped_processes": ["rclone.exe", "rclone"],
                    "watched_paths": ["Tracebox-Canary"]
                }),
                created_from_prompt: Some("Built-in live OS unauthorized exfil probe & canary staging auto-kill".into()),
                windows_firewall_ps1: Some("# Block unauthorized rclone outbound staging via Windows Defender Firewall\nNew-NetFirewallRule -DisplayName \"Tracebox-Block-Rclone\" -Direction Outbound -Action Block -Program \"*\\rclone.exe\"".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-unauthorized-probe-kill\nspec:\n  kprobes:\n  - call: sys_execve\n    syscall: true\n    selectors:\n    - matchArgs:\n      - index: 0\n        operator: Substring\n        values:\n        - tracebox_live_exfil_probe\n        - rclone\n      matchActions:\n      - action: Sigkill\n".into()),
                sigma_yaml: Some("title: Unauthorized Exfiltration Probe or Canary Staging Tool\nstatus: production\nlevel: critical\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel_probe:\n    CommandLine|contains: 'tracebox_live_exfil_probe'\n  sel_rclone_canary:\n    Image|endswith: 'rclone.exe'\n    CommandLine|contains: 'Tracebox-Canary'\n  condition: sel_probe or sel_rclone_canary\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
        (
            20,
            RuntimePolicy {
                policy_id: "pol_lolbin_office_lineage".into(),
                name: "Office/Browser LOLBin Lineage & Unsigned Temp Guard".into(),
                description: "Raises CRITICAL/HIGH detection whenever Office or Browser processes spawn PowerShell/CMD/MSHTA/LOLBins, or when an UNSIGNED executable runs from Temp/Downloads/Public with external network sockets.".into(),
                enabled: true,
                action: "ALERT_CRITICAL".into(),
                match_spec: json!({
                    "lineage_guard": true,
                    "parent_processes": [
                        "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe",
                        "acrobat.exe", "acrord32.exe", "chrome.exe", "brave.exe",
                        "msedge.exe", "firefox.exe"
                    ],
                    "lolbin_children": [
                        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                        "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe",
                        "rclone.exe", "rundll32.exe", "regsvr32.exe"
                    ],
                    "unsigned_temp_external_socket": true,
                    "staging_paths": [
                        "\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\"
                    ]
                }),
                created_from_prompt: Some("Built-in Office/Browser LOLBin lineage & unsigned Temp binary guard".into()),
                windows_firewall_ps1: Some("# Enable Defender ASR rule blocking Office child processes\nAdd-MpPreference -AttackSurfaceReductionRules_Ids D4F940AB-401B-4EFC-AADC-AD5F3C50688A -AttackSurfaceReductionRules_Actions Enabled".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-lolbin-office-lineage-guard\nspec:\n  kprobes:\n  - call: sys_execve\n    syscall: true\n    selectors:\n    - matchBinaries:\n      - operator: In\n        values:\n        - /usr/bin/pwsh\n        - /bin/sh\n      matchActions:\n      - action: Post\n".into()),
                sigma_yaml: Some("title: Office or Browser Spawning LOLBin\nstatus: production\nlevel: critical\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel_parent:\n    ParentImage|endswith:\n      - '\\winword.exe'\n      - '\\excel.exe'\n      - '\\outlook.exe'\n      - '\\chrome.exe'\n      - '\\brave.exe'\n      - '\\msedge.exe'\n  sel_child:\n    Image|endswith:\n      - '\\powershell.exe'\n      - '\\cmd.exe'\n      - '\\mshta.exe'\n      - '\\wscript.exe'\n      - '\\certutil.exe'\n  condition: sel_parent and sel_child\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
        (
            25,
            RuntimePolicy {
                policy_id: "pol_disk_exfil_spike".into(),
                name: "Disk Exfiltration Throughput & Script Socket Guard".into(),
                description: "Detects abnormal bulk disk staging (>50 MB/s read throughput) and native Windows script interpreters opening external internet sockets.".into(),
                enabled: true,
                action: "WATCH".into(),
                match_spec: json!({
                    "max_disk_read_mbps": 50.0,
                    "script_external_socket": true
                }),
                created_from_prompt: Some("Built-in disk exfiltration throughput & script external socket guard".into()),
                windows_firewall_ps1: Some("# Restrict unexpected outbound network egress from Windows script hosts\nNew-NetFirewallRule -DisplayName \"Tracebox-Block-Mshta\" -Direction Outbound -Action Block -Program \"%SystemRoot%\\System32\\mshta.exe\"".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-disk-exfil-spike-watch\nspec:\n  kprobes:\n  - call: tcp_connect\n    syscall: false\n    selectors:\n    - matchActions:\n      - action: Post\n".into()),
                sigma_yaml: Some("title: Bulk Disk Read Staging or Script Interpreter External Socket\nstatus: production\nlevel: high\nlogsource:\n  product: windows\n  category: network_connection\ndetection:\n  selection:\n    Initiated: 'true'\n    Image|endswith:\n      - '\\powershell.exe'\n      - '\\cmd.exe'\n      - '\\wscript.exe'\n      - '\\mshta.exe'\n  condition: selection\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
        (
            30,
            RuntimePolicy {
                policy_id: "pol_dns_entropy".into(),
                name: "High-Entropy DNS Tunneling & DGA Detector".into(),
                description: "Flags live Windows DNS client cache entries with Shannon entropy >= 3.8 and longest label length >= 18 characters as potential DNS tunneling or DGA.".into(),
                enabled: true,
                action: "WATCH".into(),
                match_spec: json!({
                    "max_dns_entropy": 3.8,
                    "min_dns_label_len": 18
                }),
                created_from_prompt: Some("Built-in live Windows DNS cache Shannon entropy detector".into()),
                windows_firewall_ps1: Some("# Inspect & flush suspicious DNS client cache entries\nGet-DnsClientCache | Where-Object { $_.Entry.Length -ge 24 } | Select-Object Entry, Data, TimeToLive".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-dns-entropy-monitor\nspec:\n  kprobes:\n  - call: udp_sendmsg\n    syscall: false\n    selectors:\n    - matchActions:\n      - action: Post\n".into()),
                sigma_yaml: Some("title: High-Entropy Windows DNS Client Cache Entry (DGA / Tunneling)\nstatus: production\nlevel: high\nlogsource:\n  product: windows\n  category: dns_query\ndetection:\n  selection:\n    shannon_entropy|gte: 3.8\n    max_label_length|gte: 18\n  condition: selection\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
        (
            35,
            RuntimePolicy {
                policy_id: "pol_exposed_ports".into(),
                name: "Exposed Sensitive Listener Hardening Guard".into(),
                description: "Flags live local listeners bound to 0.0.0.0 or :: on high-risk administrative ports (RDP 3389, SMB 445, RPC 135, WinRM 5985, VMConnect 2179) with Windows Firewall hardening commands.".into(),
                enabled: true,
                action: "HARDEN".into(),
                match_spec: json!({
                    "exposed_ports": [3389, 445, 135, 5985, 2179],
                    "exposure": ["ALL_INTERFACES"]
                }),
                created_from_prompt: Some("Built-in exposed RDP/SMB/RPC/WinRM/VMConnect listener audit".into()),
                windows_firewall_ps1: Some("# Restrict inbound RDP (3389), SMB (445), RPC (135), WinRM (5985) on Public profiles\nNew-NetFirewallRule -DisplayName \"Tracebox-Harden-RDP-SMB\" -Direction Inbound -Protocol TCP -LocalPort 3389,445,135,5985,2179 -Profile Public -Action Block".into()),
                tetragon_yaml: Some("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: tracebox-sensitive-port-bind-audit\nspec:\n  kprobes:\n  - call: inet_bind\n    syscall: false\n    selectors:\n    - matchActions:\n      - action: Post\n".into()),
                sigma_yaml: Some("title: High-Risk Administrative Port Exposed on All Interfaces\nstatus: production\nlevel: high\nlogsource:\n  product: windows\n  service: netstat\ndetection:\n  selection:\n    LocalAddress:\n      - '0.0.0.0'\n      - '::'\n    LocalPort:\n      - 3389\n      - 445\n      - 135\n      - 5985\n      - 2179\n  condition: selection\n".into()),
                created_at: now.to_string(),
                hits: 0,
            },
        ),
    ]
}

// ============================================================================
// OffHostAlertDispatcher (Discord / ntfy.sh / Telegram / Generic Webhook)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAlertingConfig {
    #[serde(default)]
    webhook_url: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_true_val")]
    notify_on_critical: bool,
    #[serde(default = "default_true_val")]
    deadman_enabled: bool,
    #[serde(default = "default_min_severity")]
    min_severity: String,
    #[serde(default)]
    last_sent_ts: Option<String>,
    #[serde(default)]
    sent_count: u64,
    #[serde(default)]
    last_error: Option<String>,
}

fn default_true_val() -> bool {
    true
}

fn default_min_severity() -> String {
    "CRITICAL".to_string()
}

impl Default for PersistedAlertingConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            enabled: false,
            notify_on_critical: true,
            deadman_enabled: true,
            min_severity: default_min_severity(),
            last_sent_ts: None,
            sent_count: 0,
            last_error: None,
        }
    }
}

struct AlertingInner {
    cfg: PersistedAlertingConfig,
    dedupe: HashMap<(String, String, String), Instant>,
}

pub struct OffHostAlertDispatcher {
    config_path: PathBuf,
    http: reqwest::Client,
    hostname: String,
    inner: Mutex<AlertingInner>,
}

fn severity_rank(sev: &str) -> Option<u8> {
    match sev.trim().to_ascii_uppercase().as_str() {
        "INFO" => Some(0),
        "LOW" => Some(1),
        "MEDIUM" | "WARNING" => Some(2),
        "HIGH" => Some(3),
        "CRITICAL" => Some(4),
        _ => None,
    }
}

fn validate_webhook_url(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "webhook_url must be a valid http:// or https:// URL".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "Unsupported webhook_url scheme '{scheme}://' — only http:// and https:// are permitted"
        ));
    }
    if parsed.host_str().map(str::is_empty).unwrap_or(true) {
        return Err("webhook_url must include a valid hostname".to_string());
    }
    Ok(parsed)
}

fn detect_alert_provider(webhook_url: &str) -> String {
    let trimmed = webhook_url.trim();
    if trimmed.is_empty() {
        return "none".to_string();
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return "webhook".to_string();
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();

    if (host == "discord.com"
        || host.ends_with(".discord.com")
        || host == "discordapp.com"
        || host.ends_with(".discordapp.com"))
        && path.contains("/api/webhooks/")
    {
        return "discord".to_string();
    }
    if host == "ntfy.sh" || host.ends_with(".ntfy.sh") || host.starts_with("ntfy.") {
        return "ntfy".to_string();
    }
    if host == "api.telegram.org" && path.contains("/bot") {
        return "telegram".to_string();
    }
    "webhook".to_string()
}

fn mask_webhook_url(webhook_url: &str) -> String {
    let trimmed = webhook_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(mut parsed) = reqwest::Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().to_string();
    let path_l = path.to_ascii_lowercase();

    if host.contains("discord") && path_l.contains("/api/webhooks/") {
        let mut parts: Vec<String> = path.split('/').map(str::to_string).collect();
        if parts.len() >= 5 {
            if let Some(last) = parts.last_mut() {
                if last.len() > 8 {
                    *last = format!("{}...{}", &last[..4], &last[last.len() - 4..]);
                }
            }
            parsed.set_path(&parts.join("/"));
            return parsed.to_string();
        }
    }

    if host == "api.telegram.org" && path_l.contains("/bot") {
        let mut parts: Vec<String> = path.split('/').map(str::to_string).collect();
        for seg in &mut parts {
            if seg.to_ascii_lowercase().starts_with("bot") && seg.len() > 11 {
                *seg = format!("{}...{}", &seg[..7], &seg[seg.len() - 4..]);
            }
        }
        parsed.set_path(&parts.join("/"));
        return parsed.to_string();
    }

    trimmed.to_string()
}

impl OffHostAlertDispatcher {
    pub fn new(config_path: PathBuf, http: reqwest::Client) -> Self {
        let cfg = load_alerting_config(&config_path);
        let hostname = std::env::var("COMPUTERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(sysinfo::System::host_name)
            .unwrap_or_else(|| "LOCALHOST".to_string());

        Self {
            config_path,
            http,
            hostname,
            inner: Mutex::new(AlertingInner {
                cfg,
                dedupe: HashMap::new(),
            }),
        }
    }

    pub fn get_config(&self) -> AlertingConfig {
        let cfg = self
            .inner
            .lock()
            .map(|g| g.cfg.clone())
            .unwrap_or_default();
        to_public_alerting_config(&cfg)
    }

    pub fn update_config(&self, upd: AlertingConfigUpdate) -> Result<AlertingConfig, String> {
        let clean_url = upd.webhook_url.trim().to_string();
        if !clean_url.is_empty() {
            validate_webhook_url(&clean_url)?;
        }

        let next_min_sev = if let Some(ref s) = upd.min_severity {
            let u = s.trim().to_ascii_uppercase();
            if severity_rank(&u).is_none() {
                return Err(format!("Unsupported min_severity: '{s}'"));
            }
            Some(u)
        } else {
            None
        };

        let snapshot = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "Alerting mutex poisoned".to_string())?;
            guard.cfg.webhook_url = clean_url;
            guard.cfg.enabled = upd.enabled;
            guard.cfg.notify_on_critical = upd.notify_on_critical;
            guard.cfg.deadman_enabled = upd.deadman_enabled;
            if let Some(sev) = next_min_sev {
                guard.cfg.min_severity = sev;
            }
            save_alerting_config(&self.config_path, &guard.cfg)?;
            guard.cfg.clone()
        };

        Ok(to_public_alerting_config(&snapshot))
    }

    pub async fn send_test(&self) -> AlertTestResult {
        let webhook_url = self
            .inner
            .lock()
            .map(|g| g.cfg.webhook_url.trim().to_string())
            .unwrap_or_default();

        if webhook_url.is_empty() {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "not_configured".to_string(),
                channel: Some("none".to_string()),
                status_code: None,
                message: "No webhook_url configured".to_string(),
                error: Some("No webhook_url configured".to_string()),
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        let provider = detect_alert_provider(&webhook_url);
        let title = format!("tracebox v1.0 Test Alert ({})", self.hostname);
        let detail = format!(
            "Off-host alerting channel verified for {}. Critical kernel Sysmon, SACL 4663 Canary, YARA-X, and MalwareBazaar detections will route here.",
            self.hostname
        );
        let meta = json!({
            "host": self.hostname,
            "test": true,
            "provider": provider,
        });

        self.dispatch_now(&title, "INFO", &detail, &meta, &webhook_url, HTTP_TIMEOUT_SECS)
            .await
    }

    pub async fn send_alert(
        &self,
        title: &str,
        severity: &str,
        detail: &str,
        meta: Value,
    ) -> AlertTestResult {
        let sev = severity.trim().to_ascii_uppercase();
        let sev = if sev.is_empty() {
            "INFO".to_string()
        } else {
            sev
        };

        let (enabled, webhook_url, notify_on_critical, min_sev) = {
            let Ok(guard) = self.inner.lock() else {
                return AlertTestResult {
                    ok: false,
                    sent: false,
                    status: "error".to_string(),
                    channel: None,
                    status_code: None,
                    message: "Alerting lock unavailable".to_string(),
                    error: Some("Alerting mutex poisoned".to_string()),
                    timestamp: utc_now_iso(),
                    audit_hash: None,
                };
            };
            (
                guard.cfg.enabled,
                guard.cfg.webhook_url.trim().to_string(),
                guard.cfg.notify_on_critical,
                guard.cfg.min_severity.to_ascii_uppercase(),
            )
        };

        let provider = detect_alert_provider(&webhook_url);

        if !enabled {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "alerting_disabled".to_string(),
                channel: Some(provider),
                status_code: None,
                message: "Off-host alerting is disabled".to_string(),
                error: None,
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        if webhook_url.is_empty() {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "no_webhook_url".to_string(),
                channel: Some("none".to_string()),
                status_code: None,
                message: "No webhook_url configured".to_string(),
                error: None,
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        if sev == "CRITICAL" && !notify_on_critical {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "critical_notifications_disabled".to_string(),
                channel: Some(provider),
                status_code: None,
                message: "Critical alert notifications are disabled".to_string(),
                error: None,
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        let sev_rank = severity_rank(&sev).unwrap_or(0);
        let min_rank = severity_rank(&min_sev).unwrap_or(4);
        if sev_rank < min_rank {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "below_min_severity".to_string(),
                channel: Some(provider),
                status_code: None,
                message: format!("Severity {sev} is below min_severity {min_sev}"),
                error: None,
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        if self.check_and_record_dedupe(&sev, title, detail) {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "duplicate_within_30s".to_string(),
                channel: Some(provider),
                status_code: None,
                message: "Alert suppressed by 30-second deduplication window".to_string(),
                error: None,
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        self.dispatch_now(title, &sev, detail, &meta, &webhook_url, HTTP_TIMEOUT_SECS)
            .await
    }

    pub async fn send_deadman(&self, state: &str) {
        let norm_state = state.trim().to_ascii_uppercase();
        if norm_state != "STARTED" && norm_state != "STOPPED" {
            return;
        }

        let (enabled, deadman_enabled, webhook_url) = {
            let Ok(guard) = self.inner.lock() else {
                return;
            };
            (
                guard.cfg.enabled,
                guard.cfg.deadman_enabled,
                guard.cfg.webhook_url.trim().to_string(),
            )
        };

        if !enabled || !deadman_enabled || webhook_url.is_empty() {
            return;
        }

        let pid = std::process::id();
        let (title, severity, detail, timeout_secs) = if norm_state == "STARTED" {
            (
                format!("Dead-Man's Switch: tracebox STARTED on {}", self.hostname),
                "INFO",
                format!(
                    "tracebox v1.0 pure-Rust EDR control plane started cleanly on {} (PID {}). Kernel telemetry, YARA-X, Sigma, and canary watchdogs armed.",
                    self.hostname, pid
                ),
                4,
            )
        } else {
            (
                format!("Dead-Man's Switch: tracebox STOPPED on {}", self.hostname),
                "HIGH",
                format!(
                    "tracebox v1.0 control plane shut down on {} (PID {}). Verify this stop was planned — unexpected stops may indicate defense tampering.",
                    self.hostname, pid
                ),
                3,
            )
        };

        let meta = json!({
            "signal": norm_state,
            "host": self.hostname,
            "pid": pid,
        });

        let _ = self
            .dispatch_now(&title, severity, &detail, &meta, &webhook_url, timeout_secs)
            .await;
    }

    fn check_and_record_dedupe(&self, severity: &str, title: &str, detail: &str) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        let now = Instant::now();
        let window = Duration::from_secs(DEDUPE_WINDOW_SECS);
        guard
            .dedupe
            .retain(|_, ts| now.saturating_duration_since(*ts) < window);

        let prefix: String = detail.trim().chars().take(160).collect();
        let key = (
            severity.to_ascii_uppercase(),
            title.trim().to_string(),
            prefix,
        );
        if let Some(prev) = guard.dedupe.get(&key) {
            if now.saturating_duration_since(*prev) < window {
                return true;
            }
        }
        guard.dedupe.insert(key, now);
        false
    }

    async fn dispatch_now(
        &self,
        title: &str,
        severity: &str,
        detail: &str,
        meta: &Value,
        webhook_url: &str,
        timeout_secs: u64,
    ) -> AlertTestResult {
        if let Err(err) = validate_webhook_url(webhook_url) {
            return AlertTestResult {
                ok: false,
                sent: false,
                status: "invalid_url".to_string(),
                channel: Some("none".to_string()),
                status_code: None,
                message: err.clone(),
                error: Some(err),
                timestamp: utc_now_iso(),
                audit_hash: None,
            };
        }

        let provider = detect_alert_provider(webhook_url);
        let ts_iso = utc_now_iso();
        let sev = severity.trim().to_ascii_uppercase();

        let meta_pairs = extract_meta_pairs(meta);

        let req_builder = match provider.as_str() {
            "discord" => {
                let color: u32 = match sev.as_str() {
                    "CRITICAL" => 0xD95353,
                    "HIGH" | "WARNING" => 0xC9963A,
                    "LOW" | "INFO" => 0x4A9670,
                    _ => 0x8C94A3,
                };
                let fields: Vec<Value> = meta_pairs
                    .iter()
                    .take(8)
                    .map(|(k, v)| {
                        json!({
                            "name": truncate_chars(k, 100),
                            "value": truncate_chars(v, 300),
                            "inline": true,
                        })
                    })
                    .collect();
                let mut embed = json!({
                    "title": truncate_chars(&format!("[{sev}] {title}"), 250),
                    "description": truncate_chars(detail, 1900),
                    "color": color,
                    "timestamp": ts_iso,
                    "footer": { "text": format!("Host: {} | tracebox v1.0", self.hostname) },
                });
                if !fields.is_empty() {
                    if let Some(obj) = embed.as_object_mut() {
                        obj.insert("fields".to_string(), Value::Array(fields));
                    }
                }
                let body = json!({
                    "username": "tracebox v1.0",
                    "embeds": [embed],
                });
                self.http
                    .post(webhook_url)
                    .timeout(Duration::from_secs(timeout_secs))
                    .header("User-Agent", "Tracebox/5.0")
                    .json(&body)
            }
            "ntfy" => {
                let mut lines = vec![
                    format!("Host: {}", self.hostname),
                    format!("Severity: {sev}"),
                    format!("Time: {ts_iso}"),
                    String::new(),
                    if detail.is_empty() {
                        title.to_string()
                    } else {
                        detail.to_string()
                    },
                ];
                if !meta_pairs.is_empty() {
                    lines.push(String::new());
                    for (k, v) in meta_pairs.iter().take(8) {
                        lines.push(format!("{k}: {v}"));
                    }
                }
                let raw_title = format!("[TRACEBOX {sev}] {title}");
                let ascii_title: String = raw_title
                    .chars()
                    .filter(|c| c.is_ascii() && !c.is_ascii_control())
                    .take(200)
                    .collect();
                let safe_title = if ascii_title.trim().is_empty() {
                    format!("[TRACEBOX {sev}] Alert")
                } else {
                    ascii_title
                };
                let priority = match sev.as_str() {
                    "CRITICAL" => "urgent",
                    "HIGH" => "high",
                    "LOW" => "low",
                    _ => "default",
                };
                let tags = match sev.as_str() {
                    "CRITICAL" => "rotating_light,shield",
                    "HIGH" => "warning,shield",
                    "WARNING" => "warning",
                    "LOW" => "white_check_mark",
                    _ => "shield",
                };
                self.http
                    .post(webhook_url)
                    .timeout(Duration::from_secs(timeout_secs))
                    .header("Content-Type", "text/plain; charset=utf-8")
                    .header("Title", safe_title)
                    .header("Priority", priority)
                    .header("Tags", tags)
                    .header("User-Agent", "Tracebox/5.0")
                    .body(lines.join("\n"))
            }
            "telegram" => {
                let mut target = webhook_url.to_string();
                let mut chat_id: Option<String> = None;
                if let Ok(mut parsed) = reqwest::Url::parse(webhook_url) {
                    let mut kept: Vec<(String, String)> = Vec::new();
                    for (k, v) in parsed.query_pairs() {
                        if k == "chat_id" && chat_id.is_none() {
                            chat_id = Some(v.into_owned());
                        } else {
                            kept.push((k.into_owned(), v.into_owned()));
                        }
                    }
                    if kept.is_empty() {
                        parsed.set_query(None);
                    } else {
                        parsed
                            .query_pairs_mut()
                            .clear()
                            .extend_pairs(kept.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                    }
                    target = parsed.to_string();
                }

                let mut lines = vec![
                    format!("[TRACEBOX {sev}] {title}"),
                    format!("Host: {} | {ts_iso}", self.hostname),
                    String::new(),
                    detail.to_string(),
                ];
                for (k, v) in meta_pairs.iter().take(8) {
                    lines.push(format!("- {k}: {v}"));
                }
                let mut body = json!({
                    "text": truncate_chars(&lines.join("\n"), 3900),
                    "disable_web_page_preview": true,
                });
                if let Some(cid) = chat_id {
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("chat_id".to_string(), Value::String(cid));
                    }
                }
                self.http
                    .post(&target)
                    .timeout(Duration::from_secs(timeout_secs))
                    .header("User-Agent", "Tracebox/5.0")
                    .json(&body)
            }
            _ => {
                let body = json!({
                    "source": "tracebox-v5.0",
                    "host": self.hostname,
                    "timestamp": ts_iso,
                    "severity": sev,
                    "title": title,
                    "detail": detail,
                    "meta": meta,
                });
                self.http
                    .post(webhook_url)
                    .timeout(Duration::from_secs(timeout_secs))
                    .header("User-Agent", "Tracebox/5.0")
                    .json(&body)
            }
        };

        match req_builder.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let ok = resp.status().is_success();
                let sent_ts = utc_now_iso();

                if let Ok(mut guard) = self.inner.lock() {
                    if ok {
                        guard.cfg.last_sent_ts = Some(sent_ts.clone());
                        guard.cfg.sent_count = guard.cfg.sent_count.saturating_add(1);
                        guard.cfg.last_error = None;
                    } else {
                        guard.cfg.last_error = Some(format!("HTTP {code}"));
                    }
                    let _ = save_alerting_config(&self.config_path, &guard.cfg);
                }

                AlertTestResult {
                    ok,
                    sent: ok,
                    status: if ok {
                        "sent".to_string()
                    } else {
                        format!("http_{code}")
                    },
                    channel: Some(provider.clone()),
                    status_code: Some(code),
                    message: if ok {
                        format!("Alert delivered via {provider} (HTTP {code})")
                    } else {
                        format!("Alert webhook returned HTTP {code}")
                    },
                    error: if ok {
                        None
                    } else {
                        Some(format!("HTTP {code}"))
                    },
                    timestamp: sent_ts,
                    audit_hash: None,
                }
            }
            Err(err) => {
                let err_msg = err.to_string();
                if let Ok(mut guard) = self.inner.lock() {
                    guard.cfg.last_error = Some(err_msg.clone());
                    let _ = save_alerting_config(&self.config_path, &guard.cfg);
                }
                AlertTestResult {
                    ok: false,
                    sent: false,
                    status: "delivery_failed".to_string(),
                    channel: Some(provider),
                    status_code: None,
                    message: format!("Alert delivery failed: {err_msg}"),
                    error: Some(err_msg),
                    timestamp: utc_now_iso(),
                    audit_hash: None,
                }
            }
        }
    }
}

fn to_public_alerting_config(cfg: &PersistedAlertingConfig) -> AlertingConfig {
    let provider = detect_alert_provider(&cfg.webhook_url);
    let masked = mask_webhook_url(&cfg.webhook_url);
    let configured = !cfg.webhook_url.trim().is_empty() && cfg.enabled;
    AlertingConfig {
        webhook_url: cfg.webhook_url.clone(),
        webhook_url_masked: masked,
        configured,
        channel: provider.clone(),
        provider,
        enabled: cfg.enabled,
        notify_on_critical: cfg.notify_on_critical,
        deadman_enabled: cfg.deadman_enabled,
        min_severity: cfg.min_severity.clone(),
        last_sent_ts: cfg.last_sent_ts.clone(),
        sent_count: cfg.sent_count,
        last_error: cfg.last_error.clone(),
        audit_hash: None,
    }
}

fn load_alerting_config(path: &Path) -> PersistedAlertingConfig {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return PersistedAlertingConfig::default();
    };
    let clean = raw.trim_start_matches('\u{feff}').trim();
    if clean.is_empty() {
        return PersistedAlertingConfig::default();
    }
    let mut cfg: PersistedAlertingConfig =
        serde_json::from_str(clean).unwrap_or_default();
    cfg.webhook_url = cfg.webhook_url.trim().to_string();
    let sev = cfg.min_severity.trim().to_ascii_uppercase();
    cfg.min_severity = if severity_rank(&sev).is_some() {
        sev
    } else {
        "CRITICAL".to_string()
    };
    cfg
}

fn save_alerting_config(path: &Path, cfg: &PersistedAlertingConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create alerting config dir: {e}"))?;
        }
    }
    let payload = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize alerting config: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, &payload).is_ok() {
        if std::fs::rename(&tmp, path).is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(&tmp);
    }
    std::fs::write(path, payload)
        .map_err(|e| format!("Failed to write alerting config '{}': {e}", path.display()))
}

fn extract_meta_pairs(meta: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(obj) = meta.as_object() {
        for (k, v) in obj {
            let val_str = match v {
                Value::Null => continue,
                Value::String(s) => s.trim().to_string(),
                other => other.to_string(),
            };
            if !val_str.is_empty() {
                out.push((k.clone(), val_str));
            }
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(prefix: &str, ext: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tracebox_store_test_{prefix}_{}.{ext}",
            Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn sqlite_store_seeds_policies_and_supports_crud() {
        let db_path = temp_path("crud", "db");
        let store = LiveStore::open(&db_path).expect("open store");

        let policies = store.list_policies();
        assert_eq!(policies.len(), 6);
        let ids: Vec<&str> = policies.iter().map(|p| p.policy_id.as_str()).collect();
        for expected in [
            "pol_canary_auto_alert",
            "pol_lolbin_office_lineage",
            "pol_dns_entropy",
            "pol_exposed_ports",
            "pol_disk_exfil_spike",
            "pol_unauthorized_probe_kill",
        ] {
            assert!(ids.contains(&expected), "missing seeded policy {expected}");
        }

        let toggled = store
            .toggle_policy("pol_dns_entropy")
            .expect("toggle policy");
        assert!(!toggled.enabled);
        let toggled_back = store
            .toggle_policy("pol_dns_entropy")
            .expect("toggle policy back");
        assert!(toggled_back.enabled);

        store.increment_policy_hit("pol_canary_auto_alert");
        store.increment_policy_hit("pol_canary_auto_alert");
        let after = store.list_policies();
        let canary_pol = after
            .iter()
            .find(|p| p.policy_id == "pol_canary_auto_alert")
            .expect("canary policy");
        assert_eq!(canary_pol.hits, 2);

        let custom = RuntimePolicy {
            policy_id: "pol_custom_test".into(),
            name: "Custom Test Policy".into(),
            description: "Blocks curl to test host".into(),
            enabled: true,
            action: "WATCH".into(),
            match_spec: json!({"process_names": ["curl.exe"]}),
            created_from_prompt: Some("Watch curl.exe".into()),
            windows_firewall_ps1: None,
            tetragon_yaml: None,
            sigma_yaml: None,
            created_at: utc_now_iso(),
            hits: 0,
        };
        store.upsert_policy(&custom).expect("upsert custom policy");
        assert_eq!(store.list_policies().len(), 7);

        let intel = BinaryIntelRecord {
            exe_path: r"C:\Windows\System32\notepad.exe".into(),
            sha256: "a".repeat(64),
            signature_status: "VALID_SIGNED".into(),
            signer: "Microsoft Windows".into(),
            malwarebazaar_status: "CLEAN".into(),
            malwarebazaar_family: None,
            mtime_secs: 1_700_000_000,
            size_bytes: 204_800,
        };
        store.put_binary_intel(&intel);
        let cached = store
            .get_binary_intel(r"c:\windows\system32\notepad.exe", 1_700_000_000, 204_800)
            .expect("binary intel cache hit");
        assert_eq!(cached.signer, "Microsoft Windows");
        assert_eq!(cached.sha256, "a".repeat(64));

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn detections_dedupe_and_filtering_work() {
        let db_path = temp_path("dedupe", "db");
        let store = LiveStore::open(&db_path).expect("open store");

        let det1 = LiveDetection {
            category: "process_lineage".into(),
            severity: "HIGH".into(),
            title: "Office spawned PowerShell".into(),
            summary: "WINWORD.EXE -> powershell.exe".into(),
            source: "live_rules".into(),
            risk_score: 92.0,
            action: "ALERT_CRITICAL".into(),
            dedupe_key: "lineage:1234:powershell".into(),
            mitre_techniques: vec!["T1059.001".into()],
            ..Default::default()
        };
        let (stored1, is_new1) = store.record_detection(det1.clone());
        assert!(is_new1);
        assert_eq!(stored1.hit_count, 1);

        let (stored2, is_new2) = store.record_detection(det1);
        assert!(!is_new2);
        assert_eq!(stored2.hit_count, 2);
        assert_eq!(store.count_detections(), 1);

        let det_crit = LiveDetection {
            category: "canary_trip".into(),
            severity: "CRITICAL".into(),
            title: "Canary file touched".into(),
            summary: "Modified decoy CSV".into(),
            source: "canary_watcher".into(),
            risk_score: 100.0,
            action: "BLOCK_KILL".into(),
            dedupe_key: "canary:csv".into(),
            ..Default::default()
        };
        let (_, is_new3) = store.record_detection(det_crit);
        assert!(is_new3);
        assert_eq!(store.count_detections(), 2);

        let only_crit = store.list_detections(50, None, Some("CRITICAL"));
        assert_eq!(only_crit.len(), 1);
        assert_eq!(only_crit[0].category, "canary_trip");

        let only_lineage = store.list_detections(50, Some("process_lineage"), None);
        assert_eq!(only_lineage.len(), 1);

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn audit_chain_verifies_and_detects_tampering() {
        let db_path = temp_path("audit", "db");
        let store = LiveStore::open(&db_path).expect("open store");

        let e1 = store.append_audit(
            "process_kill",
            "tracebox.enforcer",
            "pid:4242",
            "Killed exfil probe",
            json!({"pid": 4242, "reason": "canary_trip"}),
        );
        let e2 = store.append_audit(
            "firewall_block",
            "tracebox.operator",
            "198.51.100.25",
            "Blocked C2 IP",
            json!({"ip": "198.51.100.25"}),
        );
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(store.count_enforced_actions(), 2);

        let verify_ok = store.verify_audit_chain();
        assert!(verify_ok.valid);
        assert_eq!(verify_ok.count, 2);
        assert_eq!(verify_ok.head_hash, e2.entry_hash);
        assert!(verify_ok.broken_at_seq.is_none());

        let entries = store.list_audit_entries(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].seq, 2);

        // Tamper directly with row 1 in SQLite and confirm verification catches it.
        {
            let conn = store.conn.lock().expect("lock conn");
            conn.execute(
                "UPDATE audit_entries SET summary = 'TAMPERED SUMMARY' WHERE seq = 1",
                [],
            )
            .expect("tamper row");
        }
        let verify_bad = store.verify_audit_chain();
        assert!(!verify_bad.valid);
        assert_eq!(verify_bad.broken_at_seq, Some(1));
        assert!(verify_bad.error.is_some());

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn alerting_url_validation_and_provider_detection() {
        let cfg_path = temp_path("alerting", "json");
        let dispatcher = OffHostAlertDispatcher::new(cfg_path.clone(), reqwest::Client::new());

        // Reject unsafe/non-HTTP schemes
        for bad_url in [
            "file:///C:/Windows/System32/cmd.exe",
            "ftp://example.com/hook",
            "javascript:alert(1)",
            "not-a-url",
        ] {
            let res = dispatcher.update_config(AlertingConfigUpdate {
                webhook_url: bad_url.into(),
                enabled: true,
                notify_on_critical: true,
                deadman_enabled: true,
                min_severity: Some("CRITICAL".into()),
            });
            assert!(res.is_err(), "should reject scheme: {bad_url}");
        }

        // Discord provider + token masking
        let discord_url = "https://discord.com/api/webhooks/1234567890/SuperSecretTokenValue9876";
        let cfg = dispatcher
            .update_config(AlertingConfigUpdate {
                webhook_url: discord_url.into(),
                enabled: true,
                notify_on_critical: true,
                deadman_enabled: true,
                min_severity: Some("HIGH".into()),
            })
            .expect("accept discord webhook");
        assert_eq!(cfg.provider, "discord");
        assert_eq!(cfg.channel, "discord");
        assert!(cfg.configured);
        assert!(cfg.webhook_url_masked.contains("Supe...9876"));
        assert!(!cfg.webhook_url_masked.contains("SuperSecretTokenValue9876"));

        assert_eq!(
            detect_alert_provider("https://ntfy.sh/tracebox-alerts-room"),
            "ntfy"
        );
        assert_eq!(
            detect_alert_provider(
                "https://api.telegram.org/bot123456789:ABCDEFabcdef123456/sendMessage?chat_id=999"
            ),
            "telegram"
        );
        assert_eq!(
            detect_alert_provider("https://hooks.example.com/tracebox"),
            "webhook"
        );

        // Reload from disk verifies persistence
        let reloaded = OffHostAlertDispatcher::new(cfg_path.clone(), reqwest::Client::new());
        assert_eq!(reloaded.get_config().provider, "discord");
        assert_eq!(reloaded.get_config().min_severity, "HIGH");

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[tokio::test]
    async fn alerting_respects_enabled_severity_and_30s_dedupe() {
        let cfg_path = temp_path("alert_gating", "json");
        let dispatcher = OffHostAlertDispatcher::new(cfg_path.clone(), reqwest::Client::new());

        // Disabled by default
        let r_dis = dispatcher
            .send_alert("Test", "CRITICAL", "Detail", json!({}))
            .await;
        assert!(!r_dis.sent);
        assert_eq!(r_dis.status, "alerting_disabled");

        // Enable with min_severity = HIGH, notify_on_critical = false
        dispatcher
            .update_config(AlertingConfigUpdate {
                webhook_url: "https://ntfy.sh/tracebox-unit-test-noop".into(),
                enabled: true,
                notify_on_critical: false,
                deadman_enabled: false,
                min_severity: Some("HIGH".into()),
            })
            .expect("update config");

        let r_low = dispatcher
            .send_alert("Low alert", "LOW", "Info", json!({}))
            .await;
        assert_eq!(r_low.status, "below_min_severity");

        let r_crit = dispatcher
            .send_alert("Crit alert", "CRITICAL", "Blocked", json!({}))
            .await;
        assert_eq!(r_crit.status, "critical_notifications_disabled");

        // Dedupe check directly via helper (avoids making external network requests in unit tests)
        assert!(!dispatcher.check_and_record_dedupe("HIGH", "Canary", "Touched csv"));
        assert!(dispatcher.check_and_record_dedupe("HIGH", "Canary", "Touched csv"));

        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn telemetry_archive_inserts_dedupes_and_prunes_retention() {
        let db_path = temp_path("telemetry_archive", "db");
        let store = LiveStore::open(&db_path).expect("open store");
        let now_ep = chrono::Utc::now().timestamp();
        let events = vec![
            TelemetryArchiveEvent {
                ts: utc_now_iso(),
                ts_epoch: now_ep - 30,
                source_type: "process".to_string(),
                process_name: "svchost.exe".to_string(),
                image: r"C:\Windows\System32\svchost.exe".to_string(),
                command_line: "svchost.exe -k netsvcs".to_string(),
                dedupe_hash: "h_fresh_1".to_string(),
                ..Default::default()
            },
            // Duplicate dedupe_hash should be ignored
            TelemetryArchiveEvent {
                ts: utc_now_iso(),
                ts_epoch: now_ep - 20,
                source_type: "process".to_string(),
                process_name: "svchost.exe".to_string(),
                image: r"C:\Windows\System32\svchost.exe".to_string(),
                command_line: "svchost.exe -k netsvcs".to_string(),
                dedupe_hash: "h_fresh_1".to_string(),
                ..Default::default()
            },
            // Expired (> 48h old with 24h retention) should be pruned
            TelemetryArchiveEvent {
                ts: "2020-01-01T00:00:00Z".to_string(),
                ts_epoch: now_ep - (48 * 3600),
                source_type: "process".to_string(),
                process_name: "old.exe".to_string(),
                image: r"C:\Windows\System32\old.exe".to_string(),
                dedupe_hash: "h_expired_1".to_string(),
                ..Default::default()
            },
        ];

        let inserted = store.archive_telemetry_events(&events, 24);
        assert_eq!(inserted, 2);
        assert_eq!(store.count_telemetry_events(), 1);
        let queried = store.query_telemetry_events(24, 100);
        assert_eq!(queried.len(), 1);
        assert_eq!(queried[0].process_name, "svchost.exe");

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }
}
