//! tracebox v1.0 AI SOC Forensic Dossier Synthesizer & Natural-Language Policy Compiler.
//!
//! - `generate_forensic_dossier(...)`: Synthesizes evidence-grounded CISO forensic dossiers for
//!   live Windows processes, external IPs/ASNs/RITA/JA4 endpoints, LAN devices, Windows Event
//!   Logs, and v2/v5 detections (Canary Vault trips, Memory RWX/Reflective PE injection,
//!   YARA-X file/RAM hits, Causal Provenance tainted chains, Sigma hits, ASEP drift, DNS
//!   entropy, exposed ports) — including MITRE ATT&CK mappings, Australian OAIC Notifiable Data
//!   Breaches (NDB) & APRA CPS 234 assessment, sanitized Windows Firewall PowerShell, Sysmon 4.90
//!   XML, Cilium Tetragon eBPF YAML, Sigma YAML, and Home-to-Enterprise Translation Matrix.
//!   Optionally enhances via `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` (12s timeout, automatic
//!   deterministic fallback).
//! - `compile_natural_policy(...)`: Compiles plain-English security directives into an armed
//!   `RuntimePolicy` plus Windows Firewall PS1, Cilium Tetragon eBPF YAML, and Sigma YAML.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::Utc;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::engine::ml_classifier::{classify_cmdline_stateless, InlineMlEngine};
use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::types::{
    utc_now_iso, EnterpriseTranslationRow, LocalLlmBridgeStatus, MitreMapping, OaicAssessment,
    PolicyCompileResult, RealDossier, RuntimePolicy,
};

const STATUTORY_WINDOW: &str = "30 days assessment / asap notification (APRA CPS 234: <=72h)";
const CANARY_VAULT_PATH: &str = r"%USERPROFILE%\Documents\Tracebox-Canary";
const LLM_TIMEOUT_SECS: u64 = 12;
const DEFAULT_CLAUDE_MODEL: &str = "claude-sonnet-4-20250514";
const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";

const STANDARD_WEB_PORTS: &[u16] = &[80, 443, 53, 123, 853];

const SCRIPT_INTERPRETER_BINS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
    "python3.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rclone.exe",
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

const HIGH_HARM_PII_FIELDS: &[&str] = &[
    "tfn",
    "tax_file_number",
    "passport_no",
    "passport",
    "bank_bsb",
    "bsb",
    "hin",
    "bank_account",
    "dob",
    "medicare",
    "drivers_license",
    "api_key",
    "credentials",
];

// ============================================================================
// Reference Catalogs (MITRE ATT&CK, Ports, Home->Enterprise Translation)
// ============================================================================

fn mitre_catalog(tid: &str) -> (&'static str, &'static str) {
    match tid {
        "T1078" => ("Valid Accounts", "Initial Access / Defense Evasion"),
        "T1078.004" => ("Valid Accounts: Cloud Accounts", "Initial Access / Persistence"),
        "T1005" => ("Data from Local System", "Collection"),
        "T1039" => ("Data from Network Shared Drive", "Collection"),
        "T1213" => ("Data from Information Repositories", "Collection"),
        "T1530" => ("Data from Cloud Storage", "Collection"),
        "T1074.001" => ("Data Staged: Local Data Staging", "Collection"),
        "T1059" => ("Command and Scripting Interpreter", "Execution"),
        "T1059.001" => ("Command and Scripting Interpreter: PowerShell", "Execution"),
        "T1059.003" => ("Command and Scripting Interpreter: Windows Command Shell", "Execution"),
        "T1059.005" => ("Command and Scripting Interpreter: Visual Basic", "Execution"),
        "T1059.006" => ("Command and Scripting Interpreter: Python", "Execution"),
        "T1059.007" => ("Command and Scripting Interpreter: JavaScript", "Execution"),
        "T1027" => ("Obfuscated Files or Information", "Defense Evasion"),
        "T1055" => ("Process Injection", "Defense Evasion / Privilege Escalation"),
        "T1055.001" => ("Process Injection: Dynamic-link Library Injection", "Defense Evasion"),
        "T1620" => ("Reflective Code Loading", "Defense Evasion"),
        "T1003.001" => ("OS Credential Dumping: LSASS Memory", "Credential Access"),
        "T1083" => ("File and Directory Discovery", "Discovery"),
        "T1087" => ("Account Discovery", "Discovery"),
        "T1018" => ("Remote System Discovery", "Discovery"),
        "T1046" => ("Network Service Discovery", "Discovery"),
        "T1021.001" => ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
        "T1021.002" => ("Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
        "T1021.006" => ("Remote Services: Windows Remote Management", "Lateral Movement"),
        "T1133" => ("External Remote Services", "Initial Access"),
        "T1200" => ("Hardware Additions", "Initial Access"),
        "T1557.002" => ("Adversary-in-the-Middle: ARP Cache Poisoning", "Credential Access / Collection"),
        "T1543.003" => ("Create or Modify System Process: Windows Service", "Persistence"),
        "T1547.001" => ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "Persistence"),
        "T1546.012" => ("Event Triggered Execution: Image File Execution Options Injection", "Persistence / Privilege Escalation"),
        "T1053.005" => ("Scheduled Task/Job: Scheduled Task", "Persistence / Execution"),
        "T1562.001" => ("Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
        "T1070.001" => ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
        "T1110" => ("Brute Force", "Credential Access"),
        "T1136" => ("Create Account", "Persistence"),
        "T1218.005" => ("System Binary Proxy Execution: Mshta", "Defense Evasion"),
        "T1041" => ("Exfiltration Over C2 Channel", "Exfiltration"),
        "T1048" => ("Exfiltration Over Alternative Protocol", "Exfiltration"),
        "T1048.003" => ("Exfiltration Over Unencrypted Non-C2 Protocol", "Exfiltration"),
        "T1567" => ("Exfiltration Over Web Service", "Exfiltration"),
        "T1071" => ("Application Layer Protocol", "Command and Control"),
        "T1071.001" => ("Application Layer Protocol: Web Protocols", "Command and Control"),
        "T1071.004" => ("Application Layer Protocol: DNS", "Command and Control"),
        "T1568.002" => ("Dynamic Resolution: Domain Generation Algorithms", "Command and Control"),
        "T1571" => ("Non-Standard Port", "Command and Control"),
        "T1105" => ("Ingress Tool Transfer", "Command and Control"),
        "T1560" => ("Archive Collected Data", "Collection"),
        "T1204" => ("User Execution", "Execution"),
        _ => ("ATT&CK Behavioral Indicator", "Suspicious Activity"),
    }
}

fn high_risk_listen_port(port: u16) -> Option<(&'static str, &'static str)> {
    match port {
        3389 => Some(("RDP", "T1021.001")),
        445 => Some(("SMB", "T1021.002")),
        135 => Some(("MSRPC", "T1021.002")),
        139 => Some(("NetBIOS", "T1021.002")),
        5985 => Some(("WinRM-HTTP", "T1021.006")),
        5986 => Some(("WinRM-HTTPS", "T1021.006")),
        22 => Some(("SSH", "T1133")),
        23 => Some(("Telnet", "T1133")),
        1433 => Some(("MSSQL", "T1133")),
        3306 => Some(("MySQL", "T1133")),
        5432 => Some(("PostgreSQL", "T1133")),
        6379 => Some(("Redis", "T1133")),
        _ => None,
    }
}

fn enterprise_control_row(key: &str) -> Option<EnterpriseTranslationRow> {
    let (home, ent, vendor, reg) = match key {
        "canary_watchdog" => (
            "Windows ReadDirectoryChangesW Canary Vault & NTFS SACL 4663 Audit (%USERPROFILE%\\Documents\\Tracebox-Canary)",
            "Enterprise Honey-Data & Deception Grid (SharePoint/SQL/AD Honey-Tokens + Automated Tripwire Isolation)",
            "Thinkst Canary / Microsoft Defender Deception / Illusive Networks",
            "ACSC Essential Eight (Detection), APRA CPS 234 (Rapid Detection), Privacy Act 1988 s 26WF Safe Harbour",
        ),
        "runtime_edr" => (
            "Pure-Rust Process Watchdog, NtSuspendProcess/TerminateProcess Enforcer & Protected-PID Guardrails",
            "Enterprise EDR Behavioral Blocking & Linux/K8s In-Kernel eBPF Process Enforcement",
            "CrowdStrike Falcon / Microsoft Defender for Endpoint (ASR + WDAC) + Cilium Tetragon eBPF",
            "ACSC Essential Eight (Application Control ML2/ML3), APRA CPS 234 (Control Effectiveness), ISO 27001 A.8.7",
        ),
        "memory_yarax" => (
            "Pure-Rust Win32 VirtualQueryEx Reflective-PE / Unbacked-RWX Scanner + In-RAM VirusTotal YARA-X Engine",
            "Enterprise Memory-Integrity EDR, Kernel ETW-TI Injection Detection & Automated YARA-X Threat Hunting",
            "CrowdStrike Falcon Memory Scanning / Defender for Endpoint (HVCI + ETW-TI) + VirusTotal YARA-X",
            "ACSC Essential Eight (Exploit Mitigation), APRA CPS 234 (Advanced Threat Detection), NIST CSF 2.0 DE.CM",
        ),
        "provenance_sigma" => (
            "NoDoze Causal Provenance DAG (Multi-Hop Forward Taint) & Live 20-Rule Sigma Detection Engine",
            "Enterprise XDR Attack-Graph Correlation & Fleet-Wide Sigma Detection-as-Code Pipeline",
            "Microsoft Sentinel / CrowdStrike Raptor XDR / Elastic Security + SigmaHQ Detection-as-Code",
            "APRA CPS 234 (Incident Correlation & Investigation), ACSC Essential Eight, MITRE ATT&CK Coverage",
        ),
        "persistence_hardening" => (
            "Continuous Windows ASEP Drift Hunter (Run/RunOnce/IFEO/Tasks/Services) & 10-Point OS Hardening Audit",
            "Enterprise Posture Management (CSPM/EPPM), Baseline Configuration Drift Control & CIS Benchmark Enforcement",
            "Microsoft Intune / Defender Vulnerability Management / Tanium Enforce + CIS Benchmarks",
            "ACSC Essential Eight (Configure OS Hardening), APRA CPS 234 (Control Maintenance), ISO 27001 A.8.9",
        ),
        "network_ndr" => (
            "NetPulse 3D Live Flow Observatory & Forensic Vault (RITA C2 Beaconing, JA4 TLS Fingerprints, DNS Shannon Entropy)",
            "Enterprise NDR, Encrypted Traffic Analytics & Protective Recursive DNS Sinkholing",
            "Zeek / Corelight + Palo Alto Cortex XDR / Defender NDR + Cisco Umbrella / ACSC Australian Protective DNS",
            "APRA CPS 234 (Continuous Monitoring), SOCI Act Critical Infrastructure, NIST CSF 2.0 (DE.CM)",
        ),
        "firewall_segmentation" => (
            "Windows Defender Firewall PowerShell Containment & Listening Port Exposure Audit (0.0.0.0 -> Tailscale)",
            "Zero-Trust Network Access (ZTNA), Micro-Segmentation & Perimeter Egress/Ingress Policy Enforcement",
            "Tailscale Enterprise / Zscaler ZPA / Palo Alto Prisma Access + Azure Firewall / Intune Endpoint Security",
            "ACSC Essential Eight (Restrict Admin Privileges & Lateral Movement), APRA CPS 234, PCI-DSS v4.0 Req 1",
        ),
        "lan_nac" => (
            "NetPulse 3D Local LAN Asset Inventory & ARP Trust Baseline (MAC/OUI Tracking)",
            "Enterprise 802.1X Network Access Control (NAC), Rogue Device Quarantine & Asset CMDB Reconciliation",
            "Cisco ISE / Aruba ClearPass / Armis Centrix + DHCP/ARP Inspection",
            "ACSC Essential Eight (Asset Visibility), APRA CPS 234 (Information Asset Identification), CIS Controls v8.1 #1",
        ),
        "eventlog_siem" => (
            "Native Win32 wevtapi.dll Sysmon EvtSubscribe Push Stream & Windows Event Log Collector (PowerShell/Defender/System)",
            "Centralized Fleet SIEM, Sysmon 4.90 Telemetry Pipeline & Remote DFIR Live Triage",
            "Microsoft Sentinel / Splunk Enterprise Security + Sysmon 4.90 (GPO/Intune) + Velociraptor DFIR",
            "ACSC Essential Eight (Event Logging & Retention), APRA CPS 234, OAIC NDB Forensic Investigation",
        ),
        "audit_worm" => (
            "Cryptographic SHA-256 Hash-Chained Local SQLite Audit Ledger (store.rs)",
            "Immutable WORM Compliance Ledger & Cryptographically Signed Evidence Chain-of-Custody",
            "Microsoft Sentinel Immutable Storage / AWS S3 Object Lock (WORM) + Splunk Data Integrity Control",
            "Privacy Act 1988 Part IIIC (OAIC NDB), APRA CPS 234 (72-hr Materiality Reporting), ASIC AFSL Record-Keeping",
        ),
        _ => return None,
    };
    Some(EnterpriseTranslationRow {
        home_control: home.to_string(),
        enterprise_equivalent: ent.to_string(),
        vendor_or_standard: vendor.to_string(),
        regulatory_alignment: reg.to_string(),
    })
}

fn build_enterprise_translation(priority_keys: &[&str]) -> Vec<EnterpriseTranslationRow> {
    let mut keys: Vec<&str> = Vec::new();
    for &k in priority_keys {
        if enterprise_control_row(k).is_some() && !keys.contains(&k) {
            keys.push(k);
        }
    }
    for &fb in &[
        "runtime_edr",
        "network_ndr",
        "canary_watchdog",
        "firewall_segmentation",
        "eventlog_siem",
        "audit_worm",
    ] {
        if !keys.contains(&fb) && keys.len() < 5 {
            keys.push(fb);
        }
    }
    if !keys.contains(&"audit_worm") {
        keys.push("audit_worm");
    }
    keys.into_iter()
        .filter_map(enterprise_control_row)
        .collect()
}

// ============================================================================
// Sanitization, XML/YAML Helpers & Deterministic UUID
// ============================================================================

fn ps_safe(value: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_len));
    let mut prev_space = false;
    for ch in value.trim().chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            '`' | '$' | ';' | '|' | '&' | '<' | '>' | '"' | '\'' => continue,
            other => other,
        };
        if mapped == ' ' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
        if out.chars().count() >= max_len {
            break;
        }
    }
    out.trim().to_string()
}

/// Converts CMD-style `%USERPROFILE%` / `%LOCALAPPDATA%` / `%APPDATA%` placeholders
/// into native PowerShell `$env:...` syntax after `ps_safe` sanitization.
fn to_powershell_env_path(sanitized: &str) -> String {
    let mut out = sanitized.to_string();
    for (cmd_tok, ps_tok) in [
        ("%USERPROFILE%", "$env:USERPROFILE"),
        ("%userprofile%", "$env:USERPROFILE"),
        ("%LOCALAPPDATA%", "$env:LOCALAPPDATA"),
        ("%localappdata%", "$env:LOCALAPPDATA"),
        ("%APPDATA%", "$env:APPDATA"),
        ("%appdata%", "$env:APPDATA"),
    ] {
        out = out.replace(cmd_tok, ps_tok);
    }
    out
}

fn ps_label(value: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            last_dash = ch == '-';
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "target".to_string()
    } else {
        trimmed.to_string()
    }
}

fn slugify_k8s(text: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in text.to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "tracebox-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn build_sysmon_rulegroup(group_name: &str, blocks: &[String]) -> String {
    let clean_name: String = group_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ' ' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let safe_name = if clean_name.trim().is_empty() {
        "Tracebox".to_string()
    } else {
        xml_escape(clean_name.trim())
    };
    format!(
        "<RuleGroup name=\"{safe_name}\" groupRelation=\"or\">\n{}\n</RuleGroup>\n",
        blocks.join("\n")
    )
}

fn deterministic_uuid(seed: &str) -> String {
    let hash = Sha256::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&hash[..16]);
    // Set RFC 4122 version 5 & variant bits
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn to_yaml_string(doc: &Value) -> String {
    serde_yaml_ng::to_string(doc).unwrap_or_else(|_| "# YAML serialization fallback\n".to_string())
}

fn format_bytes(num_bytes: u64) -> String {
    if num_bytes == 0 {
        return "0 B".to_string();
    }
    if num_bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", (num_bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    } else if num_bytes >= 1024 * 1024 {
        format!("{:.2} MB", (num_bytes as f64) / (1024.0 * 1024.0))
    } else if num_bytes >= 1024 {
        format!("{:.1} KB", (num_bytes as f64) / 1024.0)
    } else {
        format!("{num_bytes} B")
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{out}...")
    } else {
        out
    }
}

fn basename_win(path: &str) -> String {
    path.trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_string()
}

fn strip_exe_suffix(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".exe") && name.len() > 4 {
        name[..name.len() - 4].to_string()
    } else {
        name.to_string()
    }
}

fn risk_level_from_score(score: f64, severity: &str) -> String {
    let sev = severity.trim().to_ascii_uppercase();
    if sev == "CRITICAL" || score >= 80.0 {
        "CRITICAL".to_string()
    } else if matches!(sev.as_str(), "HIGH" | "ALERT") || score >= 55.0 {
        "HIGH".to_string()
    } else if matches!(sev.as_str(), "MEDIUM" | "ANOMALY" | "WARN" | "WARNING") || score >= 25.0 {
        "MODERATE".to_string()
    } else {
        "LOW".to_string()
    }
}

fn sigma_level(risk_level: &str) -> &'static str {
    match risk_level {
        "CRITICAL" => "critical",
        "HIGH" => "high",
        "MODERATE" => "medium",
        _ => "low",
    }
}

// ============================================================================
// Context Flattening Helpers
// ============================================================================

fn normalize_subject_type(raw_type: &str) -> &'static str {
    match raw_type
        .trim()
        .to_ascii_lowercase()
        .replace(['-', ' '], "_")
        .as_str()
    {
        "process" | "proc" | "pid" => "process",
        "ip" | "endpoint" | "remote_ip" | "remote_endpoint" | "network" => "ip",
        "lan_device" | "lan" | "device" | "asset" => "lan_device",
        "eventlog" | "event_log" | "winlog" | "windows_event" | "log" => "eventlog",
        _ => "detection",
    }
}

fn flatten_context(subject_type: &str, subject_id: &str, context: &Value) -> Map<String, Value> {
    let mut flat = Map::new();
    if let Some(obj) = context.as_object() {
        for nested_key in [
            "raw", "metadata", "details", "geo", "process", "endpoint", "device", "event",
        ] {
            if let Some(sub) = obj.get(nested_key) {
                let parsed = match sub {
                    Value::Object(m) => Some(m.clone()),
                    Value::String(s) => serde_json::from_str::<Value>(s)
                        .ok()
                        .and_then(|v| v.as_object().cloned()),
                    _ => None,
                };
                if let Some(sub_map) = parsed {
                    for (k, v) in sub_map {
                        if !v.is_null() && v.as_str() != Some("") {
                            flat.insert(k, v);
                        }
                    }
                }
            }
        }
        for (k, v) in obj {
            if matches!(k.as_str(), "raw" | "metadata" | "details" | "geo") {
                continue;
            }
            if !v.is_null() && v.as_str() != Some("") {
                flat.insert(k.clone(), v.clone());
            }
        }
    }

    for (json_col, target_col) in [
        ("ports_json", "ports"),
        ("protocols_json", "protocols"),
        ("processes_json", "processes"),
    ] {
        if !flat.contains_key(target_col) {
            if let Some(s) = flat.get(json_col).and_then(Value::as_str) {
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    flat.insert(target_col.to_string(), parsed);
                }
            }
        }
    }

    if !flat.contains_key("hostname") {
        flat.insert("hostname".to_string(), json!("LOCAL-HOST"));
    }
    flat.insert("_subject_type".to_string(), json!(subject_type));
    flat.insert("_subject_id".to_string(), json!(subject_id));
    flat
}

fn ctx_str(ctx: &Map<String, Value>, keys: &[&str], default: &str) -> String {
    for &k in keys {
        if let Some(v) = ctx.get(k) {
            let s = match v {
                Value::String(s) => s.trim().to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if !s.is_empty() && !matches!(s.to_ascii_lowercase().as_str(), "none" | "null") {
                return s;
            }
        }
    }
    default.to_string()
}

fn ctx_f64(ctx: &Map<String, Value>, keys: &[&str], default: f64) -> f64 {
    for &k in keys {
        if let Some(v) = ctx.get(k) {
            if let Some(f) = v.as_f64() {
                return f;
            }
            if let Some(s) = v.as_str() {
                if let Ok(f) = s.trim().parse::<f64>() {
                    return f;
                }
            }
        }
    }
    default
}

fn ctx_u64(ctx: &Map<String, Value>, keys: &[&str], default: u64) -> u64 {
    for &k in keys {
        if let Some(v) = ctx.get(k) {
            if let Some(u) = v.as_u64() {
                return u;
            }
            if let Some(i) = v.as_i64() {
                if i >= 0 {
                    return i as u64;
                }
            }
            if let Some(f) = v.as_f64() {
                if f >= 0.0 {
                    return f as u64;
                }
            }
            if let Some(s) = v.as_str() {
                if let Ok(u) = s.trim().parse::<u64>() {
                    return u;
                }
            }
        }
    }
    default
}

fn ctx_bool(ctx: &Map<String, Value>, keys: &[&str]) -> bool {
    for &k in keys {
        if let Some(v) = ctx.get(k) {
            if let Some(b) = v.as_bool() {
                return b;
            }
            if let Some(i) = v.as_i64() {
                return i != 0;
            }
            if let Some(s) = v.as_str() {
                if matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes") {
                    return true;
                }
            }
        }
    }
    false
}

fn ctx_str_list(ctx: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for &k in keys {
        let Some(v) = ctx.get(k) else {
            continue;
        };
        match v {
            Value::Array(arr) => {
                for item in arr {
                    let s = match item {
                        Value::String(s) => s.trim().to_string(),
                        Value::Number(n) => n.to_string(),
                        Value::Object(m) => {
                            let name = m.get("name").and_then(Value::as_str).unwrap_or("");
                            let pid = m.get("pid").and_then(Value::as_u64);
                            match (name.is_empty(), pid) {
                                (false, Some(p)) => format!("{name} (PID {p})"),
                                (false, None) => name.to_string(),
                                _ => String::new(),
                            }
                        }
                        _ => String::new(),
                    };
                    if !s.is_empty() && !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            Value::String(s) => {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(s) {
                    for item in arr {
                        if let Some(str_val) = item.as_str() {
                            let t = str_val.trim().to_string();
                            if !t.is_empty() && !out.contains(&t) {
                                out.push(t);
                            }
                        }
                    }
                } else {
                    for part in s.split(',') {
                        let t = part.trim().to_string();
                        if !t.is_empty() && !out.contains(&t) {
                            out.push(t);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn ctx_ports(ctx: &Map<String, Value>) -> Vec<u16> {
    let mut ports = Vec::new();
    for &k in &["port", "remote_port", "dst_port", "local_port"] {
        let p = ctx_u64(ctx, &[k], 0);
        if (1..=65535).contains(&p) {
            let p16 = p as u16;
            if !ports.contains(&p16) {
                ports.push(p16);
            }
        }
    }
    if let Some(Value::Array(arr)) = ctx.get("ports") {
        for item in arr {
            let p = item
                .as_u64()
                .or_else(|| item.as_str().and_then(|s| s.trim().parse().ok()))
                .unwrap_or(0);
            if (1..=65535).contains(&p) {
                let p16 = p as u16;
                if !ports.contains(&p16) {
                    ports.push(p16);
                }
            }
        }
    }
    ports
}

fn ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").expect("valid ipv4 regex"))
}

fn mitre_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"T\d{4}(?:\.\d{3})?").expect("valid mitre regex"))
}

fn exe_in_text_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b([A-Za-z0-9_.-]+\.(?:exe|py|ps1))\b").expect("valid exe regex")
    })
}

fn extract_ip_from_ctx(ctx: &Map<String, Value>, subject_id: &str) -> String {
    let direct = ctx_str(
        ctx,
        &["ip", "remote_ip", "remote_addr", "address", "dst_ip", "source_ip"],
        "",
    );
    if !direct.is_empty() && !direct.eq_ignore_ascii_case("unknown") {
        return direct;
    }
    if let Some(caps) = ipv4_regex().captures(subject_id) {
        if let Some(m) = caps.get(1) {
            return m.as_str().to_string();
        }
    }
    if !subject_id.is_empty() {
        subject_id.to_string()
    } else {
        "0.0.0.0".to_string()
    }
}

fn add_mitre(bucket: &mut BTreeMap<String, Vec<String>>, tid: &str, evidence: String) {
    let tid_u = tid.trim().to_ascii_uppercase();
    if tid_u.is_empty() {
        return;
    }
    let arr = bucket.entry(tid_u).or_default();
    if !evidence.is_empty() && !arr.contains(&evidence) {
        arr.push(evidence);
    }
}

fn finalize_mitre(bucket: BTreeMap<String, Vec<String>>) -> Vec<MitreMapping> {
    bucket
        .into_iter()
        .map(|(tid, evs)| {
            let (name, tactic) = mitre_catalog(&tid);
            MitreMapping {
                id: tid,
                name: name.to_string(),
                tactic: tactic.to_string(),
                evidence: evs.into_iter().take(2).collect::<Vec<_>>().join(" "),
            }
        })
        .collect()
}

fn has_sensitive_pii(fields: &[String]) -> bool {
    fields.iter().any(|f| {
        let l = f.to_ascii_lowercase();
        HIGH_HARM_PII_FIELDS.iter().any(|p| l.contains(p))
    })
}

// ============================================================================
// Core Dossier Builders (Process, IP, LAN Device, EventLog, Detection/Frontier)
// ============================================================================

struct DossierCore {
    executive_summary: String,
    technical_findings: Vec<String>,
    mitre_attack_mapping: Vec<MitreMapping>,
    oaic_ndb_assessment: OaicAssessment,
    recommended_actions: Vec<String>,
    windows_firewall_ps1: String,
    sysmon_xml_snippet: String,
    generated_tetragon_yaml: String,
    generated_sigma_yaml: String,
    enterprise_translation: Vec<EnterpriseTranslationRow>,
}

fn investigate_process(subject_id: &str, ctx: &Map<String, Value>) -> DossierCore {
    let host = ctx_str(ctx, &["hostname"], "LOCAL-HOST");
    let mut pid = ctx_u64(ctx, &["pid"], 0) as u32;
    if pid == 0 {
        let digits: String = subject_id.chars().filter(|c| c.is_ascii_digit()).collect();
        pid = digits.parse::<u32>().unwrap_or(0);
    }
    let ppid = ctx_u64(ctx, &["ppid", "parent_pid"], 0) as u32;
    let name = ctx_str(
        ctx,
        &["name", "process_name"],
        &format!("pid_{}", if pid > 0 { pid.to_string() } else { subject_id.to_string() }),
    );
    let parent_name = ctx_str(ctx, &["parent_name", "parent_process"], "unknown");
    let exe = ctx_str(ctx, &["exe", "path", "image"], "");
    let cmdline = ctx_str(ctx, &["cmdline", "command_line"], "");
    let username = ctx_str(ctx, &["username", "user"], "local-user");
    let status = ctx_str(ctx, &["status"], "running");
    let cpu_pct = ctx_f64(ctx, &["cpu_percent"], 0.0);
    let mem_mb = ctx_f64(ctx, &["memory_mb"], 0.0);
    let read_mbps = ctx_f64(ctx, &["read_mbps"], 0.0);
    let write_mbps = ctx_f64(ctx, &["write_mbps"], 0.0);
    let total_read_mb = ctx_f64(ctx, &["total_read_mb"], 0.0);
    let total_write_mb = ctx_f64(ctx, &["total_write_mb"], 0.0);
    let sock_count = ctx_u64(ctx, &["socket_count"], 0) as usize;
    let ext_sock_count = ctx_u64(ctx, &["external_socket_count"], 0) as usize;
    let remote_ips = ctx_str_list(ctx, &["remote_ips"]);
    let risk_score = ctx_f64(ctx, &["risk_score"], 0.0);
    let risk_reasons = ctx_str_list(ctx, &["risk_reasons", "reasons"]);
    let is_protected = ctx_bool(ctx, &["is_protected"]);
    let is_script = ctx_bool(ctx, &["is_script_interpreter"])
        || SCRIPT_INTERPRETER_BINS.contains(&name.to_ascii_lowercase().as_str());
    let exe_sha256 = ctx_str(ctx, &["exe_sha256", "sha256"], "");
    let sig_status = ctx_str(ctx, &["signature_status"], "");
    let signer = ctx_str(ctx, &["signer"], "");
    let mb_status = ctx_str(ctx, &["malwarebazaar_status"], "");
    let mb_family = ctx_str(ctx, &["malwarebazaar_family"], "");
    let sensitive_fields = ctx_str_list(ctx, &["sensitive_fields"]);
    let records_exposed = ctx_u64(ctx, &["records_exposed"], 0);
    let was_blocked = ctx_bool(ctx, &["blocked", "killed"])
        || matches!(
            ctx_str(ctx, &["action", "decision"], "")
                .to_ascii_uppercase()
                .as_str(),
            "BLOCK_KILL" | "BLOCK_TIER1" | "KILLED" | "BLOCKED" | "SUSPEND_PID"
        );

    let low_name = name.to_ascii_lowercase();
    let low_cmd = cmdline.to_ascii_lowercase();
    let low_exe = exe.to_ascii_lowercase();
    let touches_canary =
        low_cmd.contains("tracebox-canary") || low_cmd.contains("canary") || low_cmd.contains("exfil_probe");
    let from_temp = ["\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\"]
        .iter()
        .any(|tok| low_exe.contains(tok) || low_cmd.contains(tok));
    let high_io = read_mbps >= 10.0 || write_mbps >= 10.0;
    let risk_level = risk_level_from_score(risk_score, "");

    let mut mitre_bucket = BTreeMap::new();
    if low_name.contains("powershell") || low_name.contains("pwsh") || low_cmd.contains("powershell") {
        add_mitre(
            &mut mitre_bucket,
            "T1059.001",
            format!(
                "Live process {name} (PID {pid}, parent {parent_name}) on {host}; cmdline: '{}'.",
                if cmdline.is_empty() { name.clone() } else { truncate_str(&cmdline, 120) }
            ),
        );
    } else if low_name.contains("python") || low_cmd.contains(".py") {
        add_mitre(
            &mut mitre_bucket,
            "T1059.006",
            format!(
                "Python process {name} (PID {pid}, parent {parent_name}) on {host}; cmdline: '{}'.",
                if cmdline.is_empty() { name.clone() } else { truncate_str(&cmdline, 120) }
            ),
        );
    } else if low_name.contains("cmd.exe") {
        add_mitre(
            &mut mitre_bucket,
            "T1059.003",
            format!("Windows Command Shell {name} (PID {pid}, parent {parent_name}) active on {host}."),
        );
    } else if low_name.contains("wscript") || low_name.contains("cscript") {
        add_mitre(
            &mut mitre_bucket,
            "T1059.005",
            format!("Windows Script Host {name} (PID {pid}) observed on {host}."),
        );
    } else if low_name.contains("mshta") {
        add_mitre(
            &mut mitre_bucket,
            "T1218.005",
            format!("MSHTA proxy execution binary {name} (PID {pid}) observed on {host}."),
        );
    } else if is_script {
        add_mitre(
            &mut mitre_bucket,
            "T1059",
            format!("Script/LOLBin interpreter {name} (PID {pid}) executing on {host}."),
        );
    }

    if ["rclone", "azcopy", "gsutil", "aws s3"]
        .iter()
        .any(|t| low_name.contains(t) || low_cmd.contains(t))
    {
        add_mitre(
            &mut mitre_bucket,
            "T1567",
            format!("Cloud exfiltration/sync utility {name} (PID {pid}) detected on {host}."),
        );
    }
    if ["curl", "certutil", "bitsadmin", "wget"]
        .iter()
        .any(|t| low_name.contains(t) || low_cmd.contains(t))
    {
        add_mitre(
            &mut mitre_bucket,
            "T1105",
            format!("Network transfer utility {name} (PID {pid}) active with {ext_sock_count} external socket(s)."),
        );
    }
    if touches_canary {
        add_mitre(
            &mut mitre_bucket,
            "T1083",
            format!("Process {name} (PID {pid}) referenced Canary Vault path in cmdline ('{}').", truncate_str(&cmdline, 120)),
        );
        add_mitre(
            &mut mitre_bucket,
            "T1005",
            format!("Unauthorized local collection attempt targeting Tracebox-Canary by PID {pid} ({name})."),
        );
    }
    if high_io {
        add_mitre(
            &mut mitre_bucket,
            "T1074.001",
            format!("Sustained local disk I/O spike by {name} (PID {pid}): {read_mbps:.2} MB/s read, {write_mbps:.2} MB/s write ({total_read_mb:.1} MB cumulative read)."),
        );
    }
    if ext_sock_count > 0 || !remote_ips.is_empty() {
        let ip_list = if !remote_ips.is_empty() {
            remote_ips.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
        } else {
            format!("{ext_sock_count} external socket(s)")
        };
        add_mitre(
            &mut mitre_bucket,
            "T1071.001",
            format!("Live process {name} (PID {pid}) maintains {ext_sock_count} external socket(s) to {ip_list}."),
        );
    }
    if from_temp {
        add_mitre(
            &mut mitre_bucket,
            "T1027",
            format!("Execution from user-writable staging path ('{}') under {username}.", if exe.is_empty() { truncate_str(&cmdline, 100) } else { exe.clone() }),
        );
    }
    if mitre_bucket.is_empty() {
        add_mitre(
            &mut mitre_bucket,
            "T1059",
            format!("Runtime EDR inspection of live host process {name} (PID {pid}, parent {parent_name}) on {host} (risk {risk_score:.0}/100)."),
        );
    }
    let mitre_mapping = finalize_mitre(mitre_bucket);

    let mut findings = vec![
        format!("Process identity: {name} (PID {pid}, PPID {ppid} / parent '{parent_name}', user '{username}', status '{status}') on {host}."),
        format!(
            "Executable & command line: exe='{}'; cmdline='{}'{}",
            if exe.is_empty() { "access-restricted/unavailable" } else { &exe },
            if cmdline.is_empty() { "N/A".to_string() } else { truncate_str(&cmdline, 200) },
            if !exe_sha256.is_empty() {
                format!("; SHA-256={}...", truncate_str(&exe_sha256, 24))
            } else {
                ".".to_string()
            }
        ),
        format!(
            "Resource & disk I/O telemetry: CPU {cpu_pct:.1}%, RAM {mem_mb:.1} MB, live disk I/O {read_mbps:.2} MB/s read / {write_mbps:.2} MB/s write (cumulative {total_read_mb:.1} MB read / {total_write_mb:.1} MB write)."
        ),
        format!(
            "Network socket footprint: {sock_count} total socket(s), {ext_sock_count} external socket(s){}",
            if remote_ips.is_empty() {
                ".".to_string()
            } else {
                format!(" targeting {}.", remote_ips.iter().take(5).cloned().collect::<Vec<_>>().join(", "))
            }
        ),
        format!(
            "Runtime risk evaluation: score {risk_score:.0}/100 ({risk_level}); protected_os_process={is_protected}; script_interpreter={is_script}{}",
            if risk_reasons.is_empty() {
                "; no elevated behavioral anomaly flags triggered.".to_string()
            } else {
                format!("; triggers: {}.", risk_reasons.join(", "))
            }
        ),
    ];
    if !sig_status.is_empty() || !mb_status.is_empty() {
        findings.push(format!(
            "Binary intelligence: Authenticode status='{}' (signer '{}'); MalwareBazaar='{}'{}.",
            if sig_status.is_empty() { "Unchecked" } else { &sig_status },
            if signer.is_empty() { "None" } else { &signer },
            if mb_status.is_empty() { "UNCHECKED" } else { &mb_status },
            if !mb_family.is_empty() { format!(" (family: {mb_family})") } else { String::new() }
        ));
    }
    if touches_canary {
        findings.push("CANARY VAULT CORRELATION: Command line explicitly references Tracebox-Canary / exfiltration probe artifact — high-confidence intrusion indicator.".to_string());
    }
    if from_temp {
        findings.push("UNTRUSTED EXECUTION PATH: Binary or script launched from a user-writable Temp/Downloads path violating ACSC Essential Eight Application Control.".to_string());
    }

    // OAIC NDB & APRA CPS 234 Assessment
    let confirmed_pii = !was_blocked
        && (records_exposed > 0 || (has_sensitive_pii(&sensitive_fields) && (ext_sock_count > 0 || !remote_ips.is_empty())));
    let active_unblocked_exfil =
        !was_blocked && !touches_canary && risk_score >= 75.0 && high_io && (ext_sock_count > 0 || !remote_ips.is_empty());

    let (likely_notifiable, regulators, ndb_rationale) = if touches_canary {
        (
            false,
            vec!["ACSC".to_string()],
            format!(
                "NOT LIKELY NOTIFIABLE (Privacy Act 1988 s 26WF / Decoy Intercept): Process {name} (PID {pid}) targeted \
                 synthetic Tracebox-Canary decoy assets containing zero real customer personal information. \
                 Terminate or suspend PID {pid} immediately and verify no sibling processes accessed production client folders."
            ),
        )
    } else if was_blocked {
        (
            false,
            vec!["ACSC".to_string()],
            format!(
                "NOT LIKELY NOTIFIABLE (Privacy Act 1988 s 26WF Remedial-Action Safe Harbour): tracebox contained \
                 process {name} (PID {pid}) prior to confirmed exfiltration of regulated personal information. \
                 Preserve the SHA-256 hash-chained audit proof for APRA CPS 234 control-effectiveness review."
            ),
        )
    } else if confirmed_pii || active_unblocked_exfil {
        (
            true,
            vec!["ACSC".to_string(), "OAIC".to_string(), "APRA".to_string()],
            format!(
                "POTENTIALLY NOTIFIABLE — ESCALATE TO 30-DAY OAIC NDB & 72-HR APRA CPS 234 ASSESSMENT: Live uncontained process {name} (PID {pid}) exhibits \
                 high-velocity local disk reads ({read_mbps:.2} MB/s) and active external egress ({ext_sock_count} socket(s) to {}). \
                 Freeze PID {pid} immediately and audit accessed file handles to determine whether regulated PII ({}) left {host}.",
                if remote_ips.is_empty() { "external endpoints".to_string() } else { remote_ips.iter().take(3).cloned().collect::<Vec<_>>().join(", ") },
                if sensitive_fields.is_empty() { "TFN, passport, BSB".to_string() } else { sensitive_fields.join(", ") }
            ),
        )
    } else {
        (
            false,
            vec!["ACSC".to_string()],
            format!(
                "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: Process {name} (PID {pid}, risk {risk_score:.0}/100) \
                 shows no confirmed unauthorized disclosure of production personal information. Preserve process metadata and SHA-256 \
                 audit trail if containment is executed."
            ),
        )
    };

    let oaic = OaicAssessment {
        likely_notifiable,
        risk_level: risk_level.clone(),
        rationale: ndb_rationale,
        statutory_window: STATUTORY_WINDOW.to_string(),
        recommended_regulators: regulators,
    };

    let ip_summary = if remote_ips.is_empty() {
        String::new()
    } else {
        format!(", communicating with {}", remote_ips.iter().take(3).cloned().collect::<Vec<_>>().join(", "))
    };
    let reason_summary = if risk_reasons.is_empty() {
        String::new()
    } else {
        format!(" Triggered indicators: {}.", risk_reasons.iter().take(3).cloned().collect::<Vec<_>>().join(", "))
    };
    let executive_summary = format!(
        "Live Runtime EDR investigation of Windows process '{name}' (PID {pid}, parent '{parent_name}') on {host} \
         [Risk {risk_score:.0}/100 — {risk_level}]. Binary path: '{}'; \
         telemetry shows {read_mbps:.2} MB/s disk read, {mem_mb:.1} MB RAM, and {ext_sock_count} external socket(s){ip_summary}.{reason_summary} {}",
        if exe.is_empty() { "protected/system" } else { &exe },
        if is_protected {
            "Protected OS process — do NOT terminate; enforce policy via WDAC/Firewall audit.".to_string()
        } else {
            "Non-protected user process eligible for immediate reversible suspend or forced termination via tracebox Runtime Blocker.".to_string()
        }
    );

    // Sanitized Windows PowerShell Containment
    let safe_name = ps_label(&name, 40);
    let safe_exe = ps_safe(&exe, 180);
    let mut ps_lines = vec![
        format!("# tracebox v1 — Real-Host Containment for {safe_name} (PID {pid} on {})", ps_safe(&host, 64)),
        format!("Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path, StartTime"),
    ];
    if !safe_exe.is_empty() {
        ps_lines.push(format!("Get-FileHash -Path \"{safe_exe}\" -Algorithm SHA256"));
        if is_protected {
            ps_lines.push(format!("Get-AuthenticodeSignature -FilePath \"{safe_exe}\" | Select-Object Status, SignerCertificate"));
        } else {
            ps_lines.push(format!(
                "New-NetFirewallRule -DisplayName \"Tracebox-BlockProc-{safe_name}-PID{pid}\" -Direction Outbound -Action Block -Program \"{safe_exe}\" -Profile Any"
            ));
        }
    }
    if !remote_ips.is_empty() {
        let clean_ips: Vec<String> = remote_ips
            .iter()
            .take(6)
            .map(|ip| format!("\"{}\"", ps_safe(ip, 45)))
            .collect();
        ps_lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-BlockPeers-{safe_name}-PID{pid}\" -Direction Outbound -Action Block -RemoteAddress @({}) -Profile Any",
            clean_ips.join(", ")
        ));
    }
    if is_protected {
        ps_lines.push(format!(
            "# SAFETY GUARDRAIL: {safe_name} (PID {pid}) is a Windows-protected critical OS process. Never terminate or program-block critical OS binaries; audit Authenticode signature & active sockets instead:"
        ));
        ps_lines.push(format!("Get-NetTCPConnection -OwningProcess {pid} -ErrorAction SilentlyContinue | Format-Table -AutoSize"));
    } else {
        ps_lines.push("# Immediate forced termination (or use tracebox UI 'SUSPEND' for reversible freeze):".to_string());
        ps_lines.push(format!("Stop-Process -Id {pid} -Force -Confirm:$false"));
    }
    let windows_firewall_ps1 = ps_lines.join("\n");

    // Sysmon 4.90 XML
    let base_bin = basename_win(&name);
    let mut proc_rules = vec![format!("      <Image condition=\"end with\">\\{}</Image>", xml_escape(&base_bin))];
    if !parent_name.is_empty() && !parent_name.eq_ignore_ascii_case("unknown") {
        proc_rules.push(format!(
            "      <ParentImage condition=\"end with\">\\{}</ParentImage>",
            xml_escape(&basename_win(&parent_name))
        ));
    }
    if touches_canary {
        proc_rules.push("      <CommandLine condition=\"contains\">Tracebox-Canary</CommandLine>".to_string());
    } else if from_temp {
        proc_rules.push("      <Image condition=\"contains\">\\Temp\\</Image>".to_string());
    }
    let mut sysmon_blocks = vec![format!(
        "  <ProcessCreate onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n{}\n    </Rule>\n  </ProcessCreate>",
        proc_rules.join("\n")
    )];
    if !remote_ips.is_empty() || ext_sock_count > 0 {
        let mut net_lines = vec![format!("      <Image condition=\"end with\">\\{}</Image>", xml_escape(&base_bin))];
        for rip in remote_ips.iter().take(3) {
            net_lines.push(format!("      <DestinationIp condition=\"is\">{}</DestinationIp>", xml_escape(rip)));
        }
        sysmon_blocks.push(format!(
            "  <NetworkConnect onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n{}\n    </Rule>\n  </NetworkConnect>",
            net_lines.join("\n")
        ));
    }
    let sysmon_xml_snippet = build_sysmon_rulegroup(&format!("Tracebox-Process-{base_bin}"), &sysmon_blocks);

    // Cilium Tetragon v1alpha1 YAML
    let linux_bin = strip_exe_suffix(&base_bin).to_ascii_lowercase();
    let tet_action = if !is_protected && (risk_score >= 60.0 || touches_canary) {
        "Sigkill"
    } else {
        "Post"
    };
    let mut kprobes = vec![json!({
        "call": "sys_execve",
        "syscall": true,
        "args": [{"index": 0, "type": "string"}, {"index": 1, "type": "string"}],
        "selectors": [{
            "matchArgs": [{"index": 0, "operator": "Postfix", "values": [format!("/{linux_bin}"), format!("/{base_bin}")]}],
            "matchActions": [{"action": tet_action}]
        }]
    })];
    if !remote_ips.is_empty() {
        let cidrs: Vec<String> = remote_ips
            .iter()
            .take(4)
            .map(|ip| if ip.contains('/') { ip.clone() } else { format!("{ip}/32") })
            .collect();
        kprobes.push(json!({
            "call": "tcp_connect",
            "syscall": false,
            "args": [{"index": 0, "type": "sock"}],
            "selectors": [{
                "matchArgs": [{"index": 0, "operator": "DAddr", "values": cidrs}],
                "matchActions": [{"action": tet_action}]
            }]
        }));
    }
    let mitre_csv = mitre_mapping.iter().take(4).map(|m| m.id.as_str()).collect::<Vec<_>>().join(",");
    let tet_doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": slugify_k8s(&format!("tracebox-proc-{linux_bin}-{pid}"), 52),
            "annotations": {
                "tracebox.dev/subject-type": "process",
                "tracebox.dev/pid": pid.to_string(),
                "tracebox.dev/host": host,
                "tracebox.dev/mitre": mitre_csv
            }
        },
        "spec": { "kprobes": kprobes }
    });
    let generated_tetragon_yaml = to_yaml_string(&tet_doc);

    // Sigma YAML
    let mut sig_sel = Map::new();
    sig_sel.insert("Image|endswith".to_string(), json!([format!("\\{base_bin}")]));
    if !parent_name.is_empty() && !parent_name.eq_ignore_ascii_case("unknown") {
        sig_sel.insert("ParentImage|endswith".to_string(), json!([format!("\\{}", basename_win(&parent_name))]));
    }
    if touches_canary {
        sig_sel.insert("CommandLine|contains".to_string(), json!(["Tracebox-Canary", "tracebox_live_exfil_probe"]));
    } else if from_temp {
        sig_sel.insert("Image|contains".to_string(), json!(["\\Temp\\", "\\Downloads\\"]));
    }
    let mut tags: BTreeSet<String> = mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect();
    tags.insert("attack.execution".to_string());
    let sig_doc = json!({
        "title": format!("tracebox — Suspicious Runtime Process Execution ({base_bin}, PID {pid})"),
        "id": deterministic_uuid(&format!("tracebox-v5:process:{host}:{base_bin}:{pid}")),
        "status": "experimental",
        "description": format!("Detects live host execution pattern matching {base_bin} (parent {parent_name}) observed on {host}."),
        "author": "tracebox v1 AI Threat Hunter",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": Value::Object(sig_sel), "condition": "selection"},
        "falsepositives": ["Authorized administrative automation or signed developer toolchain invocations"],
        "level": sigma_level(&risk_level)
    });
    let generated_sigma_yaml = to_yaml_string(&sig_doc);

    let recommended_actions = vec![
        if is_protected {
            format!("[Host Immediate] Inspect {name} (PID {pid}) connections and loaded modules without killing (Windows-protected process).")
        } else {
            format!("[Host Immediate] Suspend PID {pid} ({name}) via tracebox Runtime EDR to freeze execution reversibly while capturing binary hash and open handles; terminate if unauthorized.")
        },
        format!(
            "[Host Containment] Apply the generated Windows Defender Firewall outbound program block for '{}'{}",
            if exe.is_empty() { &name } else { &exe },
            if remote_ips.is_empty() { ".".to_string() } else { format!(" and remote peer(s) {}.", remote_ips.iter().take(3).cloned().collect::<Vec<_>>().join(", ")) }
        ),
        "[Enterprise Fleet] Deploy the Sysmon 4.90 XML rule via GPO/Intune, ingest the Sigma rule into Sentinel/Splunk, and enforce WDAC / CrowdStrike Falcon / Cilium Tetragon eBPF execution policy across the fleet.".to_string(),
        "[Compliance] Verify SHA-256 hash-chained audit ledger entry after containment action to satisfy ACSC Essential Eight Application Control & APRA CPS 234 evidence requirements.".to_string(),
    ];

    DossierCore {
        executive_summary,
        technical_findings: findings,
        mitre_attack_mapping: mitre_mapping,
        oaic_ndb_assessment: oaic,
        recommended_actions,
        windows_firewall_ps1,
        sysmon_xml_snippet,
        generated_tetragon_yaml,
        generated_sigma_yaml,
        enterprise_translation: build_enterprise_translation(&[
            "runtime_edr",
            "firewall_segmentation",
            if touches_canary { "canary_watchdog" } else { "eventlog_siem" },
            "network_ndr",
            "audit_worm",
        ]),
    }
}

fn investigate_ip(subject_id: &str, ctx: &Map<String, Value>) -> DossierCore {
    let host = ctx_str(ctx, &["hostname"], "LOCAL-HOST");
    let ip = extract_ip_from_ctx(ctx, subject_id);
    let domain = ctx_str(ctx, &["domain", "dns_name"], "");
    let org = ctx_str(ctx, &["org", "cloud_provider", "isp"], "Unverified External Organization");
    let asn = ctx_str(ctx, &["asn"], "ASN unavailable");
    let country = ctx_str(ctx, &["country", "country_code", "countryCode"], "Unknown Country");
    let city = ctx_str(ctx, &["city"], "");
    let ports = ctx_ports(ctx);
    let protocols = ctx_str_list(ctx, &["protocols", "protocol"]);
    let processes = ctx_str_list(ctx, &["processes", "process_name"]);
    let ja4 = ctx_str(ctx, &["ja4"], "");
    let threat_match = ctx_str(ctx, &["threat_match"], "");
    let rita_score = ctx_f64(ctx, &["rita_score", "max_beacon_score", "beacon_score"], 0.0);
    let score = ctx_f64(ctx, &["max_score", "score", "risk_score"], 0.0);
    let cleartext_http = ctx_bool(ctx, &["cleartext_http"]);
    let dns_entropy_warn = ctx_bool(ctx, &["dns_entropy_warning"])
        || !ctx_str(ctx, &["dns_entropy_warning"], "").is_empty();
    let tx_bytes = ctx_u64(ctx, &["total_tx_bytes", "bytes_sent", "bytes_out"], 0);
    let rx_bytes = ctx_u64(ctx, &["total_rx_bytes", "bytes_recv", "bytes_in"], 0);
    let hit_count = ctx_u64(ctx, &["hit_count"], 0);
    let reasons = ctx_str_list(ctx, &["reasons", "risk_reasons"]);
    let detail = ctx_str(ctx, &["detail"], "");
    let severity = ctx_str(ctx, &["severity"], "");

    let non_standard_ports: Vec<u16> = ports
        .iter()
        .copied()
        .filter(|p| !STANDARD_WEB_PORTS.contains(p))
        .collect();
    let tx_rx_ratio = if tx_bytes > 0 && rx_bytes > 0 {
        (tx_bytes as f64) / (rx_bytes.max(1) as f64)
    } else {
        0.0
    };
    let effective_score = score
        .max(if !threat_match.is_empty() { 90.0 } else { 0.0 })
        .max(if rita_score >= 0.8 { 82.0 } else if rita_score >= 0.65 { 60.0 } else { 0.0 })
        .max(if !non_standard_ports.is_empty() { 55.0 } else { 0.0 })
        .max(if cleartext_http || dns_entropy_warn { 50.0 } else { 0.0 });
    let risk_level = risk_level_from_score(effective_score, &severity);
    let geo_label = if !city.is_empty() && !country.to_ascii_lowercase().contains(&city.to_ascii_lowercase()) {
        format!("{city}, {country}")
    } else {
        country.clone()
    };

    let mut mitre_bucket = BTreeMap::new();
    if rita_score >= 0.65 {
        add_mitre(&mut mitre_bucket, "T1071.001", format!("RITA C2 beacon periodicity score {rita_score:.2} observed toward {ip} ({org}, {geo_label})."));
    }
    if !non_standard_ports.is_empty() {
        let p_csv = non_standard_ports.iter().take(5).map(|p| format!(":{p}")).collect::<Vec<_>>().join(", ");
        add_mitre(&mut mitre_bucket, "T1571", format!("Outbound communication to {ip} ({org}) over non-standard port(s) {p_csv}."));
    }
    if cleartext_http {
        add_mitre(&mut mitre_bucket, "T1048.003", format!("Unencrypted cleartext HTTP traffic recorded to external endpoint {ip} ({org})."));
    }
    if dns_entropy_warn {
        add_mitre(&mut mitre_bucket, "T1071.004", format!("High-entropy DNS tunneling warning correlated with {ip} ({}).", if domain.is_empty() { &org } else { &domain }));
    }
    if !threat_match.is_empty() {
        add_mitre(&mut mitre_bucket, "T1041", format!("External IP {ip} matched Threat Intelligence feed ({threat_match})."));
    }
    if tx_bytes >= 5_000_000 || tx_rx_ratio >= 5.0 {
        add_mitre(&mut mitre_bucket, "T1048", format!("Asymmetric outbound transfer to {ip}: {} TX vs {} RX.", format_bytes(tx_bytes), format_bytes(rx_bytes)));
    }
    if mitre_bucket.is_empty() {
        add_mitre(
            &mut mitre_bucket,
            "T1071.001",
            format!(
                "External network telemetry to {ip} ({asn}, {geo_label}) initiated by {}.",
                if processes.is_empty() { "local host socket".to_string() } else { processes.iter().take(3).cloned().collect::<Vec<_>>().join(", ") }
            ),
        );
    }
    let mitre_mapping = finalize_mitre(mitre_bucket);

    let port_str = if ports.is_empty() {
        "unspecified".to_string()
    } else {
        ports.iter().take(6).map(|p| format!(":{p}")).collect::<Vec<_>>().join(", ")
    };
    let proc_str = if processes.is_empty() {
        "unattributed/kernel socket".to_string()
    } else {
        processes.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
    };

    let mut findings = vec![
        format!(
            "Endpoint attribution: IP {ip}{} — {org} | {asn} | Geo: {geo_label}.",
            if domain.is_empty() { String::new() } else { format!(" (domain '{domain}')") }
        ),
        format!(
            "Socket & process telemetry: ports [{port_str}], protocols [{}], local process(es) [{proc_str}]{}",
            if protocols.is_empty() { "TCP".to_string() } else { protocols.join(", ") },
            if hit_count > 0 { format!(", vault hit_count={hit_count}.") } else { ".".to_string() }
        ),
        format!(
            "Behavioral analytics: risk_score={effective_score:.0}/100 ({risk_level}), RITA beacon score={rita_score:.2}, cleartext_http={cleartext_http}, dns_entropy_warning={dns_entropy_warn}."
        ),
        format!(
            "Data volume & fingerprint: TX {} / RX {}{}{}",
            format_bytes(tx_bytes),
            format_bytes(rx_bytes),
            if tx_rx_ratio >= 2.0 { format!(" (TX/RX ratio {tx_rx_ratio:.1}:1)") } else { String::new() },
            if !ja4.is_empty() { format!("; JA4 TLS fingerprint '{ja4}'.") } else { "; JA4 fingerprint not captured in socket mode.".to_string() }
        ),
    ];
    if !threat_match.is_empty() {
        findings.push(format!("THREAT INTEL HIT: Matched '{threat_match}' (Spamhaus DROP / Abuse.ch Feodo / NetPulse blocklist) — immediate egress block mandated."));
    }
    if !detail.is_empty() {
        findings.push(format!("NetPulse observatory note: {detail}"));
    }
    if !reasons.is_empty() {
        findings.push(format!("Anomaly flags: {}.", reasons.iter().take(5).cloned().collect::<Vec<_>>().join(", ")));
    }

    let likely_notifiable = (!threat_match.is_empty() && tx_bytes >= 1_000_000)
        || (rita_score >= 0.85 && tx_bytes >= 10_000_000);
    let regulators = if likely_notifiable {
        vec!["ACSC".to_string(), "OAIC".to_string(), "APRA".to_string()]
    } else {
        vec!["ACSC".to_string()]
    };
    let rationale = if likely_notifiable {
        format!(
            "ESCALATE FOR OAIC NDB & APRA CPS 234 ASSESSMENT: High-confidence malicious/C2 external endpoint {ip} ({org}, {geo_label}) \
             received {} outbound from {host} via {proc_str}. Immediately block {ip}, preserve NetPulse flow logs and process handles, \
             and assess whether regulated personal information was transmitted.",
            format_bytes(tx_bytes)
        )
    } else {
        format!(
            "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: External endpoint {ip} ({org}, {asn}, {geo_label}) \
             exhibits risk level {risk_level} (RITA {rita_score:.2}, TX {}) with zero confirmed disclosure of customer PII. \
             Blocking {ip} proactively maintains Privacy Act s 26WF remedial-action posture.",
            format_bytes(tx_bytes)
        )
    };
    let oaic = OaicAssessment {
        likely_notifiable,
        risk_level: risk_level.clone(),
        rationale,
        statutory_window: STATUTORY_WINDOW.to_string(),
        recommended_regulators: regulators,
    };

    let executive_summary = format!(
        "External Endpoint Investigation for {ip}{} attributed to {org} ({asn}, {geo_label}) on port(s) {port_str} from process(es) {proc_str} on {host} \
         [Risk {effective_score:.0}/100 — {risk_level}]. NetPulse telemetry records RITA beacon score {rita_score:.2}, TX {} / RX {}{}{}.",
        if domain.is_empty() { String::new() } else { format!(" ({domain})") },
        format_bytes(tx_bytes),
        format_bytes(rx_bytes),
        if threat_match.is_empty() { String::new() } else { format!(", Threat Intel HIT: {threat_match}") },
        if non_standard_ports.is_empty() {
            String::new()
        } else {
            format!(", non-standard port(s) {}", non_standard_ports.iter().take(3).map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
        }
    );

    let safe_ip = ps_safe(&ip, 45);
    let safe_label = ps_label(&ip, 40);
    let mut ps_lines = vec![
        format!("# tracebox v1 — Windows Defender Firewall Block for External IP {safe_ip} ({})", ps_safe(&org, 80)),
        format!("New-NetFirewallRule -DisplayName \"Tracebox-BlockOut-{safe_label}\" -Direction Outbound -Action Block -RemoteAddress \"{safe_ip}\" -Profile Any"),
        format!("New-NetFirewallRule -DisplayName \"Tracebox-BlockIn-{safe_label}\" -Direction Inbound -Action Block -RemoteAddress \"{safe_ip}\" -Profile Any"),
    ];
    if !non_standard_ports.is_empty() {
        let port_csv = non_standard_ports.iter().take(4).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        ps_lines.push(format!("# Targeted non-standard port audit rule (TCP {port_csv}):"));
        ps_lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-BlockPort-{safe_label}\" -Direction Outbound -Protocol TCP -RemotePort {port_csv} -RemoteAddress \"{safe_ip}\" -Action Block -Profile Any"
        ));
    }
    ps_lines.push(format!(
        "Get-NetTCPConnection -RemoteAddress \"{safe_ip}\" -ErrorAction SilentlyContinue | Format-Table LocalPort, RemotePort, State, OwningProcess -AutoSize"
    ));
    let windows_firewall_ps1 = ps_lines.join("\n");

    let mut net_lines = vec![format!("      <DestinationIp condition=\"is\">{}</DestinationIp>", xml_escape(&ip))];
    if let Some(&p) = non_standard_ports.first().or_else(|| ports.first()) {
        net_lines.push(format!("      <DestinationPort condition=\"is\">{p}</DestinationPort>"));
    }
    if let Some(p0) = processes.first() {
        net_lines.push(format!("      <Image condition=\"end with\">\\{}</Image>", xml_escape(&basename_win(p0))));
    }
    let mut sysmon_blocks = vec![format!(
        "  <NetworkConnect onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n{}\n    </Rule>\n  </NetworkConnect>",
        net_lines.join("\n")
    )];
    if !domain.is_empty() {
        sysmon_blocks.push(format!(
            "  <DnsQuery onmatch=\"include\">\n    <QueryName condition=\"contains\">{}</QueryName>\n  </DnsQuery>",
            xml_escape(&domain)
        ));
    }
    let sysmon_xml_snippet = build_sysmon_rulegroup(&format!("Tracebox-ExternalIP-{ip}"), &sysmon_blocks);

    let tet_action = if matches!(risk_level.as_str(), "CRITICAL" | "HIGH") || !threat_match.is_empty() {
        "Sigkill"
    } else {
        "Post"
    };
    let mut match_args = vec![json!({
        "index": 0,
        "operator": "DAddr",
        "values": [if ip.contains('/') { ip.clone() } else { format!("{ip}/32") }]
    })];
    if !non_standard_ports.is_empty() {
        match_args.push(json!({
            "index": 0,
            "operator": "DPort",
            "values": non_standard_ports.iter().take(4).map(|p| p.to_string()).collect::<Vec<_>>()
        }));
    }
    let tet_doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": slugify_k8s(&format!("tracebox-egress-{ip}"), 52),
            "annotations": {
                "tracebox.dev/subject-type": "ip",
                "tracebox.dev/remote-ip": ip,
                "tracebox.dev/asn": asn,
                "tracebox.dev/country": country,
                "tracebox.dev/rita-score": format!("{rita_score:.2}")
            }
        },
        "spec": {
            "kprobes": [{
                "call": "tcp_connect",
                "syscall": false,
                "args": [{"index": 0, "type": "sock"}],
                "selectors": [{"matchArgs": match_args, "matchActions": [{"action": tet_action}]}]
            }]
        }
    });
    let generated_tetragon_yaml = to_yaml_string(&tet_doc);

    let mut sig_sel = Map::new();
    sig_sel.insert("DestinationIp".to_string(), json!([ip]));
    if !ports.is_empty() {
        sig_sel.insert("DestinationPort".to_string(), json!(ports.iter().take(4).copied().collect::<Vec<_>>()));
    }
    if !processes.is_empty() {
        let imgs: Vec<String> = processes.iter().take(3).map(|p| format!("\\{}", basename_win(p))).collect();
        sig_sel.insert("Image|endswith".to_string(), json!(imgs));
    }
    let mut tags: BTreeSet<String> = mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect();
    tags.insert("attack.command_and_control".to_string());
    let sig_doc = json!({
        "title": format!("tracebox — External Endpoint Connection to {ip} ({org})"),
        "id": deterministic_uuid(&format!("tracebox-v5:ip:{ip}")),
        "status": "experimental",
        "description": format!("Detects outbound connections to external IP {ip} ({asn}, {geo_label}; RITA={rita_score:.2})."),
        "author": "tracebox v1 AI Threat Hunter",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {"selection": Value::Object(sig_sel), "condition": "selection"},
        "falsepositives": ["Legitimate SaaS CDN or verified vendor API integrations after ASN/TLS verification"],
        "level": sigma_level(&risk_level)
    });
    let generated_sigma_yaml = to_yaml_string(&sig_doc);

    let recommended_actions = vec![
        format!("[Host Immediate] Apply Windows Defender Firewall outbound/inbound block rule for {ip} ({org}) and verify active sockets via Get-NetTCPConnection."),
        format!("[Host Triage] Inspect owning process(es) ({proc_str}) in tracebox Runtime EDR and suspend if non-standard port/beaconing activity is unauthorized."),
        format!("[Enterprise Fleet] Push IP/ASN indicator ({ip} / {asn}{}) to Zeek/Corelight NDR, Palo Alto/Zscaler SSE egress deny lists, and Cilium Tetragon cluster policies.", if ja4.is_empty() { String::new() } else { format!(" / JA4 {ja4}") }),
        format!("[Threat Intel] Cross-reference {ip} and domain '{}' against ACSC CTIS feeds and archive the verified SHA-256 containment audit entry.", if domain.is_empty() { "N/A" } else { &domain }),
    ];

    DossierCore {
        executive_summary,
        technical_findings: findings,
        mitre_attack_mapping: mitre_mapping,
        oaic_ndb_assessment: oaic,
        recommended_actions,
        windows_firewall_ps1,
        sysmon_xml_snippet,
        generated_tetragon_yaml,
        generated_sigma_yaml,
        enterprise_translation: build_enterprise_translation(&[
            "network_ndr",
            "firewall_segmentation",
            "runtime_edr",
            "eventlog_siem",
            "audit_worm",
        ]),
    }
}

fn investigate_lan_device(subject_id: &str, ctx: &Map<String, Value>) -> DossierCore {
    let host = ctx_str(ctx, &["hostname_local"], "LOCAL-HOST");
    let ip = extract_ip_from_ctx(ctx, subject_id);
    let mac = ctx_str(ctx, &["mac"], "MAC-UNKNOWN").to_ascii_uppercase();
    let vendor = ctx_str(ctx, &["vendor"], "Unknown OUI Vendor");
    let dev_hostname = {
        let h = ctx_str(ctx, &["device_hostname", "hostname"], "");
        if h.is_empty() || h == "LOCAL-HOST" {
            "unresolved".to_string()
        } else {
            h
        }
    };
    let is_gateway = ctx_bool(ctx, &["is_gateway", "isGateway"]);
    let is_self = ctx_bool(ctx, &["is_self", "isSelf"]);
    let trusted = ctx_bool(ctx, &["trusted"]);
    let entry_type = ctx_str(ctx, &["entry_type", "entryType", "source"], "dynamic");
    let seen_count = ctx_u64(ctx, &["seen_count"], 1);
    let reasons = ctx_str_list(ctx, &["reasons"]);
    let severity = ctx_str(ctx, &["severity"], "");

    let is_virtual = ["hyper-v", "vmware", "virtualbox", "docker", "wsl", "microsoft"]
        .iter()
        .any(|t| vendor.to_ascii_lowercase().contains(t));
    let mut base_risk: f64 = if trusted || is_self {
        5.0
    } else if is_gateway {
        18.0
    } else if vendor.to_ascii_lowercase().starts_with("unknown") {
        48.0
    } else {
        32.0
    };
    if !reasons.is_empty() {
        base_risk = base_risk.max(62.0);
    }
    let risk_score = ctx_f64(ctx, &["risk_score"], 0.0).max(base_risk);
    let risk_level = risk_level_from_score(risk_score, &severity);

    let mut mitre_bucket = BTreeMap::new();
    if !trusted && !is_self && !is_gateway {
        add_mitre(&mut mitre_bucket, "T1200", format!("Untrusted local network device {ip} (MAC {mac}, vendor '{vendor}', hostname '{dev_hostname}') discovered on LAN."));
        add_mitre(&mut mitre_bucket, "T1018", format!("LAN peer {ip} ({mac}) shares L2 broadcast domain with {host}; eligible for ARP/SMB/RDP lateral discovery."));
    }
    if is_gateway {
        add_mitre(&mut mitre_bucket, "T1557.002", format!("Default LAN gateway {ip} (MAC {mac}, vendor '{vendor}') is a critical L2 trust anchor; monitor for MAC/ARP spoofing changes."));
    }
    if mitre_bucket.is_empty() {
        add_mitre(&mut mitre_bucket, "T1018", format!("LAN asset audit for {ip} (MAC {mac}, vendor '{vendor}', trusted={trusted}) observed via NetPulse 3D neighbor table."));
    }
    let mitre_mapping = finalize_mitre(mitre_bucket);

    let role_str = if is_gateway {
        "Default Gateway"
    } else if is_self {
        "Local Protected Workstation"
    } else if is_virtual {
        "Virtual Switch Peer"
    } else {
        "LAN Endpoint"
    };

    let findings = vec![
        format!("Layer-2/3 asset identity: IP {ip}, MAC {mac}, OUI vendor '{vendor}', hostname '{dev_hostname}' ({role_str})."),
        format!("Trust & baseline status: trusted={trusted}, ARP entry_type='{entry_type}', vault seen_count={seen_count}."),
        if is_gateway || is_self {
            "Lateral-movement exposure: Gateway/Self protected — monitor ARP stability rather than blackholing.".to_string()
        } else {
            format!("Lateral-movement exposure: Untrusted peer on shared broadcast segment can reach host 0.0.0.0 listeners (e.g., RDP 3389 / SMB 445) unless isolated by Windows Firewall on {host}.")
        },
        format!(
            "Risk assessment: score {risk_score:.0}/100 ({risk_level}){}",
            if reasons.is_empty() { "; passive LAN inventory observation.".to_string() } else { format!("; flags: {}.", reasons.join(", ")) }
        ),
    ];

    let oaic = OaicAssessment {
        likely_notifiable: false,
        risk_level: risk_level.clone(),
        rationale: format!(
            "NOT NOTIFIABLE under Privacy Act 1988 Part IIIC: Presence of LAN device {ip} (MAC {mac}, vendor '{vendor}') \
             represents a network segmentation / unauthorized-asset posture finding with zero confirmed disclosure of \
             customer personal information. Isolate unknown peers and verify device ownership."
        ),
        statutory_window: STATUTORY_WINDOW.to_string(),
        recommended_regulators: vec!["ACSC".to_string()],
    };

    let executive_summary = format!(
        "LAN Asset Investigation for {ip} (MAC {mac}, vendor '{vendor}', hostname '{dev_hostname}') — role: {role_str}, \
         trust status: {} [Risk {risk_score:.0}/100 — {risk_level}]. Observed {seen_count} time(s) in NetPulse 3D LAN vault on the local segment shared with {host}.",
        if trusted { "TRUSTED" } else { "UNTRUSTED" }
    );

    let safe_ip = ps_safe(&ip, 45);
    let safe_label = ps_label(&ip, 40);
    let windows_firewall_ps1 = if is_gateway || is_self {
        [
            format!("# SAFETY GUARDRAIL: {safe_ip} ({role_str}) MUST NOT be firewall-blocked (would sever host/LAN connectivity)."),
            format!("# Read-only ARP & neighbor verification for {safe_ip} (expected MAC {}):", ps_safe(&mac, 32)),
            format!("Get-NetNeighbor -IPAddress \"{safe_ip}\" | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State"),
            format!("Get-NetTCPConnection -RemoteAddress \"{safe_ip}\" -ErrorAction SilentlyContinue | Format-Table -AutoSize"),
        ]
        .join("\n")
    } else {
        [
            format!("# tracebox v1 — Host-Level Micro-Segmentation Isolation for Untrusted LAN Peer {safe_ip} ({})", ps_safe(&mac, 32)),
            format!("New-NetFirewallRule -DisplayName \"Tracebox-IsolateLAN-In-{safe_label}\" -Direction Inbound -Action Block -RemoteAddress \"{safe_ip}\" -Profile Private,Domain,Public"),
            format!("New-NetFirewallRule -DisplayName \"Tracebox-IsolateLAN-Out-{safe_label}\" -Direction Outbound -Action Block -RemoteAddress \"{safe_ip}\" -Profile Private,Domain,Public"),
            format!("Get-NetNeighbor -IPAddress \"{safe_ip}\" | Select-Object IPAddress, LinkLayerAddress, State"),
        ]
        .join("\n")
    };

    let sysmon_xml_snippet = build_sysmon_rulegroup(
        &format!("Tracebox-LAN-{ip}"),
        &[format!(
            "  <NetworkConnect onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n      <DestinationIp condition=\"is\">{}</DestinationIp>\n      <DestinationPort condition=\"is any\">445;3389;5985;22</DestinationPort>\n    </Rule>\n  </NetworkConnect>",
            xml_escape(&ip)
        )],
    );

    let tet_doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": slugify_k8s(&format!("tracebox-lan-peer-{ip}"), 52),
            "annotations": {
                "tracebox.dev/subject-type": "lan_device",
                "tracebox.dev/lan-ip": ip,
                "tracebox.dev/lan-mac": mac,
                "tracebox.dev/vendor": vendor
            }
        },
        "spec": {
            "kprobes": [{
                "call": "tcp_connect",
                "syscall": false,
                "args": [{"index": 0, "type": "sock"}],
                "selectors": [{
                    "matchArgs": [
                        {"index": 0, "operator": "DAddr", "values": [format!("{ip}/32")]},
                        {"index": 0, "operator": "DPort", "values": ["445", "3389", "5985", "22"]}
                    ],
                    "matchActions": [{"action": if trusted || is_gateway || is_self { "Post" } else { "Sigkill" }}]
                }]
            }]
        }
    });
    let generated_tetragon_yaml = to_yaml_string(&tet_doc);

    let mut tags: BTreeSet<String> = mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect();
    tags.insert("attack.lateral_movement".to_string());
    let sig_doc = json!({
        "title": format!("tracebox — Lateral Connection to Untrusted LAN Device {ip} ({mac})"),
        "id": deterministic_uuid(&format!("tracebox-v5:lan:{ip}:{mac}")),
        "status": "experimental",
        "description": format!("Alerts on lateral SMB/RDP/WinRM/SSH connections toward LAN peer {ip} (MAC {mac}, vendor '{vendor}')."),
        "author": "tracebox v1 AI Threat Hunter",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": {"category": "network_connection", "product": "windows"},
        "detection": {
            "selection": {
                "DestinationIp": [ip],
                "DestinationPort": [22, 135, 445, 3389, 5985]
            },
            "condition": "selection"
        },
        "falsepositives": ["Verified internal admin workstation or authorized NAS/hypervisor peer once marked trusted"],
        "level": sigma_level(&risk_level)
    });
    let generated_sigma_yaml = to_yaml_string(&sig_doc);

    let recommended_actions = vec![
        if is_gateway {
            format!("[Host Immediate] Verify gateway MAC {mac} matches your router hardware label to rule out L2 ARP spoofing.")
        } else {
            format!("[Host Immediate] Verify ownership of LAN device {ip} ({mac}, '{vendor}'); if unrecognized, apply the Windows Firewall peer-isolation script and block MAC {mac} on your router.")
        },
        format!("[Host Hardening] Restrict Windows RDP (3389) and SMB (445) listeners to Tailscale (100.64.0.0/10) so untrusted LAN devices cannot probe {host}."),
        "[Enterprise Fleet] Enforce IEEE 802.1X NAC (Cisco ISE / Aruba ClearPass) with VLAN quarantine for unrecognized MACs and automated CMDB asset reconciliation.".to_string(),
        "[Compliance] Retain LAN discovery & trust-policy change logs in the SHA-256 audit ledger per APRA CPS 234 asset-classification controls.".to_string(),
    ];

    DossierCore {
        executive_summary,
        technical_findings: findings,
        mitre_attack_mapping: mitre_mapping,
        oaic_ndb_assessment: oaic,
        recommended_actions,
        windows_firewall_ps1,
        sysmon_xml_snippet,
        generated_tetragon_yaml,
        generated_sigma_yaml,
        enterprise_translation: build_enterprise_translation(&[
            "lan_nac",
            "firewall_segmentation",
            "network_ndr",
            "eventlog_siem",
            "audit_worm",
        ]),
    }
}

fn investigate_eventlog(subject_id: &str, ctx: &Map<String, Value>) -> DossierCore {
    let host = ctx_str(ctx, &["hostname", "computer"], "LOCAL-HOST");
    let event_id = ctx_u64(ctx, &["event_id"], 0) as u32;
    let source = ctx_str(ctx, &["source", "provider", "log_name"], "Windows Event Log");
    let level = ctx_str(ctx, &["level"], "Information");
    let ts = ctx_str(ctx, &["timestamp", "ts"], &utc_now_iso());
    let message = ctx_str(ctx, &["message", "detail", "title"], "");
    let mut risk_score = ctx_f64(ctx, &["risk_score"], 0.0);
    let mitre_hint = ctx_str(ctx, &["mitre_hint"], "").to_ascii_uppercase();

    let low_src = source.to_ascii_lowercase();
    let low_msg = message.to_ascii_lowercase();

    let is_powershell = low_src.contains("powershell") || matches!(event_id, 4104 | 4103 | 400 | 600);
    let is_defender = low_src.contains("defender") || matches!(event_id, 1116 | 1117 | 5001 | 5007 | 1006 | 1007);
    let is_service_install = event_id == 7045 || low_msg.contains("service was installed");
    let is_log_clear = matches!(event_id, 1102 | 104) || low_msg.contains("log was cleared");
    let is_bruteforce = event_id == 4625 || low_msg.contains("failed to log on");
    let is_sacl_4663 = event_id == 4663;
    let encoded_ps = [
        "-enc",
        "-encodedcommand",
        "frombase64string",
        "invoke-expression",
        "iex ",
        "downloadstring",
        "net.webclient",
        "amsiutils",
    ]
    .iter()
    .any(|tok| low_msg.contains(tok));

    if encoded_ps && risk_score < 70.0 {
        risk_score = 82.0;
    } else if matches!(event_id, 1116 | 5001 | 1102 | 104 | 7045 | 4663) && risk_score < 65.0 {
        risk_score = 76.0;
    }
    let level_hint = if matches!(level.to_ascii_uppercase().as_str(), "CRITICAL" | "HIGH") {
        level.as_str()
    } else {
        ""
    };
    let risk_level = risk_level_from_score(risk_score, level_hint);

    let mut mitre_bucket = BTreeMap::new();
    if !mitre_hint.is_empty() {
        for m in mitre_id_regex().find_iter(&mitre_hint) {
            add_mitre(
                &mut mitre_bucket,
                m.as_str(),
                format!("Windows Event ID {event_id} ({source}) on {host} at {ts}: '{}'.", truncate_str(&message, 140)),
            );
        }
    }
    if is_sacl_4663 {
        add_mitre(&mut mitre_bucket, "T1005", format!("Kernel NTFS SACL Event ID 4663 audited object access on {host}: '{}'.", truncate_str(&message, 140)));
    }
    if is_powershell {
        add_mitre(&mut mitre_bucket, "T1059.001", format!("PowerShell Operational Event ID {event_id} logged on {host} ({level}): '{}'.", truncate_str(&message, 140)));
    }
    if encoded_ps {
        add_mitre(&mut mitre_bucket, "T1027", format!("Obfuscated/dynamic PowerShell execution indicators (-enc/IEX/DownloadString/Base64) in Event ID {event_id}."));
    }
    if is_defender && matches!(event_id, 5001 | 5007) {
        add_mitre(&mut mitre_bucket, "T1562.001", format!("Windows Defender tamper/configuration change Event ID {event_id} on {host}: '{}'.", truncate_str(&message, 140)));
    } else if is_defender && matches!(event_id, 1116 | 1117) {
        add_mitre(&mut mitre_bucket, "T1059", format!("Windows Defender threat detection Event ID {event_id} on {host}: '{}'.", truncate_str(&message, 140)));
    }
    if is_service_install {
        add_mitre(&mut mitre_bucket, "T1543.003", format!("New Windows Service installation Event ID 7045 on {host}: '{}'.", truncate_str(&message, 140)));
    }
    if is_log_clear {
        add_mitre(&mut mitre_bucket, "T1070.001", format!("Windows Event Log cleared (Event ID {event_id}) on {host} — anti-forensics indicator."));
    }
    if is_bruteforce {
        add_mitre(&mut mitre_bucket, "T1110", format!("Failed Windows logon Event ID 4625 recorded on {host}: '{}'.", truncate_str(&message, 140)));
    }
    if mitre_bucket.is_empty() {
        add_mitre(&mut mitre_bucket, "T1083", format!("Windows Event ID {event_id} ({source}, {level}) recorded on {host} at {ts}."));
    }
    let mitre_mapping = finalize_mitre(mitre_bucket);

    let findings = vec![
        format!("Windows Event record: Event ID {event_id} from '{source}' (Level: {level}) on {host} at {ts}."),
        format!(
            "Observed payload excerpt: \"{}\".",
            if message.is_empty() { "No message payload".to_string() } else { truncate_str(&message, 260) }
        ),
        format!(
            "Risk classification: score {risk_score:.0}/100 ({risk_level}); MITRE hint: {}.",
            if mitre_hint.is_empty() {
                mitre_mapping.iter().take(3).map(|m| m.id.as_str()).collect::<Vec<_>>().join(", ")
            } else {
                mitre_hint
            }
        ),
        if encoded_ps {
            "Obfuscation / living-off-the-land alert: Script block contains dynamic download/decode primitives frequently used in fileless staging.".to_string()
        } else {
            "Defense telemetry verification: Correlate Event ID timestamp with live Sysmon process creations and NetPulse external sockets.".to_string()
        },
    ];

    let oaic = OaicAssessment {
        likely_notifiable: false,
        risk_level: risk_level.clone(),
        rationale: format!(
            "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: Windows Event ID {event_id} ({source}) on {host} \
             signals a host-level execution/security control event ({risk_level} risk) without confirmed exfiltration of \
             regulated personal information. Preserve raw .evtx logs and correlate with Canary Vault & NetPulse egress."
        ),
        statutory_window: STATUTORY_WINDOW.to_string(),
        recommended_regulators: if risk_level == "CRITICAL" {
            vec!["ACSC".to_string(), "OAIC".to_string()]
        } else {
            vec!["ACSC".to_string()]
        },
    };

    let executive_summary = format!(
        "Windows Event Log Forensic Analysis — Event ID {event_id} ({source}, {level}) on {host} at {ts} \
         [Risk {risk_score:.0}/100 — {risk_level}]. Evidence: \"{}\". Mapped to {}.",
        if message.is_empty() { "Event recorded".to_string() } else { truncate_str(&message, 160) },
        mitre_mapping.iter().take(3).map(|m| m.id.as_str()).collect::<Vec<_>>().join(", ")
    );

    let safe_host = ps_safe(&host, 64);
    let (windows_firewall_ps1, sysmon_blocks, sig_logsource, sig_selection, tet_kprobes) = if is_powershell {
        (
            [
                format!("# tracebox v1 — PowerShell Event ID {event_id} Forensic Triage & Hardening on {safe_host}"),
                format!("Get-WinEvent -FilterHashtable @{{LogName=\"Microsoft-Windows-PowerShell/Operational\"; Id={}}} -MaxEvents 15 | Select-Object TimeCreated, Id, Message", if event_id > 0 { event_id } else { 4104 }),
                "# Enforce PowerShell Script Block Logging & block outbound PowerShell egress on Public profile:".to_string(),
                "New-NetFirewallRule -DisplayName \"Tracebox-Block-PowerShell-Egress\" -Direction Outbound -Action Block -Program \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -Profile Public".to_string(),
            ].join("\n"),
            vec!["  <ProcessCreate onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n      <Image condition=\"end with\">\\powershell.exe</Image>\n      <CommandLine condition=\"contains any\">-enc;-EncodedCommand;Invoke-Expression;DownloadString;FromBase64String</CommandLine>\n    </Rule>\n  </ProcessCreate>".to_string()],
            json!({"product": "windows", "category": "ps_script"}),
            json!({
                "EventID": if event_id > 0 { event_id } else { 4104 },
                "ScriptBlockText|contains": if encoded_ps { json!(["-enc", "Invoke-Expression", "DownloadString", "FromBase64String"]) } else { json!(["powershell"]) }
            }),
            json!([{
                "call": "sys_execve",
                "syscall": true,
                "args": [{"index": 0, "type": "string"}, {"index": 1, "type": "string"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Postfix", "values": ["/pwsh", "/powershell", "/bash"]}],
                    "matchActions": [{"action": if encoded_ps { "Sigkill" } else { "Post" }}]
                }]
            }]),
        )
    } else if is_defender {
        (
            [
                format!("# tracebox v1 — Windows Defender Event ID {event_id} Verification & Restoration on {safe_host}"),
                "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, TamperProtectionSource".to_string(),
                "Get-MpThreatDetection | Select-Object -First 10 ThreatID, InitialDetectionTime, Resources".to_string(),
                "Set-MpPreference -DisableRealtimeMonitoring $false".to_string(),
                "Start-MpScan -ScanType QuickScan".to_string(),
            ].join("\n"),
            vec!["  <RegistryEvent onmatch=\"include\">\n    <TargetObject condition=\"contains\">\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions</TargetObject>\n  </RegistryEvent>".to_string()],
            json!({"product": "windows", "service": "windefend"}),
            json!({"EventID": if event_id > 0 { event_id } else { 1116 }}),
            json!([{
                "call": "security_file_open",
                "syscall": false,
                "args": [{"index": 0, "type": "file"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Prefix", "values": ["/etc/falco", "/etc/tetragon", "/var/log/audit"]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]),
        )
    } else if is_service_install {
        (
            [
                format!("# tracebox v1 — New Windows Service Audit (Event ID 7045) on {safe_host}"),
                "Get-WinEvent -FilterHashtable @{LogName=\"System\"; Id=7045} -MaxEvents 10 | Select-Object TimeCreated, Message".to_string(),
                "Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'Temp|AppData|Users|powershell|cmd' } | Select-Object Name, State, StartMode, PathName".to_string(),
            ].join("\n"),
            vec!["  <RegistryEvent onmatch=\"include\">\n    <TargetObject condition=\"contains\">\\CurrentControlSet\\Services\\</TargetObject>\n  </RegistryEvent>".to_string()],
            json!({"product": "windows", "service": "system"}),
            json!({"EventID": 7045}),
            json!([{
                "call": "security_file_open",
                "syscall": false,
                "args": [{"index": 0, "type": "file"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Prefix", "values": ["/etc/systemd/system/"]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]),
        )
    } else {
        (
            [
                format!("# tracebox v1 — Windows Event Log Triage (Event ID {event_id}, {}) on {safe_host}", ps_safe(&source, 48)),
                format!("Get-WinEvent -FilterHashtable @{{LogName=\"System\"; Id={}}} -MaxEvents 15 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, LevelDisplayName, Message", if event_id > 0 { event_id } else { 1014 }),
                "New-NetFirewallRule -DisplayName \"Tracebox-Restrict-RDP-Public\" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Block -Profile Public".to_string(),
            ].join("\n"),
            vec!["  <ProcessCreate onmatch=\"include\">\n    <Image condition=\"end with\">\\wevtutil.exe</Image>\n  </ProcessCreate>".to_string()],
            json!({"product": "windows", "service": if is_bruteforce || is_sacl_4663 || event_id == 1102 { "security" } else { "system" }}),
            json!({"EventID": if event_id > 0 { event_id } else { 4625 }}),
            json!([{
                "call": "sys_execve",
                "syscall": true,
                "args": [{"index": 0, "type": "string"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Postfix", "values": ["/journalctl", "/auditctl", "/shred"]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]),
        )
    };

    let sysmon_xml_snippet = build_sysmon_rulegroup(&format!("Tracebox-EventID-{event_id}"), &sysmon_blocks);
    let tet_doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": slugify_k8s(&format!("tracebox-eventlog-{}", if event_id > 0 { event_id.to_string() } else { subject_id.to_string() }), 52),
            "annotations": {
                "tracebox.dev/subject-type": "eventlog",
                "tracebox.dev/windows-event-id": event_id.to_string(),
                "tracebox.dev/source": source
            }
        },
        "spec": { "kprobes": tet_kprobes }
    });
    let generated_tetragon_yaml = to_yaml_string(&tet_doc);

    let tags: BTreeSet<String> = mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect();
    let sig_doc = json!({
        "title": format!("tracebox — Windows Event ID {event_id} ({source}) Detection"),
        "id": deterministic_uuid(&format!("tracebox-v5:eventlog:{source}:{event_id}:{subject_id}")),
        "status": "experimental",
        "description": format!("Detects Windows {source} Event ID {event_id} pattern observed on {host}."),
        "author": "tracebox v1 AI Threat Hunter",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": sig_logsource,
        "detection": {"selection": sig_selection, "condition": "selection"},
        "falsepositives": ["Signed IT administration scripts or scheduled Windows Update service installations"],
        "level": sigma_level(&risk_level)
    });
    let generated_sigma_yaml = to_yaml_string(&sig_doc);

    let recommended_actions = vec![
        format!("[Host Immediate] Execute the generated PowerShell triage snippet on {host} to inspect full Event ID {event_id} context and verify sibling processes."),
        "[Host Hardening] Ensure PowerShell Script Block Logging (4104), Defender Tamper Protection, and Sysmon 4.90 are actively enforcing.".to_string(),
        "[Enterprise Fleet] Forward PowerShell/Defender/System/Security channels to Microsoft Sentinel or Splunk ES with Sigma alert correlation and Velociraptor live collection.".to_string(),
        "[Compliance] Retain immutable event-log evidence to satisfy ACSC Essential Eight Event Logging (ML2/ML3) and APRA CPS 234 forensic auditability.".to_string(),
    ];

    DossierCore {
        executive_summary,
        technical_findings: findings,
        mitre_attack_mapping: mitre_mapping,
        oaic_ndb_assessment: oaic,
        recommended_actions,
        windows_firewall_ps1,
        sysmon_xml_snippet,
        generated_tetragon_yaml,
        generated_sigma_yaml,
        enterprise_translation: build_enterprise_translation(&[
            "eventlog_siem",
            "runtime_edr",
            "firewall_segmentation",
            "canary_watchdog",
            "audit_worm",
        ]),
    }
}

fn investigate_detection(subject_id: &str, ctx: &Map<String, Value>) -> DossierCore {
    let host = ctx_str(ctx, &["hostname"], "LOCAL-HOST");
    let kind = ctx_str(ctx, &["kind", "detection_type", "type", "category"], "detection")
        .to_ascii_lowercase();
    let title = ctx_str(ctx, &["title"], &format!("Live Host Detection ({subject_id})"));
    let detail = ctx_str(ctx, &["detail", "summary", "description"], "");
    let severity = ctx_str(ctx, &["severity"], "HIGH").to_ascii_uppercase();
    let ts = ctx_str(ctx, &["timestamp", "ts"], &utc_now_iso());
    let risk_score = ctx_f64(
        ctx,
        &["risk_score"],
        if matches!(severity.as_str(), "CRITICAL" | "HIGH") { 75.0 } else { 45.0 },
    );

    // Delegate cleanly to EventLog or IP specialized engines when telemetry matches
    if matches!(kind.as_str(), "powershell_log" | "defender_log" | "eventlog")
        && (ctx.contains_key("event_id") || ctx.contains_key("source"))
    {
        return investigate_eventlog(subject_id, ctx);
    }

    let combined_text = format!("{title} {detail}");
    let target_id_str = ctx_str(ctx, &["target_id"], subject_id);
    let ip_search_haystack = format!("{combined_text} {target_id_str}");
    let ip_match = ipv4_regex().captures(&ip_search_haystack);
    if kind == "netpulse_alert"
        || target_id_str.to_ascii_lowercase().starts_with("remote:")
        || (ip_match.is_some()
            && !ctx.contains_key("file_path")
            && !ctx.contains_key("exposure")
            && !ctx.contains_key("entropy")
            && !ctx.contains_key("kill_latency_ms")
            && !ctx.contains_key("reflective_pe_detected")
            && !ctx.contains_key("rule_id")
            && !ctx.contains_key("taints")
            && !ctx.contains_key("is_new_drift"))
    {
        let mut ip_ctx = ctx.clone();
        if !ip_ctx.contains_key("ip") {
            if let Some(caps) = ip_match {
                if let Some(m) = caps.get(1) {
                    ip_ctx.insert("ip".to_string(), json!(m.as_str()));
                }
            }
        }
        if ip_ctx.contains_key("ip") || ip_ctx.contains_key("remote_ip") {
            let ip_id = ctx_str(&ip_ctx, &["ip", "remote_ip"], subject_id);
            return investigate_ip(&ip_id, &ip_ctx);
        }
    }

    let title_detail_lower = format!("{kind} {title} {detail}").to_ascii_lowercase();

    // 1. CANARY VAULT TRIP
    let file_path_ctx = ctx_str(ctx, &["file_path", "canary_path", "object_name"], "");
    if kind == "canary_trip"
        || kind == "canary"
        || title_detail_lower.contains("canary")
        || file_path_ctx.to_ascii_lowercase().contains("tracebox-canary")
    {
        let file_path = if file_path_ctx.is_empty() {
            r"%USERPROFILE%\Documents\Tracebox-Canary\2026_Client_Portfolio_Export_CANARY.csv".to_string()
        } else {
            file_path_ctx
        };
        let file_name = basename_win(&file_path);
        let event_type = ctx_str(ctx, &["event_type"], "modified");
        let recent_procs = ctx_str_list(ctx, &["recent_active_processes"]);
        let pid = ctx_u64(ctx, &["pid"], 0) as u32;
        let proc_name = ctx_str(ctx, &["process_name"], "");

        let mut mitre_bucket = BTreeMap::new();
        add_mitre(&mut mitre_bucket, "T1083", format!("Windows ReadDirectoryChangesW / SACL 4663 detected '{event_type}' access to decoy file '{file_path}' on {host} at {ts}."));
        add_mitre(&mut mitre_bucket, "T1005", format!("Unauthorized collection attempt targeting high-value decoy '{file_name}' inside Tracebox-Canary."));
        if !proc_name.is_empty() || !recent_procs.is_empty() {
            let p_desc = if !recent_procs.is_empty() {
                recent_procs.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            } else {
                format!("{proc_name} (PID {pid})")
            };
            add_mitre(&mut mitre_bucket, "T1059", format!("Correlated active host process(es) during canary trip: {p_desc}."));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let findings = vec![
            format!("OS Kernel Tripwire Fired: Event '{event_type}' on real decoy file '{file_path}' at {ts} on {host}."),
            format!("Detection metadata: ID '{subject_id}', title '{title}', severity {severity}, risk {:.0}/100.", risk_score.max(95.0)),
            format!(
                "Correlated active processes snapshot: {}.",
                if !recent_procs.is_empty() {
                    recent_procs.join(", ")
                } else if !proc_name.is_empty() {
                    format!("{proc_name} (PID {pid})")
                } else {
                    "Captured via runtime process snapshot at trip timestamp".to_string()
                }
            ),
            "Zero real client data compromised: Tracebox-Canary files contain 100% synthetic honey-tokens engineered for zero-false-positive intrusion detection.".to_string(),
        ];

        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: "HIGH".to_string(),
            rationale: format!(
                "NOT LIKELY NOTIFIABLE (Decoy Tripwire / Privacy Act 1988 s 26WF Early Warning): The accessed file '{file_name}' \
                 in Tracebox-Canary contains zero real customer personal information. However, an active actor or unauthorized process \
                 is enumerating local sensitive folders on {host}; immediately verify no non-canary client folders were touched and retain the SHA-256 audit ledger."
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };

        let executive_summary = format!(
            "CRITICAL Canary Vault Tripwire ({subject_id}) on {host}: real Windows filesystem '{event_type}' event detected on decoy '{file_path}' at {ts}. {}Zero production PII exposed (synthetic honey-token); immediate endpoint containment and process sweep recommended.",
            if recent_procs.is_empty() { String::new() } else { format!("Active processes at trip time: {}. ", recent_procs.iter().take(3).cloned().collect::<Vec<_>>().join(", ")) }
        );

        let safe_path = to_powershell_env_path(&ps_safe(&file_path, 220));
        let safe_dir = to_powershell_env_path(
            &file_path
                .rsplit_once('\\')
                .map(|(d, _)| ps_safe(d, 200))
                .unwrap_or_else(|| CANARY_VAULT_PATH.to_string()),
        );
        let windows_firewall_ps1 = [
            format!("# tracebox v2 — Canary Vault Trip Containment ({})", ps_safe(&file_name, 80)),
            format!("Get-FileHash -Path \"{safe_path}\" -Algorithm SHA256 -ErrorAction SilentlyContinue"),
            format!("# Audit processes created in the last 5 minutes and external sockets on {}:", ps_safe(&host, 64)),
            "Get-Process | Where-Object { $_.StartTime -gt (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path, StartTime".to_string(),
            "Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch \"^(127\\.|192\\.168\\.|10\\.|::1)\" } | Format-Table -AutoSize".to_string(),
            format!("# Verify ACL & SACL audit rule on Canary Vault directory ({safe_dir}):"),
            format!("icacls \"{safe_dir}\""),
        ]
        .join("\n");

        let sysmon_xml_snippet = build_sysmon_rulegroup(
            "Tracebox-CanaryVault",
            &[
                format!("  <FileCreate onmatch=\"include\">\n    <TargetFilename condition=\"contains\">{}</TargetFilename>\n  </FileCreate>", xml_escape(&file_name)),
                "  <ProcessCreate onmatch=\"include\">\n    <CommandLine condition=\"contains\">Tracebox-Canary</CommandLine>\n  </ProcessCreate>".to_string(),
            ],
        );

        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {
                "name": slugify_k8s(&format!("tracebox-canary-{subject_id}"), 52),
                "annotations": {
                    "tracebox.dev/subject-type": "detection",
                    "tracebox.dev/kind": "canary_trip",
                    "tracebox.dev/canary-file": file_name
                }
            },
            "spec": {
                "kprobes": [{
                    "call": "security_file_open",
                    "syscall": false,
                    "args": [{"index": 0, "type": "file"}],
                    "selectors": [{
                        "matchArgs": [{"index": 0, "operator": "Postfix", "values": [file_name, "Tracebox-Canary"]}],
                        "matchActions": [{"action": "Sigkill"}]
                    }]
                }]
            }
        });
        let sig_doc = json!({
            "title": format!("tracebox — Canary Vault Decoy File Access ({file_name})"),
            "id": deterministic_uuid(&format!("tracebox-v5:canary:{file_name}")),
            "status": "experimental",
            "description": format!("Triggers critical alert on any process accessing decoy canary file '{file_path}' on {host}."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": ["attack.discovery", "attack.t1083", "attack.collection", "attack.t1005"],
            "logsource": {"category": "file_event", "product": "windows"},
            "detection": {"selection": {"TargetFilename|contains": ["Tracebox-Canary", file_name]}, "condition": "selection"},
            "falsepositives": ["Intentional tracebox canary verification probe"],
            "level": "critical"
        });

        return DossierCore {
            executive_summary,
            technical_findings: findings,
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Inspect and suspend/terminate any unauthorized process accessing '{file_path}' via tracebox Runtime EDR."),
                "[Host Forensics] Check NetPulse 3D live egress and Windows Event Logs within +/- 5 minutes of the canary trip for staging or exfiltration.".to_string(),
                "[Enterprise Fleet] Mirror this control across SharePoint, file shares, and SQL vaults using Thinkst Canary / Microsoft Defender Deception + Cilium Tetragon security_file_open Sigkill.".to_string(),
                "[Compliance] Archive the verified SHA-256 audit entry proving rapid intrusion detection before production client data was touched (APRA CPS 234 & Privacy Act s 26WF).".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "canary_watchdog",
                "runtime_edr",
                "eventlog_siem",
                "network_ndr",
                "audit_worm",
            ]),
        };
    }

    // 2. FRONTIER v3/v5: MEMORY INJECTION / UNBACKED RWX / REFLECTIVE PE
    let reflective_pe = ctx_bool(ctx, &["reflective_pe_detected", "has_pe_header"]);
    let rwx_count = ctx_u64(ctx, &["unbacked_rwx_regions", "unbacked_exec_regions"], 0);
    if matches!(kind.as_str(), "memory_rwx" | "reflective_pe" | "memory_injection" | "memory")
        || reflective_pe
        || rwx_count > 0
        || title_detail_lower.contains("reflective pe")
        || title_detail_lower.contains("unbacked rwx")
    {
        let pid = ctx_u64(ctx, &["pid"], 0) as u32;
        let proc_name = ctx_str(ctx, &["process_name", "name"], "injected-process.exe");
        let base_addr = ctx_str(ctx, &["base_address"], "0x00000000");
        let yara_ram = ctx_str_list(ctx, &["yara_ram_matches"]);
        let was_blocked = ctx_bool(ctx, &["blocked", "killed"])
            || title_detail_lower.contains("killed")
            || title_detail_lower.contains("suspended");
        let risk_level = "CRITICAL".to_string();

        let mut mitre_bucket = BTreeMap::new();
        add_mitre(&mut mitre_bucket, "T1055", format!("Pure-Rust Win32 VirtualQueryEx detected {rwx_count} unbacked private RWX/executable memory region(s) in {proc_name} (PID {pid}) on {host}."));
        if reflective_pe || title_detail_lower.contains("reflective pe") {
            add_mitre(&mut mitre_bucket, "T1620", format!("In-memory MZ/PE header discovered in unbacked private RAM ({base_addr}) inside {proc_name} (PID {pid}) — indicative of Reflective DLL/PE injection."));
        }
        if !yara_ram.is_empty() {
            add_mitre(&mut mitre_bucket, "T1027", format!("Fileless in-RAM YARA-X signature match ({}) directly inside private executable memory of PID {pid}.", yara_ram.join(", ")));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let mut findings = vec![
            format!("Live Memory Injection Finding [{severity}]: {title} on {host} at {ts}."),
            format!("Target process: {proc_name} (PID {pid}), unbacked RWX/exec regions={rwx_count}, reflective_pe_detected={reflective_pe}, base_address={base_addr}."),
            "Fileless defense note: Unbacked MEM_PRIVATE executable regions have no backing binary on disk via K32GetMappedFileNameW, bypassing traditional on-disk AV.".to_string(),
        ];
        if !yara_ram.is_empty() {
            findings.push(format!("IN-RAM YARA-X MATCH: Triggered rule(s) [{}] directly on live memory buffer.", yara_ram.join(", ")));
        }
        if !detail.is_empty() {
            findings.push(format!("Memory scanner detail: {detail}"));
        }

        let likely_notifiable = !was_blocked && ctx_bool(ctx, &["confirmed_exfil"]);
        let oaic = OaicAssessment {
            likely_notifiable,
            risk_level: risk_level.clone(),
            rationale: if was_blocked {
                format!("NOT LIKELY NOTIFIABLE (Privacy Act 1988 s 26WF Containment): Fileless memory injection in {proc_name} (PID {pid}) was contained before confirmed PII egress. Preserve memory forensics & SHA-256 audit proof for APRA CPS 234.")
            } else {
                format!("ELEVATED ASSESSMENT REQUIRED (APRA CPS 234 / OAIC NDB): Active fileless code injection inside {proc_name} (PID {pid}) on {host}. Suspend PID {pid} immediately to preserve volatile RAM, dump memory, and confirm zero outbound PII exfiltration.")
            },
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: if likely_notifiable {
                vec!["ACSC".to_string(), "OAIC".to_string(), "APRA".to_string()]
            } else {
                vec!["ACSC".to_string(), "APRA".to_string()]
            },
        };

        let safe_proc = ps_label(&proc_name, 40);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — Fileless Memory Injection Triage for {safe_proc} (PID {pid})"),
            format!("Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path, StartTime"),
            format!("Get-NetTCPConnection -OwningProcess {pid} -ErrorAction SilentlyContinue | Format-Table -AutoSize"),
            "# Capture volatile process memory dump before terminating (Sysinternals ProcDump or Task Manager):".to_string(),
            format!("Stop-Process -Id {pid} -Force -Confirm:$false"),
        ]
        .join("\n");

        let base_bin = basename_win(&proc_name);
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-MemoryInjection-{base_bin}"),
            &[
                format!("  <CreateRemoteThread onmatch=\"include\">\n    <TargetImage condition=\"end with\">\\{}</TargetImage>\n  </CreateRemoteThread>", xml_escape(&base_bin)),
                format!("  <ProcessAccess onmatch=\"include\">\n    <TargetImage condition=\"end with\">\\{}</TargetImage>\n  </ProcessAccess>", xml_escape(&base_bin)),
            ],
        );

        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {
                "name": slugify_k8s(&format!("tracebox-mem-rwx-{pid}"), 52),
                "annotations": {
                    "tracebox.dev/subject-type": "detection",
                    "tracebox.dev/kind": "memory_injection",
                    "tracebox.dev/pid": pid.to_string()
                }
            },
            "spec": {
                "kprobes": [{
                    "call": "sys_memfd_create",
                    "syscall": true,
                    "args": [{"index": 0, "type": "string"}],
                    "selectors": [{"matchActions": [{"action": "Sigkill"}]}]
                }]
            }
        });
        let sig_doc = json!({
            "title": format!("tracebox — Fileless Memory Injection / Reflective PE ({base_bin})"),
            "id": deterministic_uuid(&format!("tracebox-v5:memory:{subject_id}:{base_bin}")),
            "status": "experimental",
            "description": format!("Detects unbacked RWX / Reflective PE injection targeting {base_bin} on {host}."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": ["attack.defense_evasion", "attack.t1055", "attack.t1620"],
            "logsource": {"category": "create_remote_thread", "product": "windows"},
            "detection": {"selection": {"TargetImage|endswith": [format!("\\{base_bin}")]}, "condition": "selection"},
            "falsepositives": ["Verified JIT runtimes excluded by tracebox JIT allowlist"],
            "level": "critical"
        });

        return DossierCore {
            executive_summary: format!(
                "CRITICAL Fileless Memory Injection Detection ({subject_id}) on {host}: {proc_name} (PID {pid}) contains {rwx_count} unbacked RWX/executable RAM region(s){}{}. Mapped to T1055 / T1620.",
                if reflective_pe { " with embedded Reflective MZ/PE header" } else { "" },
                if yara_ram.is_empty() { String::new() } else { format!(" and in-RAM YARA-X hit(s): {}", yara_ram.join(", ")) }
            ),
            technical_findings: findings,
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Suspend PID {pid} ({proc_name}) in tracebox Runtime EDR to freeze volatile shellcode without losing memory artifacts, then terminate."),
                "[Host Forensics] Inspect Causal Provenance parent chain and NetPulse outbound sockets associated with PID to identify the initial loader.".to_string(),
                "[Enterprise Fleet] Enable Windows HVCI (Memory Integrity), ETW-TI memory protection, and Cilium Tetragon memfd/mprotect enforcement.".to_string(),
                "[Compliance] Record memory-containment proof in the SHA-256 audit ledger per APRA CPS 234.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "memory_yarax",
                "runtime_edr",
                "provenance_sigma",
                "eventlog_siem",
                "audit_worm",
            ]),
        };
    }

    // 3. FRONTIER v3/v5: YARA-X FILE / IN-RAM MATCH
    let yara_rule = ctx_str(ctx, &["rule", "yara_rule"], "");
    if matches!(kind.as_str(), "yarax" | "yara_x" | "yara_ram" | "yara")
        || !yara_rule.is_empty()
        || title_detail_lower.contains("yara-x")
        || title_detail_lower.contains("yarax")
    {
        let rule_name = if yara_rule.is_empty() { "Tracebox_YaraX_Rule".to_string() } else { yara_rule };
        let target_file = ctx_str(ctx, &["file_path", "target"], "memory://live-buffer");
        let pid = ctx_u64(ctx, &["pid"], 0) as u32;
        let mitre_raw = ctx_str(ctx, &["mitre", "mitre_hint"], "T1027");
        let risk_level = risk_level_from_score(risk_score.max(88.0), &severity);

        let mut mitre_bucket = BTreeMap::new();
        for m in mitre_id_regex().find_iter(&mitre_raw) {
            add_mitre(&mut mitre_bucket, m.as_str(), format!("VirusTotal YARA-X rule '{rule_name}' matched target '{target_file}' on {host}."));
        }
        if mitre_bucket.is_empty() {
            add_mitre(&mut mitre_bucket, "T1027", format!("VirusTotal YARA-X rule '{rule_name}' matched '{target_file}' (PID {pid}) on {host}."));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let findings = vec![
            format!("YARA-X Rule Triggered: '{rule_name}' (severity {severity}) on target '{target_file}' at {ts}."),
            format!("Process correlation: PID {pid} on {host}; MITRE tag '{mitre_raw}'."),
            if !detail.is_empty() { format!("Scanner evidence: {detail}") } else { "Deterministic byte-level signature match via native Rust yara-x engine.".to_string() },
        ];
        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!(
                "NOT CURRENTLY NOTIFIABLE (Pre-Exfiltration Signature Detection): YARA-X matched '{rule_name}' on '{target_file}'. \
                 Quarantine binary/process immediately and verify zero production client PII left {host} to preserve Privacy Act s 26WF posture."
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };
        let safe_target = ps_safe(&target_file, 200);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — YARA-X Artifact Quarantine ({})", ps_safe(&rule_name, 64)),
            format!("if (Test-Path \"{safe_target}\") {{ Get-FileHash -Path \"{safe_target}\" -Algorithm SHA256 }}"),
            if pid > 0 { format!("Stop-Process -Id {pid} -Force -Confirm:$false") } else { "# Inspect running processes matching matched binary path:".to_string() },
        ].join("\n");
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-YaraX-{rule_name}"),
            &[format!("  <FileCreate onmatch=\"include\">\n    <TargetFilename condition=\"contains\">{}</TargetFilename>\n  </FileCreate>", xml_escape(&basename_win(&target_file)))],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {
                "name": slugify_k8s(&format!("tracebox-yarax-{rule_name}"), 52),
                "annotations": {"tracebox.dev/yara-rule": rule_name}
            },
            "spec": {"kprobes": [{
                "call": "sys_execve",
                "syscall": true,
                "args": [{"index": 0, "type": "string"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Postfix", "values": [format!("/{}", basename_win(&target_file))]}],
                    "matchActions": [{"action": "Sigkill"}]
                }]
            }]}
        });
        let sig_doc = json!({
            "title": format!("tracebox — YARA-X Match ({rule_name})"),
            "id": deterministic_uuid(&format!("tracebox-v5:yarax:{rule_name}:{target_file}")),
            "status": "experimental",
            "description": format!("Correlates YARA-X hit '{rule_name}' on '{target_file}' ({host})."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect::<Vec<_>>(),
            "logsource": {"category": "file_event", "product": "windows"},
            "detection": {"selection": {"TargetFilename|contains": [basename_win(&target_file)]}, "condition": "selection"},
            "falsepositives": ["Security research samples inside authorized lab folders"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!(
                "YARA-X Threat Detection ({subject_id}) on {host}: rule '{rule_name}' matched '{target_file}' (PID {pid}) [Risk {risk_level}]. Immediate quarantine & binary hash blocking recommended."
            ),
            technical_findings: findings,
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Quarantine '{target_file}' and terminate PID {pid} if active."),
                "[Host Forensics] Submit SHA-256 hash to Abuse.ch MalwareBazaar / VirusTotal and audit parent lineage.".to_string(),
                "[Enterprise Fleet] Push YARA-X rule and SHA-256 IOC across CrowdStrike / Defender for Endpoint / WDAC deny policies.".to_string(),
                "[Compliance] Archive signed audit trail per APRA CPS 234.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "memory_yarax",
                "runtime_edr",
                "provenance_sigma",
                "audit_worm",
            ]),
        };
    }

    // 4. FRONTIER v3/v5: CAUSAL PROVENANCE MULTI-HOP TAINTED CHAIN
    let taints = ctx_str_list(ctx, &["taints"]);
    let hop_count = ctx_u64(ctx, &["hop_count"], 0);
    if matches!(kind.as_str(), "provenance" | "tainted_chain" | "provenance_chain")
        || (!taints.is_empty() && hop_count > 0)
        || title_detail_lower.contains("provenance")
        || title_detail_lower.contains("tainted chain")
    {
        let root_proc = ctx_str(ctx, &["root_process", "process_name"], "unknown-root.exe");
        let rarity = ctx_f64(ctx, &["rarity_score"], 0.85);
        let risk_level = risk_level_from_score(risk_score.max(85.0), &severity);
        let has_egress = taints.iter().any(|t| t.eq_ignore_ascii_case("EXTERNAL_EGRESS"));
        let has_canary = taints.iter().any(|t| t.eq_ignore_ascii_case("CANARY_TAINT"));
        let was_blocked = ctx_bool(ctx, &["blocked", "killed"]);

        let mut mitre_bucket = BTreeMap::new();
        if has_canary {
            add_mitre(&mut mitre_bucket, "T1005", format!("Provenance chain rooted at {root_proc} propagated CANARY_TAINT across {hop_count} hops (NoDoze rarity {rarity:.2})."));
        }
        if taints.iter().any(|t| t.eq_ignore_ascii_case("LOLBIN_SPAWN")) {
            add_mitre(&mut mitre_bucket, "T1059", format!("Suspicious LOLBin child execution chain rooted at {root_proc} on {host}."));
        }
        if taints.iter().any(|t| t.eq_ignore_ascii_case("REFLECTIVE_PE") || t.eq_ignore_ascii_case("MEMORY_RWX")) {
            add_mitre(&mut mitre_bucket, "T1055", format!("Multi-hop chain rooted at {root_proc} exhibited in-memory RWX/Reflective PE taint."));
        }
        if has_egress {
            add_mitre(&mut mitre_bucket, "T1041", format!("Tainted provenance chain rooted at {root_proc} reached external network egress on {host}."));
        }
        if mitre_bucket.is_empty() {
            add_mitre(&mut mitre_bucket, "T1059", format!("Causal provenance multi-hop tainted chain ({hop_count} hops, rarity {rarity:.2}) rooted at {root_proc}."));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let likely_notifiable = !was_blocked && has_egress && !has_canary && risk_score >= 80.0;
        let oaic = OaicAssessment {
            likely_notifiable,
            risk_level: risk_level.clone(),
            rationale: if likely_notifiable {
                format!("ESCALATE TO OAIC NDB & APRA CPS 234: Multi-hop tainted provenance chain rooted at {root_proc} reached unblocked EXTERNAL_EGRESS ({hop_count} hops). Contain immediately and assess whether client PII left {host}.")
            } else {
                format!("NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: Provenance chain rooted at {root_proc} ({} taints) flagged early in the kill chain without confirmed production PII disclosure.", taints.len())
            },
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: if likely_notifiable {
                vec!["ACSC".to_string(), "OAIC".to_string(), "APRA".to_string()]
            } else {
                vec!["ACSC".to_string()]
            },
        };

        let base_bin = basename_win(&root_proc);
        let safe_stem = ps_label(&strip_exe_suffix(&base_bin), 40);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — Causal Provenance Chain Containment (Root: {safe_stem})"),
            format!("Get-CimInstance Win32_Process | Where-Object {{ $_.Name -eq \"{}\" }} | Select-Object ProcessId, ParentProcessId, CommandLine", ps_safe(&base_bin, 60)),
            "Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch \"^(127\\.|192\\.168\\.|10\\.|::1)\" } | Format-Table -AutoSize".to_string(),
        ].join("\n");
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-Provenance-{base_bin}"),
            &[format!("  <ProcessCreate onmatch=\"include\">\n    <ParentImage condition=\"end with\">\\{}</ParentImage>\n  </ProcessCreate>", xml_escape(&base_bin))],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {
                "name": slugify_k8s(&format!("tracebox-prov-{base_bin}"), 52),
                "annotations": {"tracebox.dev/taints": taints.join(",")}
            },
            "spec": {"kprobes": [{
                "call": "sys_execve",
                "syscall": true,
                "args": [{"index": 0, "type": "string"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Postfix", "values": [format!("/{}", strip_exe_suffix(&base_bin).to_ascii_lowercase())]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]}
        });
        let sig_doc = json!({
            "title": format!("tracebox — Multi-Hop Tainted Provenance Chain ({base_bin})"),
            "id": deterministic_uuid(&format!("tracebox-v5:provenance:{subject_id}:{base_bin}")),
            "status": "experimental",
            "description": format!("Detects multi-hop tainted lineage rooted at {base_bin} ({hop_count} hops, taints: {}).", taints.join(", ")),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect::<Vec<_>>(),
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"selection": {"ParentImage|endswith": [format!("\\{base_bin}")]}, "condition": "selection"},
            "falsepositives": ["Authorized software updaters spawning child scripts"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!(
                "Causal Provenance Tainted Chain ({subject_id}) on {host}: root process '{root_proc}' propagated [{}] across {hop_count} hop(s) (NoDoze rarity {rarity:.2}, risk {risk_level}). {}",
                taints.join(", "),
                truncate_str(&detail, 140)
            ),
            technical_findings: vec![
                format!("Causal chain root: '{root_proc}', hop_count={hop_count}, NoDoze inverse-frequency rarity={rarity:.2}."),
                format!("Propagated taint tags: [{}].", taints.join(", ")),
                if !detail.is_empty() { format!("Chain narrative: {detail}") } else { "Multi-hop forward taint correlation across Sysmon, SACL 4663, memory, and socket graphs.".to_string() },
            ],
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Contain the entire process tree descending from '{root_proc}' on {host}."),
                "[Host Forensics] Export causal graph edges and inspect all destination IPs/files touched downstream.".to_string(),
                "[Enterprise Fleet] Mirror attack-graph taint correlation in Microsoft Sentinel / CrowdStrike XDR.".to_string(),
                "[Compliance] Archive provenance graph evidence in SHA-256 audit ledger per APRA CPS 234.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "provenance_sigma",
                "runtime_edr",
                "memory_yarax",
                "network_ndr",
                "audit_worm",
            ]),
        };
    }

    // 5. FRONTIER v3/v5: LIVE SIGMA RULE HIT
    let sigma_title = ctx_str(ctx, &["rule_title"], "");
    if matches!(kind.as_str(), "sigma" | "sigma_hit")
        || !sigma_title.is_empty()
        || ctx.contains_key("rule_id")
    {
        let r_id = ctx_str(ctx, &["rule_id"], subject_id);
        let r_title = if sigma_title.is_empty() { title.clone() } else { sigma_title };
        let proc_name = ctx_str(ctx, &["process_name"], "host-process");
        let pid = ctx_u64(ctx, &["pid"], 0) as u32;
        let mitre_tags = ctx_str_list(ctx, &["mitre", "mitre_techniques"]);
        let risk_level = risk_level_from_score(risk_score.max(78.0), &severity);

        let mut mitre_bucket = BTreeMap::new();
        for tag in &mitre_tags {
            for m in mitre_id_regex().find_iter(&tag.to_ascii_uppercase()) {
                add_mitre(&mut mitre_bucket, m.as_str(), format!("Live Sigma rule '{r_title}' ({r_id}) matched on {host} involving {proc_name} (PID {pid})."));
            }
        }
        if mitre_bucket.is_empty() {
            add_mitre(&mut mitre_bucket, "T1059", format!("Live Sigma rule '{r_title}' ({r_id}) triggered on {host}: {}.", truncate_str(&detail, 140)));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!(
                "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: Sigma detection '{r_title}' ({r_id}) indicates suspicious \
                 behavioral activity on {host} without confirmed disclosure of customer personal information. Triage PID {pid} and correlate with NetPulse egress."
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };
        let base_bin = basename_win(&proc_name);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — Sigma Hit Triage ({})", ps_safe(&r_title, 72)),
            if pid > 0 {
                format!("Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path")
            } else {
                format!("Get-Process -Name \"{}\" -ErrorAction SilentlyContinue", ps_label(&strip_exe_suffix(&base_bin), 40))
            },
        ].join("\n");
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-Sigma-{r_id}"),
            &[format!("  <ProcessCreate onmatch=\"include\">\n    <Image condition=\"end with\">\\{}</Image>\n  </ProcessCreate>", xml_escape(&base_bin))],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {"name": slugify_k8s(&format!("tracebox-sigma-{r_id}"), 52)},
            "spec": {"kprobes": [{
                "call": "sys_execve",
                "syscall": true,
                "args": [{"index": 0, "type": "string"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Postfix", "values": [format!("/{}", strip_exe_suffix(&base_bin).to_ascii_lowercase())]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]}
        });
        let sig_doc = json!({
            "title": r_title,
            "id": deterministic_uuid(&format!("tracebox-v5:sigma:{r_id}")),
            "status": "experimental",
            "description": format!("Correlated Sigma detection hit ({r_id}) on {host}: {}", truncate_str(&detail, 140)),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect::<Vec<_>>(),
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"selection": {"Image|endswith": [format!("\\{base_bin}")]}, "condition": "selection"},
            "falsepositives": ["Authorized administrative tooling"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!("Live Sigma Rule Hit [{severity}]: '{r_title}' (rule {r_id}) matched on {host} involving {proc_name} (PID {pid}). {}", truncate_str(&detail, 140)),
            technical_findings: vec![
                format!("Sigma rule metadata: id='{r_id}', title='{r_title}', level='{severity}'."),
                format!("Matched subject: process '{proc_name}' (PID {pid}) on {host} at {ts}."),
                if !detail.is_empty() { format!("Event summary: {detail}") } else { "Evaluated in pure-Rust live Sigma AST engine.".to_string() },
            ],
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Inspect process {proc_name} (PID {pid}) and verify command-line legitimacy."),
                "[Enterprise Fleet] Synchronize this Sigma rule into Microsoft Sentinel / Splunk ES detection-as-code repo.".to_string(),
                "[Compliance] Retain correlation evidence in SHA-256 audit ledger per APRA CPS 234.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "provenance_sigma",
                "eventlog_siem",
                "runtime_edr",
                "audit_worm",
            ]),
        };
    }

    // 6. FRONTIER v3/v5: ASEP PERSISTENCE DRIFT
    let is_drift = ctx_bool(ctx, &["is_new_drift"]);
    if matches!(kind.as_str(), "persistence" | "asep_drift" | "asep")
        || is_drift
        || title_detail_lower.contains("asep")
        || title_detail_lower.contains("persistence drift")
    {
        let entry_name = ctx_str(ctx, &["name", "entry_name"], subject_id);
        let location = ctx_str(ctx, &["location"], r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run");
        let command = ctx_str(ctx, &["command", "cmdline"], "");
        let category = ctx_str(ctx, &["category"], "RegistryRun");
        let risk_level = risk_level_from_score(risk_score.max(72.0), &severity);

        let mut mitre_bucket = BTreeMap::new();
        let loc_l = location.to_ascii_lowercase();
        if loc_l.contains("image file execution options") || category.eq_ignore_ascii_case("ifeo") {
            add_mitre(&mut mitre_bucket, "T1546.012", format!("IFEO Debugger persistence hijack '{entry_name}' detected at '{location}' -> '{command}'."));
        } else if loc_l.contains("task") || category.to_ascii_lowercase().contains("task") {
            add_mitre(&mut mitre_bucket, "T1053.005", format!("New scheduled task persistence drift '{entry_name}' on {host}: '{command}'."));
        } else if loc_l.contains("services") || category.to_ascii_lowercase().contains("service") {
            add_mitre(&mut mitre_bucket, "T1543.003", format!("Auto-start Windows service persistence drift '{entry_name}' at '{location}': '{command}'."));
        } else {
            add_mitre(&mut mitre_bucket, "T1547.001", format!("Windows Autostart (ASEP) drift '{entry_name}' added at '{location}' launching '{}'.", truncate_str(&command, 120)));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!(
                "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: Unauthorized persistence entry '{entry_name}' at '{location}' \
                 represents a foothold establishment event with zero confirmed customer PII exfiltration. Remove unauthorized ASEP and re-lock baseline."
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };
        let safe_loc = ps_safe(&location, 180);
        let safe_entry = ps_safe(&entry_name, 80);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — Windows ASEP Persistence Drift Audit ({safe_entry})"),
            format!("# Inspect autostart location: {safe_loc}"),
            format!("Get-ItemProperty -Path \"Registry::{safe_loc}\" -Name \"{safe_entry}\" -ErrorAction SilentlyContinue"),
            format!("# Remove unauthorized entry after verification:\n# Remove-ItemProperty -Path \"Registry::{safe_loc}\" -Name \"{safe_entry}\""),
        ].join("\n");
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-ASEP-{entry_name}"),
            &[format!("  <RegistryEvent onmatch=\"include\">\n    <TargetObject condition=\"contains\">{}</TargetObject>\n  </RegistryEvent>", xml_escape(&entry_name))],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {"name": slugify_k8s(&format!("tracebox-asep-{entry_name}"), 52)},
            "spec": {"kprobes": [{
                "call": "security_file_open",
                "syscall": false,
                "args": [{"index": 0, "type": "file"}],
                "selectors": [{
                    "matchArgs": [{"index": 0, "operator": "Prefix", "values": ["/etc/systemd/system/", "/etc/cron"]}],
                    "matchActions": [{"action": "Post"}]
                }]
            }]}
        });
        let sig_doc = json!({
            "title": format!("tracebox — ASEP Persistence Drift ({entry_name})"),
            "id": deterministic_uuid(&format!("tracebox-v5:asep:{location}:{entry_name}")),
            "status": "experimental",
            "description": format!("Detects persistence drift '{entry_name}' at '{location}' on {host}."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect::<Vec<_>>(),
            "logsource": {"category": "registry_set", "product": "windows"},
            "detection": {"selection": {"TargetObject|contains": [entry_name]}, "condition": "selection"},
            "falsepositives": ["Legitimate software installation adding a signed startup updater"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!("Windows ASEP Persistence Drift ({subject_id}) on {host}: new {category} entry '{entry_name}' at '{location}' executing '{}' [Risk {risk_level}].", truncate_str(&command, 120)),
            technical_findings: vec![
                format!("Persistence entry: '{entry_name}' ({category}) at '{location}'."),
                format!("Launch target: '{}'.", if command.is_empty() { "N/A" } else { &command }),
                format!("Baseline drift status: is_new_drift={is_drift}, risk {risk_score:.0}/100 ({risk_level})."),
            ],
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Verify Authenticode signature of '{command}'; remove '{entry_name}' from '{location}' if unauthorized."),
                "[Host Baseline] Re-lock the SHA-256 ASEP baseline once verified clean.".to_string(),
                "[Enterprise Fleet] Enforce Intune/GPO autorun baselines and Sysmon Event ID 13 registry monitoring.".to_string(),
                "[Compliance] Retain drift remediation audit entry per ACSC Essential Eight & APRA CPS 234.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "persistence_hardening",
                "eventlog_siem",
                "runtime_edr",
                "audit_worm",
            ]),
        };
    }

    // 7. DNS SHANNON ENTROPY / DGA / TUNNELING DETECTION
    if kind == "dns_entropy" || ctx.contains_key("entropy") || ctx.contains_key("dns_entropy") {
        let domain = ctx_str(ctx, &["domain", "entry", "query"], subject_id);
        let entropy = ctx_f64(ctx, &["entropy", "dns_entropy"], 3.9);
        let first_lbl_len = domain.split('.').next().map(str::len).unwrap_or(0);
        let label_len = ctx_u64(ctx, &["max_label_len", "label_length"], first_lbl_len as u64) as usize;
        let resolved_ips = ctx_str_list(ctx, &["resolved_ips"]);
        let resolved_ip = ctx_str(
            ctx,
            &["data", "resolved_ip", "ip"],
            resolved_ips.first().map(String::as_str).unwrap_or(""),
        );
        let ttl = ctx_u64(ctx, &["ttl", "TimeToLive"], 0);
        let risk_level = risk_level_from_score(
            risk_score.max(if entropy >= 4.0 { 78.0 } else { 58.0 }),
            &severity,
        );

        let mut mitre_bucket = BTreeMap::new();
        add_mitre(&mut mitre_bucket, "T1071.004", format!("Cached Windows DNS query '{domain}' on {host} exhibits Shannon entropy {entropy:.2} bits (label length {label_len})."));
        add_mitre(&mut mitre_bucket, "T1568.002", format!("High-entropy domain label in '{domain}' matches DGA / algorithmic domain generation characteristics."));
        if entropy >= 3.9 || label_len >= 24 {
            add_mitre(&mut mitre_bucket, "T1048.003", format!("Long high-entropy DNS label ({label_len} chars, {entropy:.2} bits) is consistent with covert DNS data exfiltration encoding."));
        }
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let findings = vec![
            format!(
                "Real Windows DNS cache entry: '{domain}' on {host}{}",
                if resolved_ip.is_empty() { ".".to_string() } else { format!(" -> resolved to {resolved_ip} (TTL {ttl}s).") }
            ),
            format!("Entropy forensics: Shannon entropy = {entropy:.2} bits/char, longest label length = {label_len} characters (threshold >= 3.8 bits / >= 18 chars)."),
            format!("Detection context: {} (risk {risk_score:.0}/100 — {risk_level}).", if detail.is_empty() { &title } else { &detail }),
            "Note: Some CDN/cloud telemetry subdomains use base32/UUID hashes; correlate with owning process and NetPulse UDP/53 volume before permanent sinkholing.".to_string(),
        ];

        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!(
                "NOT CURRENTLY NOTIFIABLE under Privacy Act 1988 Part IIIC: High-entropy DNS query '{domain}' ({entropy:.2} bits) \
                 indicates potential DGA or DNS tunneling reconnaissance without confirmed client PII payload exfiltration. \
                 Sinkhole domain via Windows NRPT / Protective DNS and inspect initiating process."
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };

        let safe_dom = ps_safe(&domain, 120);
        let mut ps_lines = vec![
            format!("# tracebox v1 — DNS Sinkhole & Outbound UDP/53 Guardrail for {safe_dom}"),
            format!("Get-DnsClientCache | Where-Object {{ $_.Entry -like \"*{safe_dom}*\" }} | Format-Table Entry, Data, TimeToLive -AutoSize"),
            "# Sinkhole suspicious domain locally via Windows NRPT (Name Resolution Policy Table):".to_string(),
            format!("Add-DnsClientNrptRule -Namespace \".{}\" -NameServers \"127.0.0.1\" -Comment \"Tracebox-Sinkhole\"", safe_dom.trim_start_matches('.')),
            "Clear-DnsClientCache".to_string(),
        ];
        if ipv4_regex().is_match(&resolved_ip) && !resolved_ip.contains(' ') {
            ps_lines.push(format!(
                "New-NetFirewallRule -DisplayName \"Tracebox-BlockDNSIP-{}\" -Direction Outbound -Action Block -RemoteAddress \"{}\" -Profile Any",
                ps_label(&resolved_ip, 32),
                ps_safe(&resolved_ip, 45)
            ));
        }
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-DNS-{}", truncate_str(&domain, 32)),
            &[format!("  <DnsQuery onmatch=\"include\">\n    <QueryName condition=\"contains\">{}</QueryName>\n  </DnsQuery>", xml_escape(&domain))],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {
                "name": slugify_k8s(&format!("tracebox-dns-entropy-{subject_id}"), 52),
                "annotations": {
                    "tracebox.dev/subject-type": "detection",
                    "tracebox.dev/kind": "dns_entropy",
                    "tracebox.dev/domain": domain,
                    "tracebox.dev/entropy": format!("{entropy:.2}")
                }
            },
            "spec": {"kprobes": [{
                "call": "tcp_connect",
                "syscall": false,
                "args": [{"index": 0, "type": "sock"}],
                "selectors": [{"matchArgs": [{"index": 0, "operator": "DPort", "values": ["53", "853"]}], "matchActions": [{"action": "Post"}]}]
            }]}
        });
        let sig_doc = json!({
            "title": format!("tracebox — High-Entropy DNS Query ({domain})"),
            "id": deterministic_uuid(&format!("tracebox-v5:dns:{domain}")),
            "status": "experimental",
            "description": format!("Detects high-entropy DNS query '{domain}' (Shannon entropy {entropy:.2}, label length {label_len})."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": ["attack.command_and_control", "attack.t1071.004", "attack.t1568.002", "attack.exfiltration", "attack.t1048.003"],
            "logsource": {"category": "dns_query", "product": "windows"},
            "detection": {"selection": {"QueryName|contains": [domain]}, "condition": "selection"},
            "falsepositives": ["Legitimate CDN edge hashes or automated software telemetry endpoints"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!(
                "DNS Entropy / Tunneling Detection ({subject_id}) on {host}: real Windows DNS cache entry '{domain}' scored {entropy:.2} bits Shannon entropy (label length {label_len}){} [Risk {risk_score:.0}/100 — {risk_level}]. Mapped to T1071.004 / T1568.002.",
                if resolved_ip.is_empty() { String::new() } else { format!(", resolving to {resolved_ip}") }
            ),
            technical_findings: findings,
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Inspect '{domain}' in Windows DNS cache, flush cache, and sinkhole via NRPT if unrecognized."),
                "[Host Containment] Block direct outbound UDP/53 to non-approved resolvers so processes cannot bypass Protective DNS.".to_string(),
                "[Enterprise Fleet] Deploy ACSC Australian Protective DNS / Cisco Umbrella + Zeek DNS entropy analytics across all corporate VLANs.".to_string(),
                "[Compliance] Log DNS sinkhole enforcement to the SHA-256 audit chain per APRA CPS 234 & NIST CSF 2.0 DE.CM.".to_string(),
            ],
            windows_firewall_ps1: ps_lines.join("\n"),
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "network_ndr",
                "firewall_segmentation",
                "eventlog_siem",
                "runtime_edr",
                "audit_worm",
            ]),
        };
    }

    // 8. EXPOSED LISTENING PORT AUDIT
    if kind == "port_exposure" || (ctx.contains_key("exposure") && ctx.contains_key("port")) {
        let port = ctx_u64(ctx, &["port"], 3389).clamp(1, 65535) as u16;
        let bind_addr = ctx_str(ctx, &["address", "bind_address"], "0.0.0.0");
        let exposure = ctx_str(ctx, &["exposure"], "ALL_INTERFACES");
        let proc_name = ctx_str(ctx, &["process_name"], "System");
        let pid = ctx_u64(ctx, &["pid"], 0) as u32;
        let (svc_name, mitre_tid) = high_risk_listen_port(port).unwrap_or(("TCP-Service", "T1133"));
        let risk_level = if exposure == "ALL_INTERFACES" && high_risk_listen_port(port).is_some() {
            "HIGH".to_string()
        } else {
            risk_level_from_score(risk_score, &severity)
        };

        let mut mitre_bucket = BTreeMap::new();
        add_mitre(&mut mitre_bucket, mitre_tid, format!("Local service '{proc_name}' (PID {pid}) exposes {svc_name} (TCP {port}) on {bind_addr} ({exposure}) on {host}."));
        add_mitre(&mut mitre_bucket, "T1046", format!("Any peer on the local LAN or attached interface can discover TCP {port} ({svc_name}) on {host}."));
        let mitre_mapping = finalize_mitre(mitre_bucket);

        let risk_note = ctx_str(ctx, &["risk_note"], &detail);
        let findings = vec![
            format!("Live socket exposure: TCP {port} ({svc_name}) bound to {bind_addr} ({exposure}) by process '{proc_name}' (PID {pid}) on {host}."),
            format!("Attack surface impact: Binding to {bind_addr} exposes {svc_name} to all peers on the LAN rather than restricting access to Tailscale (100.64.0.0/10) or loopback."),
            format!("Hardening posture: {}", if risk_note.is_empty() { format!("Restrict inbound TCP {port} via Windows Defender Firewall to Tailscale CGNAT 100.64.0.0/10 and block all Public/LAN access.") } else { risk_note }),
        ];
        let oaic = OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!("NOT NOTIFIABLE (Preventive Attack-Surface Finding): Exposed listener TCP {port} ({svc_name}) on {bind_addr} increases brute-force/lateral-movement exposure on {host} but involves zero confirmed personal-information breach. Scope inbound firewall rules to Tailscale immediately."),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        };
        let safe_svc = ps_label(svc_name, 24);
        let windows_firewall_ps1 = [
            format!("# tracebox v1 — Restrict Exposed {svc_name} (TCP {port}) to Tailscale Mesh Only on {}", ps_safe(&host, 64)),
            format!("New-NetFirewallRule -DisplayName \"Tracebox-Allow-{safe_svc}-Tailscale\" -Direction Inbound -Protocol TCP -LocalPort {port} -RemoteAddress \"100.64.0.0/10\" -Action Allow -Profile Any"),
            format!("New-NetFirewallRule -DisplayName \"Tracebox-Block-{safe_svc}-NonTailscale\" -Direction Inbound -Protocol TCP -LocalPort {port} -Action Block -Profile Public"),
            format!("Get-NetTCPConnection -LocalPort {port} -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess"),
        ].join("\n");
        let sysmon_xml_snippet = build_sysmon_rulegroup(
            &format!("Tracebox-PortExposure-{port}"),
            &[format!("  <NetworkConnect onmatch=\"include\">\n    <DestinationPort condition=\"is\">{port}</DestinationPort>\n  </NetworkConnect>")],
        );
        let tet_doc = json!({
            "apiVersion": "cilium.io/v1alpha1",
            "kind": "TracingPolicy",
            "metadata": {"name": slugify_k8s(&format!("tracebox-port-{port}-{svc_name}"), 52)},
            "spec": {"kprobes": [{
                "call": "tcp_connect",
                "syscall": false,
                "args": [{"index": 0, "type": "sock"}],
                "selectors": [{"matchArgs": [{"index": 0, "operator": "DPort", "values": [port.to_string()]}], "matchActions": [{"action": "Post"}]}]
            }]}
        });
        let sig_doc = json!({
            "title": format!("tracebox — Unauthorized Inbound Connection to Exposed {svc_name} (TCP {port})"),
            "id": deterministic_uuid(&format!("tracebox-v5:port:{port}")),
            "status": "experimental",
            "description": format!("Monitors connections targeting exposed local port TCP {port} ({svc_name}) bound on {bind_addr}."),
            "author": "tracebox v1 AI Threat Hunter",
            "date": Utc::now().format("%Y/%m/%d").to_string(),
            "tags": [format!("attack.{}", mitre_tid.to_ascii_lowercase()), "attack.lateral_movement", "attack.discovery", "attack.t1046"],
            "logsource": {"category": "network_connection", "product": "windows"},
            "detection": {"selection": {"DestinationPort": [port]}, "condition": "selection"},
            "falsepositives": ["Authorized admin RDP/SMB sessions originating strictly from Tailscale 100.64.0.0/10"],
            "level": sigma_level(&risk_level)
        });

        return DossierCore {
            executive_summary: format!("Listening Port Exposure Audit ({subject_id}) on {host}: TCP {port} ({svc_name}) owned by '{proc_name}' (PID {pid}) is bound to {bind_addr} ({exposure}) [Risk {risk_level}]. Immediate Windows Defender Firewall scoping to Tailscale (100.64.0.0/10) eliminates LAN/Public lateral-movement exposure."),
            technical_findings: findings,
            mitre_attack_mapping: mitre_mapping,
            oaic_ndb_assessment: oaic,
            recommended_actions: vec![
                format!("[Host Immediate] Apply the generated Windows Defender Firewall rules to scope TCP {port} ({svc_name}) exclusively to Tailscale (100.64.0.0/10) and block Public/LAN exposure."),
                format!("[Host Hardening] Disable unneeded listeners (e.g., disable SMBv1, require NLA for RDP 3389, enforce strong auth) on {host}."),
                "[Enterprise Fleet] Enforce host-based micro-segmentation via Intune Endpoint Security / Zscaler ZPA / Azure NSGs and continuous attack-surface scanning.".to_string(),
                "[Compliance] Record port-hardening evidence in the SHA-256 audit chain per ACSC Essential Eight & PCI-DSS v4.0 Req 1.".to_string(),
            ],
            windows_firewall_ps1,
            sysmon_xml_snippet,
            generated_tetragon_yaml: to_yaml_string(&tet_doc),
            generated_sigma_yaml: to_yaml_string(&sig_doc),
            enterprise_translation: build_enterprise_translation(&[
                "firewall_segmentation",
                "lan_nac",
                "network_ndr",
                "eventlog_siem",
                "audit_worm",
            ]),
        };
    }

    // 9. GENERAL / PROCESS BLOCKED / IO SPIKE / ACTIVE EXFILTRATION DETECTION
    let pid = ctx_u64(ctx, &["pid"], 0) as u32;
    let inferred_proc = exe_in_text_regex()
        .captures(&combined_text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| "host-process".to_string());
    let proc_name = ctx_str(ctx, &["process_name", "name"], &inferred_proc);
    let cmdline = ctx_str(ctx, &["cmdline", "command_line"], "");
    let exe = ctx_str(ctx, &["exe"], "");
    let exe_sha256 = ctx_str(ctx, &["exe_sha256", "sha256"], "");
    let kill_ms = ctx.get("kill_latency_ms").and_then(Value::as_f64);
    let audit_hash = ctx_str(ctx, &["audit_hash"], "");
    let read_mbps = ctx_f64(ctx, &["read_mbps"], 0.0);
    let write_mbps = ctx_f64(ctx, &["write_mbps"], 0.0);
    let records_exposed = ctx_u64(ctx, &["records_exposed"], 0);
    let sensitive_fields = ctx_str_list(ctx, &["sensitive_fields"]);
    let action_str = ctx_str(ctx, &["action", "decision"], "").to_ascii_uppercase();
    let explicit_unblocked = matches!(ctx.get("blocked"), Some(Value::Bool(false)));
    static BLOCKED_WORD_RE: OnceLock<Regex> = OnceLock::new();
    let blocked_word = BLOCKED_WORD_RE
        .get_or_init(|| compile_re(r"\b(?:kill(?:ed)?|terminated|blocked)\b"))
        .is_match(&title_detail_lower);
    let was_blocked = matches!(kind.as_str(), "process_blocked" | "os_exec")
        || kill_ms.is_some()
        || ctx_bool(ctx, &["blocked", "killed"])
        || matches!(action_str.as_str(), "BLOCK_KILL" | "BLOCK_TIER1" | "KILLED" | "BLOCKED" | "CONTAIN_TIER2")
        || (!explicit_unblocked && blocked_word);
    let confirmed_exposure = !was_blocked
        && (records_exposed > 0 || ctx_bool(ctx, &["confirmed_exfil"]) || has_sensitive_pii(&sensitive_fields));

    let risk_level = risk_level_from_score(
        risk_score.max(if was_blocked || confirmed_exposure { 90.0 } else { 65.0 }),
        &severity,
    );

    let mut mitre_bucket = BTreeMap::new();
    let proc_l = proc_name.to_ascii_lowercase();
    let cmd_l = cmdline.to_ascii_lowercase();
    if proc_l.contains("python") || cmd_l.contains(".py") {
        add_mitre(&mut mitre_bucket, "T1059.006", format!("Real OS detection ({kind}) caught Python process '{proc_name}' (PID {pid}) on {host}: '{}'.", if cmdline.is_empty() { truncate_str(&detail, 120) } else { truncate_str(&cmdline, 120) }));
    } else if proc_l.contains("powershell") || proc_l.contains("pwsh") {
        add_mitre(&mut mitre_bucket, "T1059.001", format!("PowerShell execution '{proc_name}' (PID {pid}) flagged by tracebox live watchdog on {host}."));
    } else {
        add_mitre(&mut mitre_bucket, "T1059", format!("Live host detection ({kind}) involving '{proc_name}' (PID {pid}) on {host}: {}.", if detail.is_empty() { &title } else { &detail }));
    }
    if kind == "io_spike" || read_mbps >= 10.0 || write_mbps >= 10.0 {
        add_mitre(&mut mitre_bucket, "T1074.001", format!("Bulk local disk I/O staging spike ({read_mbps:.2} MB/s read, {write_mbps:.2} MB/s write) by '{proc_name}' (PID {pid})."));
    }
    if confirmed_exposure {
        add_mitre(&mut mitre_bucket, "T1048", format!("Uncontained data exposure involving {} record(s) / sensitive fields [{}] on {host}.", records_exposed, sensitive_fields.join(", ")));
    }
    let mitre_mapping = finalize_mitre(mitre_bucket);

    let mut findings = vec![
        format!("Live Detection [{} / {severity}]: {title} (ID {subject_id}, timestamp {ts}, host {host}).", kind.to_ascii_uppercase()),
        format!(
            "Process forensic proof: '{proc_name}' (PID {pid}), exe='{}', cmdline='{}'{}",
            if exe.is_empty() { "N/A" } else { &exe },
            if cmdline.is_empty() { "N/A".to_string() } else { truncate_str(&cmdline, 180) },
            if !exe_sha256.is_empty() { format!(", SHA-256={}...", truncate_str(&exe_sha256, 24)) } else { ".".to_string() }
        ),
    ];
    if let Some(km) = kill_ms {
        findings.push(format!(
            "REAL OS CONTAINMENT VERIFIED: Live PID {pid} terminated in {km:.2} ms{}",
            if audit_hash.is_empty() { ".".to_string() } else { format!(" (SHA-256 audit hash {}...).", truncate_str(&audit_hash, 20)) }
        ));
    }
    if read_mbps > 0.0 || write_mbps > 0.0 {
        findings.push(format!("Disk I/O staging metrics: {read_mbps:.2} MB/s read, {write_mbps:.2} MB/s write."));
    }
    if confirmed_exposure {
        findings.push(format!("CONFIRMED SENSITIVE EXPOSURE: {records_exposed} record(s) exposed without pre-exfiltration block; fields=[{}].", sensitive_fields.join(", ")));
    }
    if !detail.is_empty() {
        findings.push(format!("Sensor detail: {detail}"));
    }

    let oaic = if confirmed_exposure {
        OaicAssessment {
            likely_notifiable: true,
            risk_level: "CRITICAL".to_string(),
            rationale: format!(
                "LIKELY NOTIFIABLE (Privacy Act 1988 Part IIIC OAIC NDB & APRA CPS 234 <=72h): Uncontained detection '{title}' \
                 exposed {records_exposed} sensitive record(s) ({}) via '{proc_name}' (PID {pid}) on {host}. \
                 Initiate formal 30-day OAIC NDB harm assessment and APRA CPS 234 materiality notification immediately.",
                if sensitive_fields.is_empty() { "regulated PII".to_string() } else { sensitive_fields.join(", ") }
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string(), "OAIC".to_string(), "APRA".to_string()],
        }
    } else {
        OaicAssessment {
            likely_notifiable: false,
            risk_level: risk_level.clone(),
            rationale: format!(
                "NOT LIKELY NOTIFIABLE (Privacy Act 1988 s 26WF Remedial-Action Safe Harbour): tracebox's real-time \
                 watchdog intercepted '{proc_name}' (PID {pid}){} before regulated client personal information exited {host}. \
                 Preserve SHA-256 audit proof and verify no sibling staging files remain.",
                kill_ms.map(|km| format!(" and terminated the live OS process in {km:.2} ms")).unwrap_or_default()
            ),
            statutory_window: STATUTORY_WINDOW.to_string(),
            recommended_regulators: vec!["ACSC".to_string()],
        }
    };

    let executive_summary = format!(
        "Live Host Detection [{} — {severity}] ({subject_id}) on {host}: {title}. Involved process '{proc_name}' (PID {pid}){}{}. {}",
        kind.to_ascii_uppercase(),
        kill_ms.map(|km| format!(", terminated live in {km:.2} ms")).unwrap_or_default(),
        if read_mbps > 0.0 { format!(", disk I/O {read_mbps:.2} MB/s read") } else { String::new() },
        truncate_str(&detail, 140)
    )
    .trim()
    .to_string();

    let base_bin = basename_win(&proc_name);
    let safe_exe = ps_safe(&exe, 180);
    let mut ps_lines = vec![
        format!("# tracebox v1 — Containment & Forensic Verification for Detection {} ({})", ps_safe(subject_id, 48), ps_safe(&base_bin, 48)),
        if pid > 0 {
            format!("Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, Path")
        } else {
            format!("Get-Process -Name \"{}\" -ErrorAction SilentlyContinue", ps_label(&strip_exe_suffix(&base_bin), 40))
        },
    ];
    if !safe_exe.is_empty() {
        ps_lines.push(format!("Get-FileHash -Path \"{safe_exe}\" -Algorithm SHA256"));
        ps_lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-BlockDet-{}\" -Direction Outbound -Action Block -Program \"{safe_exe}\" -Profile Any",
            ps_label(&base_bin, 32)
        ));
    }
    if pid > 0 && !was_blocked {
        ps_lines.push(format!("Stop-Process -Id {pid} -Force -Confirm:$false"));
    }

    let cmd_token = if cmd_l.contains("exfil_probe") {
        "tracebox_live_exfil_probe".to_string()
    } else if cmd_l.contains("canary") {
        "Tracebox-Canary".to_string()
    } else {
        base_bin.clone()
    };
    let sysmon_xml_snippet = build_sysmon_rulegroup(
        &format!("Tracebox-Detection-{kind}"),
        &[format!(
            "  <ProcessCreate onmatch=\"include\">\n    <Rule groupRelation=\"and\">\n      <Image condition=\"end with\">\\{}</Image>\n      <CommandLine condition=\"contains\">{}</CommandLine>\n    </Rule>\n  </ProcessCreate>",
            xml_escape(&base_bin),
            xml_escape(&cmd_token)
        )],
    );
    let linux_bin = strip_exe_suffix(&base_bin).to_ascii_lowercase();
    let tet_doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": slugify_k8s(&format!("tracebox-det-{kind}-{subject_id}"), 52),
            "annotations": {
                "tracebox.dev/subject-type": "detection",
                "tracebox.dev/kind": kind,
                "tracebox.dev/pid": pid.to_string()
            }
        },
        "spec": {"kprobes": [{
            "call": "sys_execve",
            "syscall": true,
            "args": [{"index": 0, "type": "string"}, {"index": 1, "type": "string"}],
            "selectors": [{
                "matchArgs": [{"index": 0, "operator": "Postfix", "values": [format!("/{linux_bin}"), format!("/{base_bin}")]}],
                "matchActions": [{"action": if was_blocked || confirmed_exposure { "Sigkill" } else { "Post" }}]
            }]
        }]}
    });
    let mut tags: BTreeSet<String> = mitre_mapping.iter().map(|m| format!("attack.{}", m.id.to_ascii_lowercase())).collect();
    tags.insert("attack.execution".to_string());
    let sig_doc = json!({
        "title": format!("tracebox — {title} ({subject_id})"),
        "id": deterministic_uuid(&format!("tracebox-v5:detection:{subject_id}:{kind}")),
        "status": "experimental",
        "description": format!("Detects live host runtime threat ({kind}) involving '{base_bin}' on {host}."),
        "author": "tracebox v1 AI Threat Hunter",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith": [format!("\\{base_bin}")],
                "CommandLine|contains": [cmd_token]
            },
            "condition": "selection"
        },
        "falsepositives": ["Controlled tracebox runtime verification probes"],
        "level": sigma_level(&risk_level)
    });

    DossierCore {
        executive_summary,
        technical_findings: findings,
        mitre_attack_mapping: mitre_mapping,
        oaic_ndb_assessment: oaic,
        recommended_actions: vec![
            format!("[Host Immediate] Verify PID {pid} ({base_bin}) is fully terminated/suspended and inspect parent lineage plus recently modified files on {host}."),
            "[Host Policy] Keep tracebox real-host watchdog rule armed and apply Windows Defender Firewall program egress block if the binary is untrusted.".to_string(),
            "[Enterprise Fleet] Deploy the generated Sysmon 4.90 XML, Sigma rule, and Cilium Tetragon eBPF TracingPolicy across Windows/Linux production fleets.".to_string(),
            "[Compliance] Verify SHA-256 audit ledger integrity (`GET /api/audit/verify`) to preserve non-repudiable containment proof under APRA CPS 234 & Privacy Act s 26WF.".to_string(),
        ],
        windows_firewall_ps1: ps_lines.join("\n"),
        sysmon_xml_snippet,
        generated_tetragon_yaml: to_yaml_string(&tet_doc),
        generated_sigma_yaml: to_yaml_string(&sig_doc),
        enterprise_translation: build_enterprise_translation(&[
            "runtime_edr",
            "canary_watchdog",
            "firewall_segmentation",
            "eventlog_siem",
            "audit_worm",
        ]),
    }
}

// ============================================================================
// Optional Live LLM Client (Claude / Gemini, 12s Timeout, Safe Fallback)
// ============================================================================

fn strip_markdown_fences(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(start_fence) = trimmed.find("```") {
        let after_ticks = &trimmed[start_fence + 3..];
        let body_start = after_ticks.find('\n').map(|i| i + 1).unwrap_or(0);
        let rest = &after_ticks[body_start..];
        if let Some(end_fence) = rest.find("```") {
            return rest[..end_fence].trim().to_string();
        }
    }
    if let (Some(s), Some(e)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if e > s {
            return trimmed[s..=e].to_string();
        }
    }
    trimmed.to_string()
}

fn is_ai_offline_mode() -> bool {
    std::env::var("TRACEBOX_AI_MODE")
        .map(|v| v.trim().eq_ignore_ascii_case("offline"))
        .unwrap_or(false)
}

fn has_cloud_api_key() -> bool {
    ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"]
        .iter()
        .any(|k| {
            std::env::var(k)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        })
}

pub fn default_llm_bridge_status() -> LocalLlmBridgeStatus {
    let offline = is_ai_offline_mode();
    let cloud = !offline && has_cloud_api_key();
    LocalLlmBridgeStatus {
        mode: if offline {
            "offline_fallback".to_string()
        } else if cloud {
            "cloud_api_ready".to_string()
        } else {
            "on_demand_local_probe".to_string()
        },
        probing_on_demand: true,
        idle_ram_mb: 0.0,
        discovered: false,
        discovered_provider: None,
        endpoint: None,
        active_model: None,
        available_models: Vec::new(),
        cloud_configured: cloud,
        offline_fallback: true,
        endpoints_probed: vec![
            "http://127.0.0.1:11434".to_string(),
            "http://127.0.0.1:1234".to_string(),
            "http://127.0.0.1:8080".to_string(),
        ],
        last_probe_ts: None,
    }
}

pub async fn discover_local_llm(http: &reqwest::Client) -> LocalLlmBridgeStatus {
    discover_local_llm_with_endpoints(
        http,
        &[
            ("ollama", "http://127.0.0.1:11434"),
            ("lm_studio", "http://127.0.0.1:1234"),
            ("llama_server", "http://127.0.0.1:8080"),
        ],
    )
    .await
}

pub async fn discover_local_llm_with_endpoints(
    http: &reqwest::Client,
    endpoints: &[(&str, &str)],
) -> LocalLlmBridgeStatus {
    let probed_list: Vec<String> = endpoints.iter().map(|(_, u)| (*u).to_string()).collect();
    if is_ai_offline_mode() {
        let mut st = default_llm_bridge_status();
        st.endpoints_probed = probed_list;
        st.last_probe_ts = Some(utc_now_iso());
        return st;
    }

    let timeout = Duration::from_millis(450);
    for &(provider, base_url) in endpoints {
        let base = base_url.trim_end_matches('/');
        let probe_url = if provider == "ollama" {
            format!("{base}/api/tags")
        } else {
            format!("{base}/v1/models")
        };

        let Ok(resp) = http.get(&probe_url).timeout(timeout).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<Value>().await else {
            continue;
        };

        if let Some(models) = parse_local_llm_models(provider, &body) {
            return LocalLlmBridgeStatus {
                mode: format!("local_llm_{provider}"),
                probing_on_demand: true,
                idle_ram_mb: 0.0,
                discovered: true,
                discovered_provider: Some(provider.to_string()),
                endpoint: Some(base.to_string()),
                active_model: models.first().cloned(),
                available_models: models,
                cloud_configured: has_cloud_api_key(),
                offline_fallback: true,
                endpoints_probed: probed_list,
                last_probe_ts: Some(utc_now_iso()),
            };
        }
    }

    let mut st = default_llm_bridge_status();
    st.endpoints_probed = probed_list;
    st.last_probe_ts = Some(utc_now_iso());
    st
}

fn parse_local_llm_models(provider: &str, body: &Value) -> Option<Vec<String>> {
    if provider == "ollama" {
        body.get("models").and_then(Value::as_array).map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("name").and_then(Value::as_str).map(String::from))
                .collect()
        })
    } else {
        body.get("data").and_then(Value::as_array).map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("id").and_then(Value::as_str).map(String::from))
                .collect()
        })
    }
}

async fn call_optional_llm_json(
    http: &reqwest::Client,
    system_prompt: &str,
    user_prompt: &str,
) -> Option<(String, Value)> {
    if is_ai_offline_mode() {
        return None;
    }

    // 1. Auto-discovered local OpenAI/Ollama HTTP bridge (0 MB idle RAM)
    let local = discover_local_llm(http).await;
    if local.discovered {
        if let (Some(prov), Some(ep), Some(model)) =
            (&local.discovered_provider, &local.endpoint, &local.active_model)
        {
            if prov == "ollama" {
                let payload = json!({
                    "model": model,
                    "stream": false,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ]
                });
                if let Ok(resp) = http
                    .post(format!("{ep}/api/chat"))
                    .timeout(Duration::from_secs(LLM_TIMEOUT_SECS))
                    .json(&payload)
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        if let Ok(body) = resp.json::<Value>().await {
                            let text = body
                                .get("message")
                                .and_then(|m| m.get("content"))
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let cleaned = strip_markdown_fences(text);
                            if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                                if parsed.is_object() {
                                    return Some((format!("llm_local_{prov}"), parsed));
                                }
                            }
                        }
                    }
                }
            } else {
                let payload = json!({
                    "model": model,
                    "temperature": 0.1,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ]
                });
                if let Ok(resp) = http
                    .post(format!("{ep}/v1/chat/completions"))
                    .timeout(Duration::from_secs(LLM_TIMEOUT_SECS))
                    .json(&payload)
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        if let Ok(body) = resp.json::<Value>().await {
                            let text = body
                                .get("choices")
                                .and_then(Value::as_array)
                                .and_then(|c| c.first())
                                .and_then(|c| c.get("message"))
                                .and_then(|m| m.get("content"))
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let cleaned = strip_markdown_fences(text);
                            if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                                if parsed.is_object() {
                                    return Some((format!("llm_local_{prov}"), parsed));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Optional OPENAI_API_KEY
    if let Ok(key) = std::env::var("OPENAI_API_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            let model = std::env::var("TRACEBOX_OPENAI_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gpt-4o-mini".to_string());
            let payload = json!({
                "model": model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ]
            });
            if let Ok(resp) = http
                .post("https://api.openai.com/v1/chat/completions")
                .timeout(Duration::from_secs(LLM_TIMEOUT_SECS))
                .bearer_auth(key)
                .json(&payload)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<Value>().await {
                        let text = body
                            .get("choices")
                            .and_then(Value::as_array)
                            .and_then(|c| c.first())
                            .and_then(|c| c.get("message"))
                            .and_then(|m| m.get("content"))
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let cleaned = strip_markdown_fences(text);
                        if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                            if parsed.is_object() {
                                return Some(("llm_openai".to_string(), parsed));
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            let model = std::env::var("TRACEBOX_CLAUDE_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_CLAUDE_MODEL.to_string());
            let payload = json!({
                "model": model,
                "max_tokens": 3000,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}]
            });
            if let Ok(resp) = http
                .post("https://api.anthropic.com/v1/messages")
                .timeout(Duration::from_secs(LLM_TIMEOUT_SECS))
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .json(&payload)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<Value>().await {
                        let text: String = body
                            .get("content")
                            .and_then(Value::as_array)
                            .map(|blocks| {
                                blocks
                                    .iter()
                                    .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .unwrap_or_default();
                        let cleaned = strip_markdown_fences(&text);
                        if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                            if parsed.is_object() {
                                return Some(("llm_claude".to_string(), parsed));
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(key) = std::env::var("GEMINI_API_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            let model = std::env::var("TRACEBOX_GEMINI_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_string());
            let url = format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
            );
            let payload = json!({
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"}
            });
            if let Ok(resp) = http
                .post(&url)
                .timeout(Duration::from_secs(LLM_TIMEOUT_SECS))
                .json(&payload)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<Value>().await {
                        let text: String = body
                            .get("candidates")
                            .and_then(Value::as_array)
                            .and_then(|c| c.first())
                            .and_then(|c| c.get("content"))
                            .and_then(|c| c.get("parts"))
                            .and_then(Value::as_array)
                            .map(|parts| {
                                parts
                                    .iter()
                                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            })
                            .unwrap_or_default();
                        let cleaned = strip_markdown_fences(&text);
                        if let Ok(parsed) = serde_json::from_str::<Value>(&cleaned) {
                            if parsed.is_object() {
                                return Some(("llm_gemini".to_string(), parsed));
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

fn validate_yaml_with_key(raw: &str, required_key: &str, expected_val: Option<&str>) -> bool {
    let Ok(val) = serde_yaml_ng::from_str::<Value>(raw) else {
        return false;
    };
    let Some(map) = val.as_object() else {
        return false;
    };
    match (map.get(required_key), expected_val) {
        (Some(v), Some(exp)) => v.as_str() == Some(exp),
        (Some(_), None) => true,
        _ => false,
    }
}

fn merge_llm_dossier(mut base: RealDossier, llm: &Value, mode: String) -> RealDossier {
    let Some(obj) = llm.as_object() else {
        return base;
    };
    base.mode = mode;

    if let Some(s) = obj.get("executive_summary").and_then(Value::as_str) {
        if s.trim().len() >= 30 {
            base.executive_summary = s.trim().to_string();
        }
    }
    if let Some(arr) = obj.get("technical_findings").and_then(Value::as_array) {
        let items: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from))
            .collect();
        if !items.is_empty() {
            base.technical_findings = items;
        }
    }
    if let Some(arr) = obj.get("recommended_actions").and_then(Value::as_array) {
        let items: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from))
            .collect();
        if !items.is_empty() {
            base.recommended_actions = items;
        }
    }
    if let Some(arr) = obj.get("mitre_attack_mapping").and_then(Value::as_array) {
        let parsed: Vec<MitreMapping> = arr
            .iter()
            .filter_map(|v| serde_json::from_value::<MitreMapping>(v.clone()).ok())
            .filter(|m| !m.id.trim().is_empty() && !m.evidence.trim().is_empty())
            .collect();
        if !parsed.is_empty() {
            base.mitre_attack_mapping = parsed;
        }
    }
    if let Some(ndb) = obj.get("oaic_ndb_assessment").and_then(Value::as_object) {
        if let (Some(notifiable), Some(rationale)) = (
            ndb.get("likely_notifiable").and_then(Value::as_bool),
            ndb.get("rationale").and_then(Value::as_str).filter(|s| !s.trim().is_empty()),
        ) {
            let rl = ndb
                .get("risk_level")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_uppercase())
                .filter(|s| matches!(s.as_str(), "LOW" | "MODERATE" | "HIGH" | "CRITICAL"))
                .unwrap_or_else(|| base.oaic_ndb_assessment.risk_level.clone());
            let regs: Vec<String> = ndb
                .get("recommended_regulators")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| base.oaic_ndb_assessment.recommended_regulators.clone());
            base.oaic_ndb_assessment = OaicAssessment {
                likely_notifiable: notifiable,
                risk_level: rl,
                rationale: rationale.trim().to_string(),
                statutory_window: ndb
                    .get("statutory_window")
                    .and_then(Value::as_str)
                    .unwrap_or(STATUTORY_WINDOW)
                    .to_string(),
                recommended_regulators: regs,
            };
        }
    }
    if let Some(ps1) = obj.get("windows_firewall_ps1").and_then(Value::as_str) {
        if ps1.trim().len() >= 20 {
            base.windows_firewall_ps1 = ps1.trim().to_string();
        }
    }
    if let Some(xml) = obj.get("sysmon_xml_snippet").and_then(Value::as_str) {
        let t = xml.trim();
        if t.contains("<RuleGroup") && t.contains("</RuleGroup>") {
            base.sysmon_xml_snippet = format!("{t}\n");
        }
    }
    if let Some(tet) = obj.get("generated_tetragon_yaml").and_then(Value::as_str) {
        if validate_yaml_with_key(tet, "kind", Some("TracingPolicy")) {
            base.generated_tetragon_yaml = format!("{}\n", tet.trim());
        }
    }
    if let Some(sig) = obj.get("generated_sigma_yaml").and_then(Value::as_str) {
        if validate_yaml_with_key(sig, "detection", None) && validate_yaml_with_key(sig, "title", None) {
            base.generated_sigma_yaml = format!("{}\n", sig.trim());
        }
    }
    if let Some(ent) = obj.get("enterprise_translation").and_then(Value::as_array) {
        let rows: Vec<EnterpriseTranslationRow> = ent
            .iter()
            .filter_map(|v| serde_json::from_value::<EnterpriseTranslationRow>(v.clone()).ok())
            .filter(|r| !r.home_control.trim().is_empty() && !r.enterprise_equivalent.trim().is_empty())
            .collect();
        if rows.len() >= 3 {
            base.enterprise_translation = rows;
        }
    }

    base
}

/// Generate a full CISO-grade forensic dossier for any real host process, external IP,
/// LAN device, Windows Event Log, or v2/v5 detection (with optional live LLM enhancement).
pub async fn generate_forensic_dossier(
    http: &reqwest::Client,
    subject_type: &str,
    subject_id: &str,
    context: &Value,
) -> RealDossier {
    generate_forensic_dossier_with_ml(http, subject_type, subject_id, context, None).await
}

pub async fn generate_forensic_dossier_with_ml(
    http: &reqwest::Client,
    subject_type: &str,
    subject_id: &str,
    context: &Value,
    ml_engine: Option<&InlineMlEngine>,
) -> RealDossier {
    let t0 = Instant::now();
    let norm_type = normalize_subject_type(subject_type);
    let clean_id = if subject_id.trim().is_empty() {
        format!("{norm_type}_unknown")
    } else {
        subject_id.trim().to_string()
    };
    let flat_ctx = flatten_context(norm_type, &clean_id, context);

    let mut core = match norm_type {
        "process" => investigate_process(&clean_id, &flat_ctx),
        "ip" => investigate_ip(&clean_id, &flat_ctx),
        "lan_device" => investigate_lan_device(&clean_id, &flat_ctx),
        "eventlog" => investigate_eventlog(&clean_id, &flat_ctx),
        _ => investigate_detection(&clean_id, &flat_ctx),
    };

    // F16 Inline Cmdline Deobfuscator + INT8 Classifier check (bounded <= 64 KB)
    let raw_cmd = flat_ctx
        .get("cmdline")
        .or_else(|| flat_ctx.get("command_line"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !raw_cmd.is_empty() {
        let ml_res = if let Some(eng) = ml_engine {
            eng.classify_cmdline(raw_cmd, None, Some(&clean_id))
        } else {
            classify_cmdline_stateless(raw_cmd)
        };
        if ml_res.malicious || !ml_res.deobfuscation.obfuscation_layers.is_empty() {
            let layers = if ml_res.deobfuscation.obfuscation_layers.is_empty() {
                "none".to_string()
            } else {
                ml_res.deobfuscation.obfuscation_layers.join(", ")
            };
            core.technical_findings.push(format!(
                "Inline INT8 Cmdline Classifier: score={:.2} (malicious={}, layers=[{}], clamped_bytes={}, latency={:.2}ms)",
                ml_res.score,
                ml_res.malicious,
                layers,
                ml_res.deobfuscation.clamped_bytes,
                ml_res.latency_ms
            ));
        }
    }

    let baseline = RealDossier {
        mode: "deterministic_forensic_engine".to_string(),
        generated_at: utc_now_iso(),
        generation_ms: 0.0,
        subject_type: norm_type.to_string(),
        subject_id: clean_id.clone(),
        executive_summary: core.executive_summary,
        technical_findings: core.technical_findings,
        mitre_attack_mapping: core.mitre_attack_mapping,
        oaic_ndb_assessment: core.oaic_ndb_assessment,
        recommended_actions: core.recommended_actions,
        windows_firewall_ps1: core.windows_firewall_ps1,
        sysmon_xml_snippet: core.sysmon_xml_snippet,
        generated_tetragon_yaml: core.generated_tetragon_yaml,
        generated_sigma_yaml: core.generated_sigma_yaml,
        enterprise_translation: core.enterprise_translation,
    };

    let system_prompt = "You are the Principal DFIR, Cloud-Native Runtime Security & Australian Compliance AI Threat Hunter for \
        tracebox v1.0. Investigate the REAL Windows 11 host / NetPulse 3D telemetry subject and return ONLY valid JSON \
        with exact keys: executive_summary (str), technical_findings (list[str]), mitre_attack_mapping (list[{id,name,tactic,evidence}]), \
        oaic_ndb_assessment ({likely_notifiable (bool), risk_level ('LOW'|'MODERATE'|'HIGH'|'CRITICAL'), rationale (str), \
        statutory_window (str), recommended_regulators (list[str])}), recommended_actions (list[str]), windows_firewall_ps1 (str), \
        sysmon_xml_snippet (valid Sysmon 4.90 XML <RuleGroup> string), generated_tetragon_yaml (valid Cilium Tetragon v1alpha1 TracingPolicy YAML), \
        generated_sigma_yaml (valid Sigma YAML), enterprise_translation (list[{home_control,enterprise_equivalent,vendor_or_standard,regulatory_alignment}]). \
        Ground every finding strictly in the supplied telemetry — zero fabricated values.";

    let user_prompt = serde_json::to_string(&json!({
        "subject_type": norm_type,
        "subject_id": clean_id,
        "real_telemetry_context": Value::Object(flat_ctx),
        "deterministic_baseline_summary": baseline.executive_summary,
    }))
    .unwrap_or_default();

    let mut result = if let Some((mode, llm_data)) =
        call_optional_llm_json(http, system_prompt, &user_prompt).await
    {
        merge_llm_dossier(baseline, &llm_data, mode)
    } else {
        baseline
    };

    result.subject_type = sanitize_r5_text(&result.subject_type);
    result.subject_id = sanitize_r5_text(&result.subject_id);
    result.executive_summary = sanitize_r5_text(&result.executive_summary);
    result.technical_findings = result
        .technical_findings
        .into_iter()
        .map(|s| sanitize_r5_text(&s))
        .collect();
    result.recommended_actions = result
        .recommended_actions
        .into_iter()
        .map(|s| sanitize_r5_text(&s))
        .collect();
    result.oaic_ndb_assessment.rationale = sanitize_r5_text(&result.oaic_ndb_assessment.rationale);
    result.oaic_ndb_assessment.statutory_window =
        sanitize_r5_text(&result.oaic_ndb_assessment.statutory_window);
    result.oaic_ndb_assessment.recommended_regulators = result
        .oaic_ndb_assessment
        .recommended_regulators
        .into_iter()
        .map(|s| sanitize_r5_text(&s))
        .collect();
    for m in &mut result.mitre_attack_mapping {
        m.id = sanitize_r5_text(&m.id);
        m.name = sanitize_r5_text(&m.name);
        m.tactic = sanitize_r5_text(&m.tactic);
        m.evidence = sanitize_r5_text(&m.evidence);
    }
    result.windows_firewall_ps1 = sanitize_r5_text(&result.windows_firewall_ps1);
    result.sysmon_xml_snippet = sanitize_r5_text(&result.sysmon_xml_snippet);
    result.generated_tetragon_yaml = sanitize_r5_text(&result.generated_tetragon_yaml);
    result.generated_sigma_yaml = sanitize_r5_text(&result.generated_sigma_yaml);
    for row in &mut result.enterprise_translation {
        row.home_control = sanitize_r5_text(&row.home_control);
        row.enterprise_equivalent = sanitize_r5_text(&row.enterprise_equivalent);
        row.vendor_or_standard = sanitize_r5_text(&row.vendor_or_standard);
        row.regulatory_alignment = sanitize_r5_text(&row.regulatory_alignment);
    }

    result.generation_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    result
}

// ============================================================================
// Deterministic Natural-Language Policy Compiler
// ============================================================================

struct PolicyMatchSpec {
    process_names: Vec<String>,
    cmdline_contains: Vec<String>,
    watched_paths: Vec<String>,
    max_disk_read_mbps: Option<f64>,
    max_dns_entropy: Option<f64>,
    remote_ips: Vec<String>,
    exposed_ports: Vec<u16>,
    script_external_socket: bool,
    roles: Vec<String>,
    max_rows_per_minute: Option<u64>,
    sensitive_fields: Vec<String>,
    off_hours_only: bool,
    blocked_processes: Vec<String>,
    max_bytes_out_mb: Option<f64>,
}

impl PolicyMatchSpec {
    fn to_json_value(&self) -> Value {
        json!({
            "process_names": self.process_names,
            "cmdline_contains": self.cmdline_contains,
            "watched_paths": self.watched_paths,
            "max_disk_read_mbps": self.max_disk_read_mbps,
            "max_dns_entropy": self.max_dns_entropy,
            "remote_ips": self.remote_ips,
            "exposed_ports": self.exposed_ports,
            "script_external_socket": self.script_external_socket,
            "roles": self.roles,
            "max_rows_per_minute": self.max_rows_per_minute,
            "sensitive_fields": self.sensitive_fields,
            "off_hours_only": self.off_hours_only,
            "blocked_processes": self.blocked_processes,
            "max_bytes_out_mb": self.max_bytes_out_mb,
        })
    }
}

fn compile_re(pat: &str) -> Regex {
    Regex::new(pat).expect("valid static policy regex")
}

fn extract_roles(prompt: &str) -> Vec<String> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let list = PATS.get_or_init(|| {
        vec![
            ("adviser", compile_re(r"(?i)\b(?:wealth\s+|financial\s+|senior\s+)?advis[eo]rs?\b|\bbrokers?\b")),
            ("paraplanner", compile_re(r"(?i)\b(?:senior\s+)?para[\s-]?planners?\b")),
            ("dealing", compile_re(r"(?i)\bdealing(?:\s+desk)?\b|\bdealers?\b|\btraders?\b|\btrading\s+desk\b")),
            ("admin", compile_re(r"(?i)\b(?:it\s+|infra(?:structure)?\s+|sys(?:tem)?\s*)?admin(?:istrator)?s?\b|\bsysadmins?\b")),
            ("compliance", compile_re(r"(?i)\bcompliance(?:\s+officers?)?\b|\bauditors?\b")),
            ("service account", compile_re(r"(?i)\bservice\s+accounts?\b|\breporting\s+service\b|\bsvc(?:\.\w+)?\b|\bautomated\s+accounts?\b")),
        ]
    });
    let mut set = BTreeSet::new();
    for (canon, re) in list {
        if re.is_match(prompt) {
            set.insert((*canon).to_string());
        }
    }
    set.into_iter().collect()
}

fn extract_sensitive_fields(prompt: &str) -> Vec<String> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    static GENERIC: OnceLock<Regex> = OnceLock::new();
    let list = PATS.get_or_init(|| {
        vec![
            ("tfn", compile_re(r"(?i)\btfns?\b|\btax\s+file\s+numbers?\b|\btax\s+file\b")),
            ("passport_no", compile_re(r"(?i)\bpassport(?:_no|s|\s+numbers?|\s+ids?)?\b")),
            ("bank_bsb", compile_re(r"(?i)\bbank_bsb\b|\bbsbs?\b|\bbank\s+(?:account|details|numbers?)\b")),
            ("hin", compile_re(r"(?i)\bhins?\b|\bchess\s+hin\b|\bholder\s+identification(?:\s+numbers?)?\b")),
        ]
    });
    let generic_re = GENERIC.get_or_init(|| {
        compile_re(r"(?i)\b(?:pii|sensitive\s+(?:client\s+|customer\s+)?(?:data|fields|records|info(?:rmation)?)|kyc|confidential\s+client)\b")
    });
    let mut set = BTreeSet::new();
    for (canon, re) in list {
        if re.is_match(prompt) {
            set.insert((*canon).to_string());
        }
    }
    if set.is_empty() && generic_re.is_match(prompt) {
        for f in ["tfn", "passport_no", "bank_bsb", "hin"] {
            set.insert(f.to_string());
        }
    }
    set.into_iter().collect()
}

fn extract_processes(prompt: &str) -> (Vec<String>, Vec<String>) {
    static SPECS: OnceLock<Vec<(&'static str, Option<&'static str>, Regex)>> = OnceLock::new();
    static CMD_GUARD: OnceLock<Regex> = OnceLock::new();
    let list = SPECS.get_or_init(|| {
        vec![
            ("rclone", Some("rclone.exe"), compile_re(r"(?i)\brclone(?:\.exe)?\b")),
            ("powershell", Some("powershell.exe"), compile_re(r"(?i)\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b")),
            ("curl", Some("curl.exe"), compile_re(r"(?i)\bcurl(?:\.exe)?\b")),
            ("wget", Some("wget.exe"), compile_re(r"(?i)\bwget(?:\.exe)?\b")),
            ("nc", Some("nc.exe"), compile_re(r"(?i)\bnc(?:\.exe)?\b|\bnetcat\b")),
            ("ncat", Some("ncat.exe"), compile_re(r"(?i)\bncat(?:\.exe)?\b")),
            ("certutil", Some("certutil.exe"), compile_re(r"(?i)\bcertutil(?:\.exe)?\b")),
            ("bitsadmin", Some("bitsadmin.exe"), compile_re(r"(?i)\bbitsadmin(?:\.exe)?\b")),
            ("scp", Some("scp.exe"), compile_re(r"(?i)\bscp(?:\.exe)?\b")),
            ("sftp", Some("sftp.exe"), compile_re(r"(?i)\bsftp(?:\.exe)?\b")),
            ("rsync", Some("rsync.exe"), compile_re(r"(?i)\brsync\b")),
            ("7z", Some("7z.exe"), compile_re(r"(?i)\b7z(?:a|ip)?(?:\.exe)?\b")),
            ("tar", Some("tar.exe"), compile_re(r"(?i)\btar(?:\.exe)?\b")),
            ("robocopy", Some("robocopy.exe"), compile_re(r"(?i)\brobocopy(?:\.exe)?\b")),
            ("azcopy", Some("azcopy.exe"), compile_re(r"(?i)\bazcopy(?:\.exe)?\b")),
            ("gsutil", Some("gsutil.exe"), compile_re(r"(?i)\bgsutil\b")),
            ("ngrok", Some("ngrok.exe"), compile_re(r"(?i)\bngrok(?:\.exe)?\b")),
            ("chisel", Some("chisel.exe"), compile_re(r"(?i)\bchisel(?:\.exe)?\b")),
            ("python", Some("python.exe"), compile_re(r"(?i)\bpython3?(?:\.exe)?\b")),
            ("tracebox_sim_exfil_worker.py", None, compile_re(r"(?i)\btracebox_sim_exfil_worker(?:\.py)?\b")),
            ("tracebox_live_exfil_probe.py", None, compile_re(r"(?i)\btracebox_live_exfil_probe(?:\.py)?\b")),
            ("cmd.exe", Some("cmd.exe"), compile_re(r"(?i)\bcmd(?:\.exe)?\b")),
            ("wscript", Some("wscript.exe"), compile_re(r"(?i)\bwscript(?:\.exe)?\b")),
            ("cscript", Some("cscript.exe"), compile_re(r"(?i)\bcscript(?:\.exe)?\b")),
            ("mshta", Some("mshta.exe"), compile_re(r"(?i)\bmshta(?:\.exe)?\b")),
            ("rundll32", Some("rundll32.exe"), compile_re(r"(?i)\brundll32(?:\.exe)?\b")),
            ("wmic", Some("wmic.exe"), compile_re(r"(?i)\bwmic(?:\.exe)?\b")),
        ]
    });
    let cmd_guard = CMD_GUARD.get_or_init(|| {
        compile_re(r"(?i)\bcmd\.exe\b|\bcmd\s+(?:shell|prompt|process|opening|spawning)\b")
    });

    let mut blocked = BTreeSet::new();
    let mut win_names = BTreeSet::new();
    for (canon, win_opt, re) in list {
        if *canon == "cmd.exe" && !cmd_guard.is_match(prompt) {
            continue;
        }
        if re.is_match(prompt) {
            blocked.insert((*canon).to_string());
            if let Some(wn) = win_opt {
                win_names.insert((*wn).to_string());
            }
        }
    }
    (blocked.into_iter().collect(), win_names.into_iter().collect())
}

fn extract_cmdline_contains(prompt: &str) -> Vec<String> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static CMD_CONTAINS_RE: OnceLock<Regex> = OnceLock::new();

    let list = PATS.get_or_init(|| {
        vec![
            ("tracebox_live_exfil_probe.py", compile_re(r"(?i)\btracebox_live_exfil_probe(?:\.py)?\b")),
            ("tracebox_sim_exfil_worker.py", compile_re(r"(?i)\btracebox_sim_exfil_worker(?:\.py)?\b")),
            ("-enc", compile_re(r"(?i)(?:^|\s)-enc(?:odedcommand)?\b")),
            ("Invoke-Expression", compile_re(r"(?i)\binvoke-expression\b|\biex\b")),
            ("DownloadString", compile_re(r"(?i)\bdownloadstring\b")),
            ("FromBase64String", compile_re(r"(?i)\bfrombase64string\b")),
            ("Net.WebClient", compile_re(r"(?i)\bnet\.webclient\b")),
        ]
    });
    let script_re = SCRIPT_RE.get_or_init(|| compile_re(r"(?i)\b([A-Za-z0-9_.-]+\.(?:py|ps1|bat|vbs|hta))\b"));
    let contains_re = CMD_CONTAINS_RE.get_or_init(|| {
        compile_re(r"(?i)\b(?:cmdline|command[\s-]?line)\s+(?:contain(?:s|ing)?|match(?:es|ing)?|with)\s+['\x22]?([^\s'\x22,;]+)")
    });

    let mut markers: Vec<String> = Vec::new();
    let mut push_unique = |tok: &str| {
        if !tok.is_empty() && !markers.iter().any(|x| x.eq_ignore_ascii_case(tok)) {
            markers.push(tok.to_string());
        }
    };
    for (canon, re) in list {
        if re.is_match(prompt) {
            push_unique(canon);
        }
    }
    for caps in script_re.captures_iter(prompt) {
        if let Some(m) = caps.get(1) {
            push_unique(m.as_str());
        }
    }
    if let Some(caps) = contains_re.captures(prompt) {
        if let Some(m) = caps.get(1) {
            push_unique(m.as_str());
        }
    }
    markers
}

fn extract_watched_paths(prompt: &str) -> Vec<String> {
    static WIN_PATH_RE: OnceLock<Regex> = OnceLock::new();
    static CANARY_RE: OnceLock<Regex> = OnceLock::new();
    static REL_PATS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();

    let win_re = WIN_PATH_RE.get_or_init(|| compile_re(r"([A-Za-z]:\\[^\s\x22'`,;]+)"));
    let canary_re = CANARY_RE.get_or_init(|| {
        compile_re(r"(?i)\btracebox-canary\b|\bcanary\s+(?:vault|folder|dir(?:ectory)?|files?)\b")
    });
    let rels = REL_PATS.get_or_init(|| {
        vec![
            (compile_re(r"(?i)\\appdata\\local\\temp\\?"), r"\AppData\Local\Temp\"),
            (compile_re(r"(?i)(?:^|[\s'\x22])\\temp\\?"), r"\Temp\"),
            (compile_re(r"(?i)(?:^|[\s'\x22])\\downloads\\?|\bdownloads\s+folder\b"), r"\Downloads\"),
            (compile_re(r"(?i)\bshared_drive\b"), "shared_drive"),
        ]
    });

    let mut paths: Vec<String> = Vec::new();
    for caps in win_re.captures_iter(prompt) {
        if let Some(m) = caps.get(1) {
            let p = m.as_str().trim_end_matches(['.', ',', ';', ')']);
            if !p.is_empty() && !paths.iter().any(|x| x == p) {
                paths.push(p.to_string());
            }
        }
    }
    if canary_re.is_match(prompt)
        && !paths.iter().any(|p| p.to_ascii_lowercase().contains("tracebox-canary"))
    {
        paths.push(CANARY_VAULT_PATH.to_string());
    }
    for (re, val) in rels {
        if re.is_match(prompt)
            && !paths.iter().any(|p| p.to_ascii_lowercase().contains(&val.to_ascii_lowercase()))
        {
            paths.push((*val).to_string());
        }
    }
    paths
}

fn disk_rate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        compile_re(
            r"(?i)(?:(?:>=|>|more\s+than|over|above|exceed(?:ing|s)?|greater\s+than)\s*)?(\d+(?:,\d{3})*(?:\.\d+)?)\s*(gb/s|gbps|mb/s|mbps|kb/s|kbps|mb\s+per\s+sec(?:ond)?|gb\s+per\s+sec(?:ond)?)\b",
        )
    })
}

fn extract_max_disk_read_mbps(prompt: &str) -> Option<f64> {
    let caps = disk_rate_regex().captures(prompt)?;
    let raw_num: f64 = caps.get(1)?.as_str().replace(',', "").parse().ok()?;
    let unit = caps.get(2)?.as_str().to_ascii_lowercase().replace(' ', "");
    let mbps = if unit.starts_with("gb") {
        raw_num * 1024.0
    } else if unit.starts_with("kb") {
        (raw_num / 1024.0 * 1000.0).round() / 1000.0
    } else {
        raw_num
    };
    if mbps > 0.0 {
        Some((mbps * 1000.0).round() / 1000.0)
    } else {
        None
    }
}

fn entropy_expr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        compile_re(
            r"(?i)\b(?:dns\s+|shannon\s+|cache\s+)*entropy\s*(?:>=|>|of|exceed(?:ing|s)?|above|over|greater\s+than|at\s+least)?\s*(\d+(?:\.\d+)?)\b",
        )
    })
}

fn extract_max_dns_entropy(prompt: &str) -> Option<f64> {
    static DNS_HINT: OnceLock<Regex> = OnceLock::new();
    if let Some(caps) = entropy_expr_regex().captures(prompt) {
        if let Ok(val) = caps.get(1)?.as_str().parse::<f64>() {
            if (0.5..=8.0).contains(&val) {
                return Some((val * 100.0).round() / 100.0);
            }
        }
    }
    let hint = DNS_HINT.get_or_init(|| {
        compile_re(r"(?i)\b(?:dns\s+tunnel(?:ing)?|dga\s+domains?|high[\s-]?entropy\s+dns|dns\s+entropy)\b")
    });
    if hint.is_match(prompt) {
        Some(3.8)
    } else {
        None
    }
}

fn ipv4_cidr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\b"))
}

fn extract_remote_ips(prompt: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for caps in ipv4_cidr_regex().captures_iter(prompt) {
        let Some(cand) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let addr_part = cand.split('/').next().unwrap_or("");
        let octets: Vec<u16> = addr_part
            .split('.')
            .filter_map(|o| o.parse::<u16>().ok())
            .collect();
        if octets.len() != 4 || octets.iter().any(|&n| n > 255) {
            continue;
        }
        if matches!(addr_part, "0.0.0.0" | "127.0.0.1" | "255.255.255.255") {
            continue;
        }
        if !ips.iter().any(|x| x == cand) {
            ips.push(cand.to_string());
        }
    }
    ips
}

fn extract_exposed_ports(prompt: &str) -> Vec<u16> {
    static PORT_CLAUSE_RE: OnceLock<Regex> = OnceLock::new();
    static NUM_RE: OnceLock<Regex> = OnceLock::new();
    static COLON_PORT_RE: OnceLock<Regex> = OnceLock::new();
    static PORT_CTX_RE: OnceLock<Regex> = OnceLock::new();
    static SVC_MAP: OnceLock<Vec<(u16, Regex)>> = OnceLock::new();

    let clause_re = PORT_CLAUSE_RE.get_or_init(|| compile_re(r"(?i)\bports?\s+([\d,\s/andor]+)"));
    let num_re = NUM_RE.get_or_init(|| compile_re(r"\b(\d{2,5})\b"));
    let colon_re = COLON_PORT_RE.get_or_init(|| compile_re(r":(\d{2,5})\b"));
    let ctx_re = PORT_CTX_RE.get_or_init(|| {
        compile_re(r"(?i)\b(?:port|expos|listen|0\.0\.0\.0|inbound|firewall|block|alert|restrict|tailscale|rdp|smb|winrm)\b")
    });
    let svcs = SVC_MAP.get_or_init(|| {
        vec![
            (3389, compile_re(r"(?i)\brdp\b|\bremote\s+desktop\b")),
            (445, compile_re(r"(?i)\bsmb\b|\bcifs\b")),
            (5985, compile_re(r"(?i)\bwinrm\b")),
            (135, compile_re(r"(?i)\bmsrpc\b|\brpc\b")),
            (22, compile_re(r"(?i)\bssh\b")),
        ]
    });

    let mut ports = BTreeSet::new();
    for caps in clause_re.captures_iter(prompt) {
        if let Some(seg) = caps.get(1) {
            for nc in num_re.captures_iter(seg.as_str()) {
                if let Some(p) = nc.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
                    if (1..=65535).contains(&p) {
                        ports.insert(p as u16);
                    }
                }
            }
        }
    }
    for caps in colon_re.captures_iter(prompt) {
        if let Some(p) = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()) {
            if (1..=65535).contains(&p) {
                ports.insert(p as u16);
            }
        }
    }
    if ctx_re.is_match(prompt) {
        for (port_num, re) in svcs {
            if re.is_match(prompt) {
                ports.insert(*port_num);
            }
        }
    }
    ports.into_iter().collect()
}

fn extract_script_external_socket(prompt: &str, process_names: &[String]) -> bool {
    static SOCK_RE: OnceLock<Regex> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();

    let sock_re = SOCK_RE.get_or_init(|| {
        compile_re(
            r"(?i)\b(?:external|outbound|internet|remote)\s+(?:network\s+)?(?:sockets?|connections?|egress|traffic|endpoints?)\b|\bopen(?:s|ing)?\s+(?:an?\s+)?(?:external|outbound|remote)\s+(?:network\s+)?(?:sockets?|connections?)\b",
        )
    });
    if !sock_re.is_match(prompt) {
        return false;
    }
    let script_re = SCRIPT_RE.get_or_init(|| compile_re(r"(?i)\bscript\s+interpreters?\b|\blolbins?\b"));
    script_re.is_match(prompt)
        || process_names.iter().any(|p| {
            matches!(
                p.as_str(),
                "powershell.exe" | "cmd.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe" | "python.exe"
            )
        })
}

fn extract_off_hours(prompt: &str) -> bool {
    static BIZ_RE: OnceLock<Regex> = OnceLock::new();
    static NEG_RE: OnceLock<Regex> = OnceLock::new();
    static OFF_PATS: OnceLock<Vec<Regex>> = OnceLock::new();

    let biz = BIZ_RE.get_or_init(|| compile_re(r"(?i)\bduring\s+business\s+hours\b"));
    let neg = NEG_RE.get_or_init(|| compile_re(r"(?i)\b(?:outside|not\s+during|after[\s-]?hours|off[\s-]?hours)\b"));
    if biz.is_match(prompt) && !neg.is_match(prompt) {
        return false;
    }
    let pats = OFF_PATS.get_or_init(|| {
        vec![
            compile_re(r"(?i)\bafter[\s-]?hours?\b"),
            compile_re(r"(?i)\boff[\s-]?hours?\b"),
            compile_re(r"(?i)\boutside\s+(?:normal\s+|standard\s+)?(?:business|working|office|core)\s+hours?\b"),
            compile_re(r"(?i)\b(?:overnight|at\s+night|late\s+night|night[\s-]?time|weekends?)\b"),
            compile_re(r"(?i)\b(?:after\s+(?:[6-9]|1[01])\s*pm|before\s+[5-8]\s*am)\b"),
        ]
    });
    pats.iter().any(|re| re.is_match(prompt))
}

fn byte_expr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        compile_re(
            r"(?i)(?:(?:>=|>|more\s+than|over|above|exceed(?:ing|s)?|greater\s+than)\s*)?(\d+(?:,\d{3})*(?:\.\d+)?)\s*(tb|terabytes?|gb|gigabytes?|mb|megabytes?|kb|kilobytes?)\b",
        )
    })
}

fn extract_max_bytes_out_mb(prompt: &str) -> Option<f64> {
    let cleaned = disk_rate_regex().replace_all(prompt, " ");
    let caps = byte_expr_regex().captures(&cleaned)?;
    let raw_num: f64 = caps.get(1)?.as_str().replace(',', "").parse().ok()?;
    let unit = caps.get(2)?.as_str().to_ascii_lowercase();
    let mb = if unit.starts_with("tb") || unit.starts_with("terabyte") {
        raw_num * 1024.0 * 1024.0
    } else if unit.starts_with("gb") || unit.starts_with("gigabyte") {
        raw_num * 1024.0
    } else if unit.starts_with("kb") || unit.starts_with("kilobyte") {
        (raw_num / 1024.0 * 1000.0).round() / 1000.0
    } else {
        raw_num
    };
    if mb > 0.0 {
        Some((mb * 1000.0).round() / 1000.0)
    } else {
        None
    }
}

fn extract_max_rows_per_minute(prompt: &str) -> Option<u64> {
    static TIME_RE: OnceLock<Regex> = OnceLock::new();
    static TIER_RE: OnceLock<Regex> = OnceLock::new();
    static PORT_MASK_RE: OnceLock<Regex> = OnceLock::new();
    static PER_WIN_RE: OnceLock<Regex> = OnceLock::new();
    static COMP_PATS: OnceLock<Vec<Regex>> = OnceLock::new();

    let time_re = TIME_RE.get_or_init(|| compile_re(r"(?i)\b\d{1,2}(?::\d{2})?\s*(?:am|pm)\b|\b\d{1,2}:\d{2}\b"));
    let tier_re = TIER_RE.get_or_init(|| compile_re(r"(?i)\btier[\s-]?[123]\b"));
    let port_mask = PORT_MASK_RE.get_or_init(|| compile_re(r"(?i)\bports?\s+\d+(?:\s*(?:,|/|and|or)\s*\d+)*\b|:\d{2,5}\b"));
    let per_win = PER_WIN_RE.get_or_init(|| compile_re(r"(?i)\b(?:per|every|within)\s+\d+\s*(?:min(?:ute)?s?|hours?|hrs?|sec(?:ond)?s?|days?)\b"));
    let comps = COMP_PATS.get_or_init(|| {
        vec![
            compile_re(r"(?:>=|>)\s*(\d+(?:,\d{3})*)\b"),
            compile_re(r"(?i)\b(?:more\s+than|over|above|exceed(?:ing|s)?|greater\s+than|at\s+least)\s+(\d+(?:,\d{3})*)\b"),
            compile_re(r"(?i)\b(\d+(?:,\d{3})*)\+?\s+(?:[a-z_]+\s+){0,3}(?:rows?|records?|clients?|profiles?|accounts?|entries)\b"),
        ]
    });

    let c1 = time_re.replace_all(prompt, " ");
    let c2 = disk_rate_regex().replace_all(&c1, " ");
    let c3 = entropy_expr_regex().replace_all(&c2, " ");
    let c4 = ipv4_cidr_regex().replace_all(&c3, " ");
    let c5 = byte_expr_regex().replace_all(&c4, " ");
    let c6 = tier_re.replace_all(&c5, " ");
    let c7 = port_mask.replace_all(&c6, " ");
    let cleaned = per_win.replace_all(&c7, " ");

    for re in comps {
        if let Some(caps) = re.captures(&cleaned) {
            if let Ok(v) = caps.get(1)?.as_str().replace(',', "").parse::<u64>() {
                if v > 0 {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn extract_action(prompt: &str, m: &PolicyMatchSpec) -> String {
    static KILL_RE: OnceLock<Regex> = OnceLock::new();
    static SUSP_RE: OnceLock<Regex> = OnceLock::new();
    static T1_RE: OnceLock<Regex> = OnceLock::new();
    static T2_RE: OnceLock<Regex> = OnceLock::new();
    static THR_RE: OnceLock<Regex> = OnceLock::new();
    static BLK_RE: OnceLock<Regex> = OnceLock::new();
    static ALT_RE: OnceLock<Regex> = OnceLock::new();
    static HARD_RE: OnceLock<Regex> = OnceLock::new();

    let low = prompt.to_ascii_lowercase();
    let has_v1_scope = !m.roles.is_empty() || !m.sensitive_fields.is_empty() || m.max_rows_per_minute.is_some();
    let has_kill = KILL_RE.get_or_init(|| compile_re(r"\b(?:block_kill|auto[\s-]?kill|sigkill|kill|terminate)\b")).is_match(&low);
    let has_suspend = SUSP_RE.get_or_init(|| compile_re(r"\b(?:suspend_pid|suspend|freeze|pause)\b")).is_match(&low);
    let has_t1 = T1_RE.get_or_init(|| compile_re(r"\b(?:tier[\s-]?1|hard\s+block|revoke(?:\s+(?:session|token|access))?|instant(?:ly)?\s+block|auto[\s-]?block)\b")).is_match(&low);
    let has_t2 = T2_RE.get_or_init(|| compile_re(r"\b(?:tier[\s-]?2|tier[\s-]?3|soft[\s-]?contain|contain(?:ment)?|mfa[\s-]?lock|step[\s-]?up\s+mfa|require\s+mfa|quarantine|escalat(?:e|ion)|human\s+approval|ciso\s+approval|pending\s+approval)\b")).is_match(&low);
    let has_throttle = THR_RE.get_or_init(|| compile_re(r"\b(?:throttle|rate[\s-]?limit|slow\s+down|cap\s+(?:egress|bandwidth|rate|queries)|limit\s+(?:rate|speed|throughput))\b")).is_match(&low);
    let has_block = BLK_RE.get_or_init(|| compile_re(r"\b(?:block|deny|prevent|stop|ban|forbid|prohibit|disallow)\b")).is_match(&low);
    let has_alert = ALT_RE.get_or_init(|| compile_re(r"\b(?:alert_critical|alert|flag|warn|detect|audit|monitor)\b")).is_match(&low);
    let has_hard = HARD_RE.get_or_init(|| compile_re(r"\b(?:revoke|kill|terminate|tier[\s-]?1)\b")).is_match(&low);

    if low.contains("block_kill") || (has_kill && !has_v1_scope && !has_t1) {
        return "BLOCK_KILL".to_string();
    }
    if low.contains("suspend_pid") || (has_suspend && !has_t2 && !has_kill) {
        return "SUSPEND_PID".to_string();
    }
    if low.contains("alert_critical")
        || (has_alert && !has_block && !has_kill && !has_suspend && !has_t1 && !has_t2 && !has_throttle)
    {
        return "ALERT_CRITICAL".to_string();
    }
    if has_t1 || has_kill {
        return "BLOCK_TIER1".to_string();
    }
    if has_t2 && !has_block {
        return "CONTAIN_TIER2".to_string();
    }
    if has_throttle && !has_block && !has_t2 {
        return "THROTTLE".to_string();
    }
    if has_block {
        if has_t2 && !has_hard {
            return "CONTAIN_TIER2".to_string();
        }
        return "BLOCK_TIER1".to_string();
    }
    if has_t2 {
        return "CONTAIN_TIER2".to_string();
    }
    if has_throttle {
        return "THROTTLE".to_string();
    }
    "BLOCK_TIER1".to_string()
}

fn compile_policy_ps1(pol_id: &str, action: &str, m: &PolicyMatchSpec) -> String {
    let safe_id = ps_label(pol_id, 40);
    let mut lines = vec![format!(
        "# tracebox v1 — Windows Enforcement Script for Policy {safe_id} ({action})"
    )];

    if !m.remote_ips.is_empty() {
        let ip_list = m
            .remote_ips
            .iter()
            .take(6)
            .map(|ip| format!("\"{}\"", ps_safe(ip, 45)))
            .collect::<Vec<_>>()
            .join(", ");
        let port_clause = if !m.exposed_ports.is_empty() {
            let pcsv = m.exposed_ports.iter().take(4).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
            format!(" -Protocol TCP -RemotePort {pcsv}")
        } else {
            String::new()
        };
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-BlockOut\" -Direction Outbound{port_clause} -RemoteAddress @({ip_list}) -Action Block -Profile Any"
        ));
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-BlockIn\" -Direction Inbound -RemoteAddress @({ip_list}) -Action Block -Profile Any"
        ));
    } else if !m.exposed_ports.is_empty() {
        let port_csv = m.exposed_ports.iter().take(6).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-AllowTailscale\" -Direction Inbound -Protocol TCP -LocalPort {port_csv} -RemoteAddress \"100.64.0.0/10\" -Action Allow -Profile Any"
        ));
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-BlockExposed\" -Direction Inbound -Protocol TCP -LocalPort {port_csv} -Action Block -Profile Public"
        ));
    }

    if !m.process_names.is_empty() {
        for pname in m.process_names.iter().take(4) {
            let safe_p = ps_label(pname, 40);
            let stem = strip_exe_suffix(&safe_p);
            lines.push(format!(
                "Get-Process -Name \"{stem}\" -ErrorAction SilentlyContinue | ForEach-Object {{ if ($_.Path) {{ New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-{safe_p}\" -Direction Outbound -Action Block -Program $_.Path -Profile Any -ErrorAction SilentlyContinue }} }}"
            ));
        }
        if action == "BLOCK_KILL" {
            lines.push("# Runtime kill guardrail (excludes critical Windows OS processes):".to_string());
            let stems = m
                .process_names
                .iter()
                .take(4)
                .map(|p| format!("\"{}\"", strip_exe_suffix(&ps_label(p, 40))))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("Get-Process -Name @({stems}) -ErrorAction SilentlyContinue | Stop-Process -Force -Confirm:$false"));
        }
    }

    if let Some(kw) = m.cmdline_contains.first() {
        let safe_kw = ps_safe(kw, 80);
        lines.push(format!(
            "Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like \"*{safe_kw}*\" }} | Select-Object ProcessId, Name, CommandLine"
        ));
    }

    if let Some(wp) = m.watched_paths.first() {
        let safe_path = ps_safe(wp, 180);
        lines.push(format!("# Verify ACL & integrity on watched path: {safe_path}"));
        lines.push(format!("if (Test-Path \"{safe_path}\") {{ icacls \"{safe_path}\" }}"));
    }

    if let Some(ent) = m.max_dns_entropy {
        lines.push(format!("# Enforce Protective DNS & audit high-entropy cache entries (threshold >= {ent}):"));
        lines.push("Get-DnsClientCache | Where-Object { $_.Entry.Length -ge 18 } | Select-Object Entry, Data, TimeToLive".to_string());
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-BlockRogueDNS\" -Direction Outbound -Protocol UDP -RemotePort 53 -Action Block -Profile Public"
        ));
    }

    if let Some(mbps) = m.max_disk_read_mbps {
        lines.push(format!("# Live Disk I/O Read Spike Threshold Check (> {mbps} MB/s):"));
        lines.push(format!(
            "Get-Counter '\\Process(*)\\IO Read Bytes/sec' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty CounterSamples | Where-Object {{ $_.CookedValue -gt {} }}",
            (mbps * 1024.0 * 1024.0) as u64
        ));
    }

    if m.script_external_socket && m.process_names.is_empty() {
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-BlockPSSocket\" -Direction Outbound -Action Block -Program \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -Profile Any"
        ));
    }

    if lines.len() == 1 {
        lines.push(format!(
            "New-NetFirewallRule -DisplayName \"Tracebox-{safe_id}-AuditEgress\" -Direction Outbound -Action Block -Profile Public -Description \"Compiled from tracebox policy {safe_id}\""
        ));
        lines.push("Get-NetTCPConnection -State Established | Select-Object LocalPort, RemoteAddress, RemotePort, OwningProcess -First 20".to_string());
    }

    lines.join("\n")
}

fn compile_policy_tetragon_yaml(pol_id: &str, action: &str, m: &PolicyMatchSpec) -> String {
    let role_tag = m.roles.first().map(String::as_str).unwrap_or("host");
    let k8s_name = slugify_k8s(&format!("tracebox-{pol_id}-{role_tag}"), 52);
    let tet_action = if matches!(action, "BLOCK_TIER1" | "BLOCK_KILL") {
        "Sigkill"
    } else {
        "Post"
    };

    let mut kprobes: Vec<Value> = Vec::new();
    let exec_bins: Vec<String> = if !m.blocked_processes.is_empty() {
        m.blocked_processes.clone()
    } else {
        m.process_names.iter().map(|p| strip_exe_suffix(p)).collect()
    };

    if !exec_bins.is_empty() || !m.cmdline_contains.is_empty() {
        let vals: Vec<String> = if exec_bins.is_empty() {
            vec!["/python3".to_string(), "/pwsh".to_string()]
        } else {
            exec_bins
                .iter()
                .take(6)
                .map(|p| if p.starts_with('/') { p.clone() } else { format!("/{p}") })
                .collect()
        };
        let mut selectors = vec![json!({
            "matchArgs": [{"index": 0, "operator": "Postfix", "values": vals}],
            "matchActions": [{"action": tet_action}]
        })];
        if !m.cmdline_contains.is_empty() {
            selectors.push(json!({
                "matchArgs": [{"index": 1, "operator": "Postfix", "values": m.cmdline_contains.iter().take(4).cloned().collect::<Vec<_>>()}],
                "matchActions": [{"action": tet_action}]
            }));
        }
        kprobes.push(json!({
            "call": "sys_execve",
            "syscall": true,
            "args": [{"index": 0, "type": "string"}, {"index": 1, "type": "string"}],
            "selectors": selectors
        }));
    }

    if !m.watched_paths.is_empty()
        || m.max_disk_read_mbps.is_some()
        || !m.sensitive_fields.is_empty()
        || m.max_rows_per_minute.is_some()
    {
        let file_vals: Vec<String> = if !m.watched_paths.is_empty() {
            m.watched_paths.iter().take(4).map(|p| p.replace('\\', "/")).collect()
        } else {
            vec![".csv", ".xlsx", ".7z", ".zip", "shared_drive/", "/tmp/export"]
                .into_iter()
                .map(String::from)
                .collect()
        };
        kprobes.push(json!({
            "call": "security_file_open",
            "syscall": false,
            "args": [{"index": 0, "type": "file"}],
            "selectors": [{
                "matchArgs": [{"index": 0, "operator": "Postfix", "values": file_vals}],
                "matchActions": [{"action": tet_action}]
            }]
        }));
    }

    if !m.remote_ips.is_empty()
        || !m.exposed_ports.is_empty()
        || m.max_dns_entropy.is_some()
        || m.script_external_socket
        || m.max_bytes_out_mb.is_some()
        || kprobes.is_empty()
    {
        let mut net_selectors: Vec<Value> = Vec::new();
        if !m.remote_ips.is_empty() {
            let cidrs: Vec<String> = m
                .remote_ips
                .iter()
                .take(5)
                .map(|ip| if ip.contains('/') { ip.clone() } else { format!("{ip}/32") })
                .collect();
            net_selectors.push(json!({
                "matchArgs": [{"index": 0, "operator": "DAddr", "values": cidrs}],
                "matchActions": [{"action": tet_action}]
            }));
        }
        if !m.exposed_ports.is_empty() {
            net_selectors.push(json!({
                "matchArgs": [{"index": 0, "operator": "DPort", "values": m.exposed_ports.iter().take(6).map(|p| p.to_string()).collect::<Vec<_>>()}],
                "matchActions": [{"action": tet_action}]
            }));
        }
        if m.max_dns_entropy.is_some() {
            net_selectors.push(json!({
                "matchArgs": [{"index": 0, "operator": "DPort", "values": ["53", "853"]}],
                "matchActions": [{"action": "Post"}]
            }));
        }
        if net_selectors.is_empty() {
            net_selectors.push(json!({
                "matchArgs": [{"index": 0, "operator": "NotDAddr", "values": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]}],
                "matchActions": [{"action": tet_action}]
            }));
        }
        kprobes.push(json!({
            "call": "tcp_connect",
            "syscall": false,
            "args": [{"index": 0, "type": "sock"}],
            "selectors": net_selectors
        }));
    }

    let mut annotations = Map::new();
    annotations.insert("tracebox.dev/policy-id".to_string(), json!(pol_id));
    annotations.insert("tracebox.dev/action".to_string(), json!(action));
    annotations.insert(
        "tracebox.dev/roles".to_string(),
        json!(if m.roles.is_empty() { "all".to_string() } else { m.roles.join(",") }),
    );
    annotations.insert("tracebox.dev/off-hours-only".to_string(), json!(m.off_hours_only.to_string()));
    if !m.sensitive_fields.is_empty() {
        annotations.insert("tracebox.dev/sensitive-fields".to_string(), json!(m.sensitive_fields.join(",")));
    }
    if let Some(v) = m.max_rows_per_minute {
        annotations.insert("tracebox.dev/max-rows-per-minute".to_string(), json!(v.to_string()));
    }
    if let Some(v) = m.max_bytes_out_mb {
        annotations.insert("tracebox.dev/max-bytes-out-mb".to_string(), json!(v.to_string()));
    }
    if let Some(v) = m.max_disk_read_mbps {
        annotations.insert("tracebox.dev/max-disk-read-mbps".to_string(), json!(v.to_string()));
    }
    if let Some(v) = m.max_dns_entropy {
        annotations.insert("tracebox.dev/max-dns-entropy".to_string(), json!(v.to_string()));
    }
    if !m.remote_ips.is_empty() {
        annotations.insert("tracebox.dev/remote-ips".to_string(), json!(m.remote_ips.iter().take(5).cloned().collect::<Vec<_>>().join(",")));
    }
    if !m.exposed_ports.is_empty() {
        annotations.insert("tracebox.dev/exposed-ports".to_string(), json!(m.exposed_ports.iter().take(6).map(|p| p.to_string()).collect::<Vec<_>>().join(",")));
    }

    let doc = json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {
            "name": k8s_name,
            "annotations": Value::Object(annotations)
        },
        "spec": { "kprobes": kprobes }
    });
    to_yaml_string(&doc)
}

fn compile_policy_sigma_yaml(
    pol_id: &str,
    name: &str,
    description: &str,
    action: &str,
    m: &PolicyMatchSpec,
) -> String {
    let mut tags = BTreeSet::new();
    tags.insert("attack.exfiltration".to_string());
    if !m.process_names.is_empty() || !m.blocked_processes.is_empty() || !m.cmdline_contains.is_empty() {
        tags.insert("attack.execution".to_string());
        tags.insert("attack.t1059".to_string());
    }
    if !m.watched_paths.is_empty() || m.max_disk_read_mbps.is_some() {
        tags.insert("attack.collection".to_string());
        tags.insert("attack.t1005".to_string());
    }
    if m.max_dns_entropy.is_some() {
        tags.insert("attack.command_and_control".to_string());
        tags.insert("attack.t1071.004".to_string());
    }
    if !m.remote_ips.is_empty() || !m.exposed_ports.is_empty() || m.script_external_socket {
        tags.insert("attack.command_and_control".to_string());
        tags.insert("attack.t1071.001".to_string());
    }
    if !m.sensitive_fields.is_empty() || m.max_rows_per_minute.is_some() {
        tags.insert("attack.collection".to_string());
        tags.insert("attack.t1213".to_string());
    }
    if m.max_bytes_out_mb.is_some() {
        tags.insert("attack.t1048".to_string());
    }
    if m.off_hours_only {
        tags.insert("attack.t1078".to_string());
    }

    let (logsource, selection) = if m.max_dns_entropy.is_some() && m.process_names.is_empty() && m.remote_ips.is_empty() {
        let mut sel = Map::new();
        sel.insert(
            "tracebox.dns_entropy|gte".to_string(),
            json!(m.max_dns_entropy.unwrap_or_default()),
        );
        if !m.exposed_ports.is_empty() {
            sel.insert("tracebox.exposed_ports".to_string(), json!(m.exposed_ports));
        }
        (json!({"category": "dns_query", "product": "windows"}), Value::Object(sel))
    } else if (!m.remote_ips.is_empty() || !m.exposed_ports.is_empty()) && m.process_names.is_empty() && m.sensitive_fields.is_empty() {
        let mut sel = Map::new();
        if !m.remote_ips.is_empty() {
            sel.insert("DestinationIp".to_string(), json!(m.remote_ips));
        }
        if !m.exposed_ports.is_empty() {
            sel.insert("DestinationPort".to_string(), json!(m.exposed_ports));
        }
        (json!({"category": "network_connection", "product": "windows"}), Value::Object(sel))
    } else if !m.watched_paths.is_empty() && m.process_names.is_empty() && m.cmdline_contains.is_empty() && m.sensitive_fields.is_empty() {
        (
            json!({"category": "file_event", "product": "windows"}),
            json!({"TargetFilename|contains": m.watched_paths}),
        )
    } else if (!m.process_names.is_empty() || !m.blocked_processes.is_empty() || !m.cmdline_contains.is_empty())
        && m.sensitive_fields.is_empty()
        && m.max_rows_per_minute.is_none()
    {
        let mut sel = Map::new();
        let procs = if !m.process_names.is_empty() { &m.process_names } else { &m.blocked_processes };
        if !procs.is_empty() {
            let suffixed: Vec<String> = procs
                .iter()
                .map(|p| if p.starts_with('\\') { p.clone() } else { format!("\\{p}") })
                .collect();
            sel.insert("Image|endswith".to_string(), json!(suffixed));
        }
        if !m.cmdline_contains.is_empty() {
            sel.insert("CommandLine|contains".to_string(), json!(m.cmdline_contains));
        }
        if !m.watched_paths.is_empty() {
            sel.insert("tracebox.watched_paths|contains".to_string(), json!(m.watched_paths));
        }
        if m.script_external_socket {
            sel.insert("tracebox.external_socket".to_string(), json!(true));
        }
        if let Some(mbps) = m.max_disk_read_mbps {
            sel.insert("tracebox.disk_read_mbps|gte".to_string(), json!(mbps));
        }
        (json!({"category": "process_creation", "product": "windows"}), Value::Object(sel))
    } else {
        let mut sel = Map::new();
        if !m.roles.is_empty() {
            sel.insert("identity_role".to_string(), json!(m.roles));
        }
        if !m.sensitive_fields.is_empty() {
            sel.insert("sensitive_fields|contains".to_string(), json!(m.sensitive_fields));
        }
        if let Some(rpm) = m.max_rows_per_minute {
            sel.insert("rows_accessed|gte".to_string(), json!(rpm));
        }
        if let Some(mb) = m.max_bytes_out_mb {
            sel.insert("bytes_out|gte".to_string(), json!((mb * 1024.0 * 1024.0) as u64));
        }
        if let Some(mbps) = m.max_disk_read_mbps {
            sel.insert("disk_read_mbps|gte".to_string(), json!(mbps));
        }
        if m.off_hours_only {
            sel.insert("off_hours".to_string(), json!(true));
        }
        if !m.blocked_processes.is_empty() {
            sel.insert("process_name|endswith".to_string(), json!(m.blocked_processes));
        }
        if sel.is_empty() {
            sel.insert("risk_score|gte".to_string(), json!(75));
        }
        (json!({"product": "tracebox", "service": "telemetry_enforcer"}), Value::Object(sel))
    };

    let level = match action {
        "BLOCK_KILL" | "BLOCK_TIER1" | "ALERT_CRITICAL" => "critical",
        "SUSPEND_PID" | "CONTAIN_TIER2" => "high",
        "THROTTLE" => "medium",
        _ => "high",
    };

    let doc = json!({
        "title": name,
        "id": deterministic_uuid(&format!("tracebox:policy:{pol_id}")),
        "status": "experimental",
        "description": description,
        "author": "tracebox v1 Natural-Language Policy Compiler",
        "date": Utc::now().format("%Y/%m/%d").to_string(),
        "tags": tags.into_iter().collect::<Vec<_>>(),
        "logsource": logsource,
        "detection": {
            "selection": selection,
            "condition": "selection"
        },
        "falsepositives": ["Signed administrative automation or pre-approved maintenance jobs with documented change ticket"],
        "level": level
    });
    to_yaml_string(&doc)
}

/// Compile a plain-English security directive into a ready-to-arm deterministic `RuntimePolicy`
/// plus Windows Firewall PowerShell, Cilium Tetragon eBPF YAML, and Sigma YAML.
pub fn compile_natural_policy(prompt: &str) -> PolicyCompileResult {
    let clean_prompt = {
        let t = prompt.trim();
        if t.is_empty() {
            "Block anomalous bulk sensitive data export after hours"
        } else {
            t
        }
    };

    let digest = hex::encode(Sha256::digest(clean_prompt.to_ascii_lowercase().as_bytes()));
    let policy_id = format!("pol_{}", &digest[..8]);

    let (blocked_processes, process_names) = extract_processes(clean_prompt);
    let script_external_socket = extract_script_external_socket(clean_prompt, &process_names);

    let match_spec = PolicyMatchSpec {
        process_names,
        cmdline_contains: extract_cmdline_contains(clean_prompt),
        watched_paths: extract_watched_paths(clean_prompt),
        max_disk_read_mbps: extract_max_disk_read_mbps(clean_prompt),
        max_dns_entropy: extract_max_dns_entropy(clean_prompt),
        remote_ips: extract_remote_ips(clean_prompt),
        exposed_ports: extract_exposed_ports(clean_prompt),
        script_external_socket,
        roles: extract_roles(clean_prompt),
        max_rows_per_minute: extract_max_rows_per_minute(clean_prompt),
        sensitive_fields: extract_sensitive_fields(clean_prompt),
        off_hours_only: extract_off_hours(clean_prompt),
        blocked_processes,
        max_bytes_out_mb: extract_max_bytes_out_mb(clean_prompt),
    };

    let action = extract_action(clean_prompt, &match_spec);

    let action_label = match action.as_str() {
        "BLOCK_KILL" => "Auto-Kill PID",
        "SUSPEND_PID" => "Suspend PID",
        "ALERT_CRITICAL" => "Critical Alert",
        "BLOCK_TIER1" => "Block (Tier-1)",
        "CONTAIN_TIER2" => "Contain & Escalate (Tier-2)",
        "THROTTLE" => "Throttle",
        other => other,
    };

    let who = if match_spec.roles.is_empty() {
        "Live Host".to_string()
    } else {
        match_spec.roles.join(", ")
    };

    let mut clauses: Vec<String> = Vec::new();
    if !match_spec.process_names.is_empty() {
        clauses.push(format!(
            "Processes [{}]",
            match_spec.process_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        ));
    } else if !match_spec.blocked_processes.is_empty() {
        clauses.push(format!(
            "Processes [{}]",
            match_spec.blocked_processes.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !match_spec.cmdline_contains.is_empty() {
        clauses.push(format!(
            "Cmdline [{}]",
            match_spec.cmdline_contains.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !match_spec.watched_paths.is_empty() {
        let short: Vec<String> = match_spec
            .watched_paths
            .iter()
            .take(2)
            .map(|p| {
                let b = basename_win(p);
                if b.is_empty() { p.clone() } else { b }
            })
            .collect();
        clauses.push(format!("Paths [{}]", short.join(", ")));
    }
    if let Some(mbps) = match_spec.max_disk_read_mbps {
        clauses.push(format!(">{mbps} MB/s Disk Read"));
    }
    if let Some(ent) = match_spec.max_dns_entropy {
        clauses.push(format!("DNS Entropy >={ent}"));
    }
    if !match_spec.remote_ips.is_empty() {
        clauses.push(format!(
            "Remote IP [{}]",
            match_spec.remote_ips.iter().take(2).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !match_spec.exposed_ports.is_empty() {
        clauses.push(format!(
            "Ports [{}]",
            match_spec.exposed_ports.iter().take(3).map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        ));
    }
    if match_spec.script_external_socket {
        clauses.push("Script External Socket".to_string());
    }
    if !match_spec.sensitive_fields.is_empty() {
        clauses.push(format!(
            "Sensitive Fields [{}]",
            match_spec.sensitive_fields.iter().map(|s| s.to_ascii_uppercase()).collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(rpm) = match_spec.max_rows_per_minute {
        clauses.push(format!(">{rpm} rows/min"));
    }
    if let Some(mb) = match_spec.max_bytes_out_mb {
        clauses.push(format!(">{mb} MB egress"));
    }
    if match_spec.off_hours_only {
        clauses.push("Off-Hours".to_string());
    }

    let target_summary = if clauses.is_empty() {
        "Anomalous Host Activity".to_string()
    } else {
        clauses.join(" + ")
    };
    let full_name = format!("{action_label}: {who} — {target_summary}");
    let name = if full_name.chars().count() > 96 {
        truncate_str(&full_name, 93)
    } else {
        full_name
    };
    let description = format!(
        "Deterministic tracebox v5 real-host policy compiled from natural language. \
         Enforces {action} when {who} triggers {}. Source directive: \"{clean_prompt}\"",
        target_summary.to_ascii_lowercase()
    );

    let windows_firewall_ps1 = compile_policy_ps1(&policy_id, &action, &match_spec);
    let tetragon_yaml = compile_policy_tetragon_yaml(&policy_id, &action, &match_spec);
    let sigma_yaml = compile_policy_sigma_yaml(&policy_id, &name, &description, &action, &match_spec);

    let policy = RuntimePolicy {
        policy_id,
        name,
        description,
        enabled: true,
        action,
        match_spec: match_spec.to_json_value(),
        created_from_prompt: Some(clean_prompt.to_string()),
        windows_firewall_ps1: Some(windows_firewall_ps1.clone()),
        tetragon_yaml: Some(tetragon_yaml.clone()),
        sigma_yaml: Some(sigma_yaml.clone()),
        created_at: utc_now_iso(),
        hits: 0,
    };

    PolicyCompileResult {
        policy,
        windows_firewall_ps1,
        tetragon_yaml,
        sigma_yaml,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_http() -> reqwest::Client {
        std::env::set_var("TRACEBOX_AI_MODE", "offline");
        reqwest::Client::new()
    }

    #[tokio::test]
    async fn test_dossier_process_blocked_vs_exposed_oaic() {
        let http = offline_http();

        // 1. Blocked pre-exfiltration -> NOT likely notifiable (Privacy Act s 26WF safe harbour)
        let blocked_ctx = json!({
            "pid": 4242,
            "name": "rclone.exe",
            "parent_name": "powershell.exe",
            "exe": r"C:\Users\Analyst\Downloads\rclone.exe",
            "cmdline": "rclone.exe copy C:\\Clients remote:bucket",
            "read_mbps": 45.0,
            "external_socket_count": 1,
            "remote_ips": ["185.220.101.4"],
            "risk_score": 92.0,
            "blocked": true,
            "action": "BLOCK_KILL"
        });
        let d_blocked = generate_forensic_dossier(&http, "process", "4242", &blocked_ctx).await;
        assert_eq!(d_blocked.mode, "deterministic_forensic_engine");
        assert!(!d_blocked.oaic_ndb_assessment.likely_notifiable);
        assert!(d_blocked.oaic_ndb_assessment.rationale.contains("26WF"));
        assert!(d_blocked.sysmon_xml_snippet.contains("<RuleGroup"));
        assert!(validate_yaml_with_key(&d_blocked.generated_tetragon_yaml, "kind", Some("TracingPolicy")));
        assert!(validate_yaml_with_key(&d_blocked.generated_sigma_yaml, "detection", None));
        assert!(d_blocked.enterprise_translation.len() >= 4);

        // 2. Unblocked active high-velocity egress -> LIKELY notifiable (OAIC + APRA + ACSC)
        let exposed_ctx = json!({
            "pid": 5151,
            "name": "rclone.exe",
            "parent_name": "cmd.exe",
            "exe": r"C:\Temp\rclone.exe",
            "read_mbps": 65.0,
            "external_socket_count": 2,
            "remote_ips": ["45.33.32.156"],
            "risk_score": 95.0,
            "sensitive_fields": ["tfn", "bank_bsb"],
            "records_exposed": 1200,
            "blocked": false
        });
        let d_exposed = generate_forensic_dossier(&http, "process", "5151", &exposed_ctx).await;
        assert!(d_exposed.oaic_ndb_assessment.likely_notifiable);
        assert!(d_exposed.oaic_ndb_assessment.recommended_regulators.contains(&"OAIC".to_string()));
        assert!(d_exposed.oaic_ndb_assessment.recommended_regulators.contains(&"APRA".to_string()));
        assert!(d_exposed.mitre_attack_mapping.iter().any(|m| m.id == "T1567"));

        // 3. Protected OS process guardrail — never emit Stop-Process
        let prot_ctx = json!({
            "pid": 600,
            "name": "lsass.exe",
            "exe": r"C:\Windows\System32\lsass.exe",
            "is_protected": true,
            "risk_score": 40.0
        });
        let d_prot = generate_forensic_dossier(&http, "process", "600", &prot_ctx).await;
        assert!(!d_prot.windows_firewall_ps1.contains("Stop-Process"));
        assert!(d_prot.windows_firewall_ps1.contains("SAFETY GUARDRAIL"));
    }

    #[tokio::test]
    async fn test_dossier_ip_canary_and_frontier_detections() {
        let http = offline_http();

        // 1. External IP with Threat Intel + RITA beacon + shell injection characters in org
        let ip_ctx = json!({
            "ip": "185.220.101.4",
            "org": "EvilHost; Remove-Item -Recurse `$(whoami)",
            "country": "Germany",
            "ports": [4444],
            "processes": ["powershell.exe"],
            "threat_match": "Spamhaus DROP",
            "rita_score": 0.91,
            "total_tx_bytes": 2_500_000,
            "total_rx_bytes": 10_000
        });
        let d_ip = generate_forensic_dossier(&http, "ip", "185.220.101.4", &ip_ctx).await;
        assert!(d_ip.oaic_ndb_assessment.likely_notifiable);
        assert!(d_ip.mitre_attack_mapping.iter().any(|m| m.id == "T1041"));
        assert!(d_ip.mitre_attack_mapping.iter().any(|m| m.id == "T1571"));
        // Verify PowerShell sanitization stripped backticks/$/semicolons
        assert!(!d_ip.windows_firewall_ps1.contains("$(whoami)"));
        assert!(!d_ip.windows_firewall_ps1.contains(';'));

        // 2. Canary Vault Trip -> NOT likely notifiable (decoy)
        let canary_ctx = json!({
            "kind": "canary_trip",
            "file_path": r"C:\Users\Analyst\Documents\Tracebox-Canary\2026_Client_TFN.csv",
            "event_type": "modified",
            "process_name": "python.exe",
            "pid": 8080
        });
        let d_canary = generate_forensic_dossier(&http, "detection", "det_canary_1", &canary_ctx).await;
        assert!(!d_canary.oaic_ndb_assessment.likely_notifiable);
        assert!(d_canary.mitre_attack_mapping.iter().any(|m| m.id == "T1005"));

        // 3. Frontier Memory Reflective PE + YARA-X RAM hit
        let mem_ctx = json!({
            "kind": "memory_rwx",
            "pid": 7171,
            "process_name": "notepad.exe",
            "unbacked_rwx_regions": 2,
            "reflective_pe_detected": true,
            "yara_ram_matches": ["Tracebox_Reflective_DLL_Loader"]
        });
        let d_mem = generate_forensic_dossier(&http, "detection", "det_mem_1", &mem_ctx).await;
        assert!(d_mem.mitre_attack_mapping.iter().any(|m| m.id == "T1055"));
        assert!(d_mem.mitre_attack_mapping.iter().any(|m| m.id == "T1620"));
        assert!(d_mem.executive_summary.contains("Tracebox_Reflective_DLL_Loader"));

        // 4. Frontier Provenance Multi-Hop Chain + Confirmed unblocked PII exposure detection
        let prov_ctx = json!({
            "kind": "provenance",
            "root_process": "chrome.exe",
            "hop_count": 4,
            "rarity_score": 0.94,
            "taints": ["LOLBIN_SPAWN", "CANARY_TAINT", "EXTERNAL_EGRESS"],
            "risk_score": 96.0
        });
        let d_prov = generate_forensic_dossier(&http, "detection", "chain_1", &prov_ctx).await;
        assert!(d_prov.mitre_attack_mapping.iter().any(|m| m.id == "T1041"));
        assert!(!d_prov.oaic_ndb_assessment.likely_notifiable); // CANARY_TAINT decoy

        // 5. Unblocked confirmed PII exposure detection -> NOTIFIABLE
        let breach_ctx = json!({
            "kind": "io_spike",
            "title": "Bulk client TFN export unblocked",
            "process_name": "python.exe",
            "pid": 3333,
            "read_mbps": 85.0,
            "records_exposed": 4500,
            "sensitive_fields": ["tfn", "passport_no"],
            "blocked": false
        });
        let d_breach = generate_forensic_dossier(&http, "detection", "det_breach_1", &breach_ctx).await;
        assert!(d_breach.oaic_ndb_assessment.likely_notifiable);
        assert!(d_breach.oaic_ndb_assessment.recommended_regulators.contains(&"OAIC".to_string()));
    }

    #[test]
    fn test_compile_natural_policy_variants() {
        // 1. Kill rclone / powershell reading > 50 MB/s from Canary vault
        let r1 = compile_natural_policy(
            "Kill rclone or powershell if reading more than 50 MB/s from Canary vault",
        );
        assert_eq!(r1.policy.action, "BLOCK_KILL");
        let m1 = &r1.policy.match_spec;
        let procs: Vec<&str> = m1["process_names"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(procs.contains(&"rclone.exe"));
        assert!(procs.contains(&"powershell.exe"));
        assert_eq!(m1["max_disk_read_mbps"].as_f64(), Some(50.0));
        assert!(m1["watched_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("Tracebox-Canary")));
        assert!(validate_yaml_with_key(&r1.tetragon_yaml, "kind", Some("TracingPolicy")));
        assert!(validate_yaml_with_key(&r1.sigma_yaml, "detection", None));
        assert!(r1.windows_firewall_ps1.contains("Stop-Process"));

        // 2. Alert on DNS tunneling entropy >= 4.0
        let r2 = compile_natural_policy("Alert on DNS tunneling when Shannon entropy >= 4.0");
        assert_eq!(r2.policy.action, "ALERT_CRITICAL");
        assert_eq!(r2.policy.match_spec["max_dns_entropy"].as_f64(), Some(4.0));
        assert!(validate_yaml_with_key(&r2.sigma_yaml, "logsource", None));

        // 3. Block remote IP and restrict RDP & SMB ports
        let r3 = compile_natural_policy("Block 185.220.101.4 and restrict RDP and SMB ports");
        assert_eq!(r3.policy.action, "BLOCK_TIER1");
        assert_eq!(r3.policy.match_spec["remote_ips"], json!(["185.220.101.4"]));
        let ports: Vec<u64> = r3.policy.match_spec["exposed_ports"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        assert!(ports.contains(&3389));
        assert!(ports.contains(&445));
        assert!(r3.windows_firewall_ps1.contains("185.220.101.4"));

        // 4. Suspend python opening external outbound socket
        let r4 = compile_natural_policy("Suspend python if it opens an external outbound socket");
        assert_eq!(r4.policy.action, "SUSPEND_PID");
        assert_eq!(r4.policy.match_spec["script_external_socket"], json!(true));
    }

    #[tokio::test]
    async fn discover_local_llm_probes_mock_ollama_and_handles_offline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ollama");
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"models":[{"name":"qwen2.5-coder:7b"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = reqwest::Client::new();
        let ep = format!("http://{addr}");
        let st = discover_local_llm_with_endpoints(&client, &[("ollama", ep.as_str())]).await;
        if !is_ai_offline_mode() {
            assert!(st.discovered);
            assert_eq!(st.discovered_provider.as_deref(), Some("ollama"));
            assert_eq!(st.active_model.as_deref(), Some("qwen2.5-coder:7b"));
        }
        assert_eq!(st.idle_ram_mb, 0.0);
        srv.abort();
    }

    #[tokio::test]
    async fn discover_local_llm_rejects_empty_json_object_false_positive() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        assert!(parse_local_llm_models("ollama", &json!({})).is_none());
        assert!(parse_local_llm_models("lm_studio", &json!({})).is_none());
        assert!(parse_local_llm_models("ollama", &json!({"status": "ok"})).is_none());
        assert!(parse_local_llm_models("ollama", &json!({"models": []})).is_some());
        assert!(parse_local_llm_models("lm_studio", &json!({"data": []})).is_some());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock non-llm service");
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = "{}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });

        let client = reqwest::Client::new();
        let ep = format!("http://{addr}");
        let st = discover_local_llm_with_endpoints(
            &client,
            &[("ollama", ep.as_str()), ("lm_studio", ep.as_str())],
        )
        .await;
        assert!(!st.discovered, "empty JSON {{}} must not be marked discovered");
        assert!(st.active_model.is_none());
        srv.abort();
    }

    #[tokio::test]
    async fn generate_forensic_dossier_with_ml_redacts_local_ipv4_across_subjects_and_context() {
        let http = offline_http();
        let Some(local_ip) = crate::engine::process::detect_primary_local_ipv4() else {
            return;
        };
        let ip_s = local_ip.to_string();
        if local_ip.is_loopback() || local_ip.is_unspecified() || ip_s == "10.0.0.10" {
            return;
        }

        let cases = vec![
            ("ip", ip_s.as_str(), json!({})),
            (
                "lan_device",
                ip_s.as_str(),
                json!({ "mac": "AA:BB:CC:DD:EE:FF", "vendor": "Unknown" }),
            ),
            (
                "process",
                "4242",
                json!({
                    "pid": 4242,
                    "name": "powershell.exe",
                    "exe": r"C:\Users\Alice\tools\powershell.exe",
                    "remote_ips": [ip_s],
                    "external_socket_count": 1
                }),
            ),
            (
                "eventlog",
                "4663",
                json!({
                    "event_id": 4663,
                    "source": "Security",
                    "message": format!("Access from {ip_s} to C:\\Users\\Alice\\secret.txt")
                }),
            ),
        ];

        for (stype, sid, ctx) in cases {
            let dossier =
                generate_forensic_dossier_with_ml(&http, stype, sid, &ctx, None).await;
            let serialized = serde_json::to_string(&dossier).expect("serialize dossier");
            assert!(
                !serialized.contains(&ip_s),
                "dossier for subject_type={stype} leaked local IP {ip_s}: {serialized}"
            );
            assert!(
                !serialized.contains("Alice"),
                "dossier for subject_type={stype} leaked user path: {serialized}"
            );
        }
    }
}
