use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const DEDUPE_WINDOW: Duration = Duration::from_secs(15);
const TEST_TOAST_TIMEOUT: Duration = Duration::from_secs(10);
const TRACEBOX_APP_ID: &str = "Tracebox.Desktop";
const FALLBACK_PS_APP_ID: &str =
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

pub struct WindowsToastNotifier {
    last_sent: Mutex<HashMap<String, Instant>>,
    /// Test-only dry-run mode so unit tests can verify dedupe & formatting without popping
    /// real Windows 11 notifications during `cargo test`.
    dry_run: bool,
}

impl Default for WindowsToastNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsToastNotifier {
    pub fn new() -> Self {
        Self {
            last_sent: Mutex::new(HashMap::new()),
            dry_run: false,
        }
    }

    #[cfg(test)]
    fn new_dry_run() -> Self {
        Self {
            last_sent: Mutex::new(HashMap::new()),
            dry_run: true,
        }
    }

    /// Dispatch a Windows 11 native toast notification via hidden WinRT
    /// `[Windows.UI.Notifications.ToastNotificationManager]` on a detached thread.
    ///
    /// - Returns `false` immediately if `enabled == false` or if the normalized title
    ///   was already emitted within the 15-second dedupe window.
    /// - Returns `true` when dispatched (non-blocking, zero console window flash).
    pub fn notify(&self, title: &str, body: &str, enabled: bool) -> bool {
        if !enabled {
            return false;
        }
        let key = normalize_title_key(title);
        if key.is_empty() {
            return false;
        }
        if !self.check_and_record_dedupe(&key, Instant::now()) {
            return false;
        }

        if self.dry_run {
            return true;
        }

        let script = build_toast_powershell_script(title, body);
        let _ = std::thread::Builder::new()
            .name("tracebox-win-toast".to_string())
            .spawn(move || {
                let _ = run_hidden_toast_powershell(&script, Duration::from_secs(12));
            });

        true
    }

    /// Send an immediate test toast notification, bypassing the 15-second dedupe window.
    pub fn send_test(&self) -> Result<(), String> {
        let script = build_toast_powershell_script(
            "tracebox v1.0",
            "Windows 11 native toast alerting is active and verified.",
        );
        if self.dry_run {
            return Ok(());
        }
        run_hidden_toast_powershell(&script, TEST_TOAST_TIMEOUT)
    }

    fn check_and_record_dedupe(&self, key: &str, now: Instant) -> bool {
        let Ok(mut guard) = self.last_sent.lock() else {
            return false;
        };
        if let Some(&prev) = guard.get(key) {
            if now.saturating_duration_since(prev) < DEDUPE_WINDOW {
                return false;
            }
        }
        guard.insert(key.to_string(), now);
        if guard.len() > 256 {
            let cutoff = DEDUPE_WINDOW * 4;
            guard.retain(|_, ts| now.saturating_duration_since(*ts) < cutoff);
        }
        true
    }
}

fn normalize_title_key(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Escape XML special characters (`<`, `>`, `&`, `"`, `'`) and strip illegal XML control chars.
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' | '\n' | '\t' => out.push(' '),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Build the ToastGeneric XML payload with bounded, XML-escaped title and body.
fn build_toast_xml(title: &str, body: &str) -> String {
    let safe_title: String = escape_xml(title.trim()).chars().take(160).collect();
    let safe_body: String = escape_xml(body.trim()).chars().take(480).collect();
    format!(
        r#"<toast duration="short"><visual><binding template="ToastGeneric"><text>{safe_title}</text><text>{safe_body}</text></binding></visual></toast>"#
    )
}

/// Build a PowerShell WinRT script that registers a lightweight HKCU AppUserModelId
/// (`Tracebox.Desktop` -> `tracebox`) and displays a native Windows 11 toast
/// with zero PowerShell string interpolation risk (XML embedded inside a single-quoted literal).
fn build_toast_powershell_script(title: &str, body: &str) -> String {
    let xml = build_toast_xml(title, body);
    // Single-quoted PowerShell literals perform zero expansion; double any `'` defensively.
    let ps_safe_xml = xml.replace('\'', "''");
    format!(
        concat!(
            "$ErrorActionPreference = 'Stop';\n",
            "$appId = '{app_id}';\n",
            "$fallbackId = '{fallback_id}';\n",
            "try {{\n",
            "  $regPath = \"HKCU:\\Software\\Classes\\AppUserModelId\\$appId\";\n",
            "  if (-not (Test-Path $regPath)) {{\n",
            "    New-Item -Path $regPath -Force | Out-Null;\n",
            "    New-ItemProperty -Path $regPath -Name 'DisplayName' -Value 'tracebox' -PropertyType String -Force | Out-Null;\n",
            "  }}\n",
            "}} catch {{ }}\n",
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;\n",
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;\n",
            "$xmlText = '{xml}';\n",
            "$doc = New-Object Windows.Data.Xml.Dom.XmlDocument;\n",
            "$doc.LoadXml($xmlText);\n",
            "$toast = New-Object Windows.UI.Notifications.ToastNotification $doc;\n",
            "try {{\n",
            "  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast);\n",
            "}} catch {{\n",
            "  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($fallbackId).Show($toast);\n",
            "}}\n"
        ),
        app_id = TRACEBOX_APP_ID,
        fallback_id = FALLBACK_PS_APP_ID,
        xml = ps_safe_xml,
    )
}

/// Encode a UTF-8 script as UTF-16LE Base64 for PowerShell `-EncodedCommand` so arbitrary
/// characters/quotes are never mangled by Windows command-line parsing.
fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(windows)]
fn run_hidden_toast_powershell(script: &str, timeout: Duration) -> Result<(), String> {
    let encoded = encode_powershell_utf16le_base64(script);
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn hidden PowerShell for toast: {e}"))?;
    crate::engine::register_internal_child_pid(child.id());

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child
                    .wait_with_output()
                    .map_err(|e| format!("Failed collecting PowerShell toast output: {e}"))?;
                if output.status.success() {
                    return Ok(());
                }
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit code {:?}", output.status.code())
                };
                return Err(format!("Windows toast dispatch failed: {detail}"));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Windows toast PowerShell timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("Failed polling toast PowerShell process: {e}"));
            }
        }
    }
}

#[cfg(not(windows))]
fn run_hidden_toast_powershell(_script: &str, _timeout: Duration) -> Result<(), String> {
    Err("WindowsToastNotifier is only supported on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escaping_handles_all_five_entities_and_control_chars() {
        let raw = "Alert <CRITICAL> & \"stealer\" 'Login Data'\0\nLine2";
        let escaped = escape_xml(raw);
        assert_eq!(
            escaped,
            "Alert &lt;CRITICAL&gt; &amp; &quot;stealer&quot; &apos;Login Data&apos; Line2"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));
        assert!(!escaped.contains('\0'));

        let xml = build_toast_xml("A&B <C>", "\"D\" 'E'");
        assert!(xml.contains("<text>A&amp;B &lt;C&gt;</text>"));
        assert!(xml.contains("<text>&quot;D&quot; &apos;E&apos;</text>"));

        let script = build_toast_powershell_script("$(calc.exe) & <tag>", "body 'quote'");
        assert!(script.contains("Windows.UI.Notifications.ToastNotificationManager"));
        assert!(script.contains("&lt;tag&gt;"));
        assert!(script.contains("&apos;quote&apos;"));
    }

    #[test]
    fn disabled_notifier_is_noop_and_does_not_prime_dedupe() {
        let notifier = WindowsToastNotifier::new_dry_run();
        assert!(!notifier.notify("Canary Trip", "body", false));
        // Since disabled call must not record dedupe, enabling immediately dispatches!
        assert!(notifier.notify("Canary Trip", "body", true));
    }

    #[test]
    fn dedupe_window_suppresses_duplicates_within_15s_and_allows_after() {
        let notifier = WindowsToastNotifier::new_dry_run();

        // First send succeeds
        assert!(notifier.notify("Vault Alert: Brave Login Data", "body 1", true));
        // Duplicate with different casing/whitespace within 15s is suppressed
        assert!(!notifier.notify("  vault alert:   brave login data ", "body 2", true));
        // Distinct title is still allowed
        assert!(notifier.notify("Vault Alert: SSH Keys", "body 3", true));

        // Simulate 16 seconds elapsed for the first key and verify it can fire again
        let t0 = Instant::now();
        let key = normalize_title_key("Vault Alert: Brave Login Data");
        {
            let mut guard = notifier.last_sent.lock().expect("lock");
            guard.insert(
                key.clone(),
                t0.checked_sub(Duration::from_secs(16)).unwrap_or(t0),
            );
        }
        assert!(notifier.check_and_record_dedupe(&key, t0));
        // Immediate follow-up at same instant is suppressed again
        assert!(!notifier.check_and_record_dedupe(&key, t0));
    }

    #[test]
    fn utf16le_base64_encoding_matches_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        // "A" in UTF-16LE is [0x41, 0x00] -> "QQA="
        assert_eq!(encode_powershell_utf16le_base64("A"), "QQA=");
    }
}
