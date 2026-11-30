use std::path::Path;

#[cfg(windows)]
use winreg::{enums::*, RegKey};

const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "Tracebox";

/// Builds the exact HKCU Run command string for a given executable path.
pub fn format_autostart_command(exe_path: &Path) -> String {
    format!("\"{}\" --minimized", exe_path.display())
}

/// Returns the autostart command targeting the currently running executable.
pub fn current_exe_autostart_command() -> String {
    match std::env::current_exe() {
        Ok(path) => format_autostart_command(&path),
        Err(_) => r#""tracebox.exe" --minimized"#.to_string(),
    }
}

/// Reads the live HKCU Run registry value if present.
#[cfg(windows)]
pub fn read_registered_command() -> Option<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_READ).ok()?;
    let val: String = key.get_value(VALUE_NAME).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(not(windows))]
pub fn read_registered_command() -> Option<String> {
    None
}

/// Returns true when Tracebox is registered in HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
pub fn is_enabled() -> bool {
    read_registered_command().is_some()
}

/// Returns the active registered command string, or the default command string for the current executable.
pub fn command_string() -> String {
    read_registered_command().unwrap_or_else(current_exe_autostart_command)
}

/// Enables or disables Tracebox Windows login autostart under HKCU Run.
#[cfg(windows)]
pub fn set_enabled(enabled: bool) -> Result<String, String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey_with_flags(RUN_KEY_PATH, KEY_READ | KEY_WRITE)
        .map_err(|e| format!("Failed to open HKCU Run registry key: {e}"))?;

    if enabled {
        let cmd = current_exe_autostart_command();
        key.set_value(VALUE_NAME, &cmd)
            .map_err(|e| format!("Failed to write HKCU Run\\{VALUE_NAME}: {e}"))?;
        Ok(cmd)
    } else {
        match key.delete_value(VALUE_NAME) {
            Ok(()) => Ok(current_exe_autostart_command()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(current_exe_autostart_command()),
            Err(e) => Err(format!("Failed to delete HKCU Run\\{VALUE_NAME}: {e}")),
        }
    }
}

#[cfg(not(windows))]
pub fn set_enabled(_enabled: bool) -> Result<String, String> {
    Err("Windows registry autostart is only supported on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn formats_quoted_minimized_command() {
        let exe = PathBuf::from(
            r"C:\Program Files\Tracebox\tracebox.exe",
        );
        assert_eq!(
            format_autostart_command(&exe),
            r#""C:\Program Files\Tracebox\tracebox.exe" --minimized"#
        );
    }
}
