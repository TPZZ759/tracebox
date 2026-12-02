use crate::engine::types::{utc_now_iso, ProcessIntegrityVerdict};
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_VERDICT_CACHE: usize = 256;
const MAX_DLL_SIG_CACHE: usize = 512;

const SUSPICIOUS_PARENTS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "python.exe",
    "pythonw.exe",
];

const STAGING_DIR_FRAGMENTS: &[&str] = &[
    r"\temp\",
    r"\tmp\",
    r"\downloads\",
    r"\users\public\",
    r"\appdata\local\temp\",
];

struct CachedVerdict {
    verdict: ProcessIntegrityVerdict,
    cached_at: Instant,
}

pub struct ProcessIntegrityGate {
    cache: RwLock<HashMap<(u32, u64), CachedVerdict>>,
    dll_sig_cache: RwLock<HashMap<String, (bool, String)>>,
}

impl Default for ProcessIntegrityGate {
    fn default() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            dll_sig_cache: RwLock::new(HashMap::new()),
        }
    }
}

impl ProcessIntegrityGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn invalidate_pid(&self, pid: u32) {
        if let Ok(mut guard) = self.cache.write() {
            guard.retain(|&(k_pid, _), _| k_pid != pid);
        }
    }

    pub fn cached_verdicts(&self) -> Vec<ProcessIntegrityVerdict> {
        let Ok(guard) = self.cache.read() else {
            return Vec::new();
        };
        let mut out: Vec<ProcessIntegrityVerdict> =
            guard.values().map(|c| c.verdict.clone()).collect();
        out.sort_by(|a, b| b.checked_at.cmp(&a.checked_at));
        out
    }

    #[cfg(test)]
    pub(crate) fn insert_test_verdict(&self, verdict: ProcessIntegrityVerdict) {
        if let Ok(mut guard) = self.cache.write() {
            guard.insert(
                (verdict.pid, verdict.create_time_100ns),
                CachedVerdict {
                    verdict,
                    cached_at: Instant::now(),
                },
            );
        }
    }

    pub fn verify_pid(&self, pid: u32, expected_owners: &[String]) -> ProcessIntegrityVerdict {
        #[cfg(windows)]
        {
            win32_integrity::verify_pid_impl(self, pid, expected_owners)
        }
        #[cfg(not(windows))]
        {
            let _ = expected_owners;
            ProcessIntegrityVerdict {
                pid,
                checked_at: utc_now_iso(),
                failure_reasons: vec!["Process integrity gate requires Windows".to_string()],
                ..Default::default()
            }
        }
    }
}

pub fn normalize_dos_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

pub fn extract_basename_lower(path: &str) -> String {
    normalize_dos_path(path)
        .trim_end_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .to_string()
}

pub fn nt_device_path_to_dos(nt_path: &str, dev_map: &[(String, String)]) -> String {
    let lower = nt_path
        .trim()
        .trim_matches('"')
        .trim_end_matches('\0')
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut best_len = 0usize;
    let mut best_result: Option<String> = None;
    for (dev, dos) in dev_map {
        let dev_norm = dev.trim_end_matches('\\').to_ascii_lowercase();
        if dev_norm.is_empty() {
            continue;
        }
        if let Some(rest) = lower.strip_prefix(&dev_norm) {
            if (rest.is_empty() || rest.starts_with('\\')) && dev_norm.len() > best_len {
                let dos_norm = dos.trim_end_matches('\\').to_ascii_lowercase();
                best_len = dev_norm.len();
                best_result = Some(format!("{dos_norm}{rest}"));
            }
        }
    }
    best_result.unwrap_or(lower)
}

pub fn normalize_nt_device_path(raw: &str) -> String {
    let normalized_slashes = raw
        .trim()
        .trim_matches('"')
        .trim_end_matches('\0')
        .replace('/', "\\");
    let mut stripped = normalized_slashes
        .strip_prefix(r"\\?\")
        .or_else(|| normalized_slashes.strip_prefix(r"\??\"))
        .unwrap_or(&normalized_slashes)
        .to_string();
    if stripped
        .get(..15)
        .is_some_and(|s| s.eq_ignore_ascii_case(r"\\.\globalroot\"))
    {
        stripped = format!(r"\{}", stripped.get(15..).unwrap_or(""));
    } else if stripped
        .get(..11)
        .is_some_and(|s| s.eq_ignore_ascii_case(r"globalroot\"))
    {
        stripped = format!(r"\{}", stripped.get(11..).unwrap_or(""));
    } else if stripped
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case(r"device\"))
    {
        stripped = format!(r"\{stripped}");
    }
    if stripped
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case(r"\device\"))
    {
        #[cfg(windows)]
        {
            return win32_integrity::translate_nt_device_cached(&stripped);
        }
    }
    stripped.to_ascii_lowercase()
}

pub fn current_device_to_dos_map() -> Vec<(String, String)> {
    #[cfg(windows)]
    {
        win32_integrity::device_to_dos_map_cached()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn query_process_image_path(pid: u32) -> Option<String> {
    #[cfg(windows)]
    {
        win32_integrity::query_process_image_path_win32(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

pub fn detect_cdp_flags(cmdline: &str) -> Vec<String> {
    let lower = cmdline.to_ascii_lowercase();
    let mut found = Vec::new();
    for needle in [
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--load-extension",
    ] {
        if lower.contains(needle) {
            found.push(needle.to_string());
        }
    }
    if lower.contains("--disable-features") && lower.contains("lockprofilecookiedatabase") {
        found.push("--disable-features=lockprofilecookiedatabase".to_string());
    }
    found
}

pub fn is_suspicious_parent_name(parent_name: &str) -> bool {
    let base = extract_basename_lower(parent_name);
    SUSPICIOUS_PARENTS.contains(&base.as_str())
}

pub fn check_canonical_path_and_signer(
    exe_path: &str,
    signer_cn: &str,
    expected_owners: &[String],
) -> (bool, Option<String>) {
    let norm = normalize_dos_path(exe_path);
    let base = extract_basename_lower(&norm);
    let cn_l = signer_cn.trim().to_ascii_lowercase();

    if norm.is_empty() {
        return (false, Some("Empty executable path".to_string()));
    }

    if Path::new(exe_path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || norm.split('\\').any(|seg| seg == "..")
    {
        return (
            false,
            Some(format!("Path contains parent traversal ('..'): {exe_path}")),
        );
    }

    for frag in STAGING_DIR_FRAGMENTS {
        if norm.contains(frag) {
            return (
                false,
                Some(format!("Executable running from staging directory ({frag})")),
            );
        }
    }

    if !expected_owners.is_empty()
        && !expected_owners.iter().any(|o| o.eq_ignore_ascii_case(&base))
    {
        return (
            false,
            Some(format!(
                "Process '{base}' is not in trusted owners {expected_owners:?}"
            )),
        );
    }

    match base.as_str() {
        "chrome.exe" => {
            let path_ok = norm == r"c:\program files\google\chrome\application\chrome.exe"
                || norm == r"c:\program files (x86)\google\chrome\application\chrome.exe";
            if !path_ok {
                return (
                    false,
                    Some(format!("Non-canonical chrome.exe path: {exe_path}")),
                );
            }
            if !cn_l.contains("google") {
                return (
                    false,
                    Some(format!("Unexpected chrome.exe signer CN: '{signer_cn}'")),
                );
            }
        }
        "brave.exe" => {
            let path_ok = norm == r"c:\program files\bravesoftware\brave-browser\application\brave.exe"
                || norm == r"c:\program files (x86)\bravesoftware\brave-browser\application\brave.exe";
            if !path_ok {
                return (
                    false,
                    Some(format!("Non-canonical brave.exe path: {exe_path}")),
                );
            }
            if !cn_l.contains("brave software") {
                return (
                    false,
                    Some(format!("Unexpected brave.exe signer CN: '{signer_cn}'")),
                );
            }
        }
        "msedge.exe" | "msedgewebview2.exe" => {
            let is_webview = base == "msedgewebview2.exe";
            let path_ok = norm.starts_with(r"c:\program files (x86)\microsoft\edge\")
                || norm.starts_with(r"c:\program files\microsoft\edge\")
                || (is_webview
                    && (norm.starts_with(r"c:\program files (x86)\microsoft\edgewebview\")
                        || norm.starts_with(r"c:\program files\microsoft\edgewebview\")));
            if !path_ok {
                return (
                    false,
                    Some(format!("Non-canonical Edge path: {exe_path}")),
                );
            }
            if !cn_l.contains("microsoft") {
                return (
                    false,
                    Some(format!("Unexpected Edge signer CN: '{signer_cn}'")),
                );
            }
        }
        "firefox.exe" => {
            let path_ok = norm == r"c:\program files\mozilla firefox\firefox.exe"
                || norm == r"c:\program files (x86)\mozilla firefox\firefox.exe";
            if !path_ok {
                return (
                    false,
                    Some(format!("Non-canonical firefox.exe path: {exe_path}")),
                );
            }
            if !cn_l.contains("mozilla") {
                return (
                    false,
                    Some(format!("Unexpected firefox.exe signer CN: '{signer_cn}'")),
                );
            }
        }
        _ => {}
    }

    (true, None)
}

pub fn verify_authenticode_native(path: &str) -> (bool, String, String) {
    #[cfg(windows)]
    {
        win32_integrity::verify_authenticode_win32(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        (false, "UNSUPPORTED_OS".to_string(), String::new())
    }
}

#[cfg(windows)]
mod win32_integrity {
    use super::*;
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Read;
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, NtQueryInformationThread, ProcessBasicInformation,
        ProcessWow64Information, ThreadQuerySetWin32StartAddress,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
        CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        szOID_COMMON_NAME, CertGetNameStringW, CERT_NAME_ATTR_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetLogicalDriveStringsW, QueryDosDeviceW, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32EnumProcessModulesEx, K32GetMappedFileNameW, LIST_MODULES_ALL,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenThread, QueryFullProcessImageNameW, PEB,
        PROCESS_BASIC_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_VM_READ, RTL_USER_PROCESS_PARAMETERS, THREAD_QUERY_LIMITED_INFORMATION,
    };

    const MIB_TCP_STATE_LISTEN: u32 = 2;

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    pub fn query_process_image_path_win32(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok_name = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok_name != 0 && len > 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]);
                if !path.is_empty() {
                    return Some(path);
                }
            }
            None
        }
    }

    fn query_process_path_and_times(pid: u32) -> Option<(String, u64)> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok_name = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            let path = if ok_name != 0 && len > 0 {
                String::from_utf16_lossy(&buf[..len as usize])
            } else {
                String::new()
            };

            let mut create_ft: FILETIME = std::mem::zeroed();
            let mut exit_ft: FILETIME = std::mem::zeroed();
            let mut kernel_ft: FILETIME = std::mem::zeroed();
            let mut user_ft: FILETIME = std::mem::zeroed();
            let ok_time = GetProcessTimes(
                h,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            );
            CloseHandle(h);
            let create_100ns = if ok_time != 0 {
                filetime_to_u64(create_ft)
            } else {
                0
            };
            Some((path, create_100ns))
        }
    }

    unsafe fn extract_cn_from_wvt_state(state_data: HANDLE) -> String {
        if state_data.is_null() {
            return String::new();
        }
        let prov_data = WTHelperProvDataFromStateData(state_data);
        if prov_data.is_null() {
            return String::new();
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0);
        if sgnr.is_null() {
            return String::new();
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return String::new();
        }
        let mut cn_buf = [0u16; 256];
        let written = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_ATTR_TYPE,
            0,
            szOID_COMMON_NAME.cast(),
            cn_buf.as_mut_ptr(),
            cn_buf.len() as u32,
        );
        if written > 1 {
            return String::from_utf16_lossy(&cn_buf[..(written as usize - 1)]);
        }
        let fallback_written = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            cn_buf.as_mut_ptr(),
            cn_buf.len() as u32,
        );
        if fallback_written > 1 {
            String::from_utf16_lossy(&cn_buf[..(fallback_written as usize - 1)])
        } else {
            String::new()
        }
    }

    unsafe fn verify_catalog_with_alg(
        wide_path: &[u16],
        hfile: HANDLE,
        hash_alg: Option<&str>,
    ) -> Option<(bool, String, String)> {
        let mut cat_admin: isize = 0;
        let acquired = if let Some(alg) = hash_alg {
            let wide_alg = to_wide_null(alg);
            CryptCATAdminAcquireContext2(
                &mut cat_admin,
                std::ptr::null(),
                wide_alg.as_ptr(),
                std::ptr::null(),
                0,
            )
        } else {
            CryptCATAdminAcquireContext(&mut cat_admin, std::ptr::null(), 0)
        };
        if acquired == 0 {
            return None;
        }

        let mut hash_len: u32 = 64;
        let mut hash_buf = vec![0u8; hash_len as usize];
        let ok_hash = CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            hfile,
            &mut hash_len,
            hash_buf.as_mut_ptr(),
            0,
        );
        if ok_hash == 0 {
            let err = GetLastError();
            if err == 122 && hash_len > 0 && hash_len <= 1024 {
                hash_buf.resize(hash_len as usize, 0);
                if CryptCATAdminCalcHashFromFileHandle2(
                    cat_admin,
                    hfile,
                    &mut hash_len,
                    hash_buf.as_mut_ptr(),
                    0,
                ) == 0
                {
                    CryptCATAdminReleaseContext(cat_admin, 0);
                    return None;
                }
            } else {
                CryptCATAdminReleaseContext(cat_admin, 0);
                return None;
            }
        }
        hash_buf.truncate(hash_len as usize);

        let cat_info_handle = CryptCATAdminEnumCatalogFromHash(
            cat_admin,
            hash_buf.as_ptr(),
            hash_len,
            0,
            std::ptr::null_mut(),
        );
        if cat_info_handle == 0 {
            CryptCATAdminReleaseContext(cat_admin, 0);
            return None;
        }

        let mut cat_info = CATALOG_INFO {
            cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        let ok_info = CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0);
        if ok_info == 0 {
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
            CryptCATAdminReleaseContext(cat_admin, 0);
            return None;
        }

        let member_tag: String = hash_buf.iter().map(|b| format!("{b:02X}")).collect();
        let wide_tag = to_wide_null(&member_tag);

        let mut wci = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: wide_tag.as_ptr(),
            pcwszMemberFilePath: wide_path.as_ptr(),
            hMemberFile: hfile,
            pbCalculatedFileHash: hash_buf.as_mut_ptr(),
            cbCalculatedFileHash: hash_len,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: cat_admin,
        };

        let mut wvt = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &mut wci,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            (&mut wvt as *mut WINTRUST_DATA).cast(),
        );
        let cn = if status == 0 {
            extract_cn_from_wvt_state(wvt.hWVTStateData)
        } else {
            String::new()
        };

        wvt.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            (&mut wvt as *mut WINTRUST_DATA).cast(),
        );

        CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
        CryptCATAdminReleaseContext(cat_admin, 0);

        if status == 0 {
            Some((true, "VALID_CATALOG_SIGNED".to_string(), cn))
        } else {
            Some((false, format!("CATALOG_STATUS_0x{:08X}", status as u32), cn))
        }
    }

    fn verify_catalog_signature(path: &str) -> Option<(bool, String, String)> {
        unsafe {
            let wide_path = to_wide_null(path);
            let hfile = CreateFileW(
                wide_path.as_ptr(),
                0x8000_0000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            );
            if hfile == INVALID_HANDLE_VALUE || hfile.is_null() {
                return None;
            }

            // Try SHA-256 catalog database first (Windows 10/11 & Server 2022/2025 inbox binaries),
            // then fall back to the legacy SHA-1 catalog context if not found or invalid.
            let sha256_res = verify_catalog_with_alg(&wide_path, hfile, Some("SHA256"));
            if let Some((true, _, _)) = sha256_res {
                CloseHandle(hfile);
                return sha256_res;
            }
            let sha1_res = verify_catalog_with_alg(&wide_path, hfile, None);
            CloseHandle(hfile);
            if let Some((true, _, _)) = sha1_res {
                return sha1_res;
            }
            sha256_res.or(sha1_res)
        }
    }

    pub fn verify_authenticode_win32(path: &str) -> (bool, String, String) {
        let trimmed = path.trim();
        if trimmed.is_empty() || !Path::new(trimmed).exists() {
            return (false, "FILE_MISSING".to_string(), String::new());
        }
        let wide = to_wide_null(trimmed);
        unsafe {
            let mut file_info = WINTRUST_FILE_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: wide.as_ptr(),
                hFile: std::ptr::null_mut(),
                pgKnownSubject: std::ptr::null_mut(),
            };
            let mut wvt = WINTRUST_DATA {
                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                pPolicyCallbackData: std::ptr::null_mut(),
                pSIPClientData: std::ptr::null_mut(),
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_FILE,
                Anonymous: WINTRUST_DATA_0 {
                    pFile: &mut file_info,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                hWVTStateData: std::ptr::null_mut(),
                pwszURLReference: std::ptr::null_mut(),
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                dwUIContext: 0,
                pSignatureSettings: std::ptr::null_mut(),
            };

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut wvt as *mut WINTRUST_DATA).cast(),
            );
            let cn = if status == 0 {
                extract_cn_from_wvt_state(wvt.hWVTStateData)
            } else {
                String::new()
            };

            wvt.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut wvt as *mut WINTRUST_DATA).cast(),
            );

            if status == 0 {
                return (true, "VALID_SIGNED".to_string(), cn);
            }

            // TRUST_E_NOSIGNATURE = 0x800B0100 -> check Windows catalog database
            if status as u32 == 0x800B_0100 {
                if let Some(cat_res) = verify_catalog_signature(trimmed) {
                    return cat_res;
                }
                return (false, "UNSIGNED".to_string(), String::new());
            }

            (false, format!("UNTRUSTED_0x{:08X}", status as u32), cn)
        }
    }

    fn device_to_dos_map() -> Vec<(String, String)> {
        let mut out = Vec::new();
        unsafe {
            let mut drives_buf = [0u16; 512];
            let n = GetLogicalDriveStringsW(drives_buf.len() as u32, drives_buf.as_mut_ptr());
            if n == 0 {
                return out;
            }
            let slice = &drives_buf[..n as usize];
            for part in slice.split(|&c| c == 0) {
                if part.len() < 2 {
                    continue;
                }
                let drive = String::from_utf16_lossy(part);
                let drive_no_slash = drive.trim_end_matches('\\');
                let wide_drive = to_wide_null(drive_no_slash);
                let mut target = [0u16; 512];
                let tlen = QueryDosDeviceW(
                    wide_drive.as_ptr(),
                    target.as_mut_ptr(),
                    target.len() as u32,
                );
                if tlen > 0 {
                    let raw_dev = String::from_utf16_lossy(&target[..tlen as usize]);
                    let dev = raw_dev
                        .split('\0')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if !dev.is_empty() {
                        out.push((dev, drive_no_slash.to_ascii_lowercase()));
                    }
                }
            }
        }
        // Sort longest device prefix first so \Device\HarddiskVolume10 always precedes \Device\HarddiskVolume1
        out.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        out
    }

    type DeviceMapCacheEntry = Option<(Instant, Vec<(String, String)>)>;

    fn device_map_cache() -> &'static RwLock<DeviceMapCacheEntry> {
        static DEV_MAP_CACHE: std::sync::OnceLock<RwLock<DeviceMapCacheEntry>> =
            std::sync::OnceLock::new();
        DEV_MAP_CACHE.get_or_init(|| RwLock::new(None))
    }

    pub fn device_to_dos_map_cached() -> Vec<(String, String)> {
        const MAP_TTL: Duration = Duration::from_secs(60);
        if let Ok(guard) = device_map_cache().read() {
            if let Some((ts, ref map)) = *guard {
                if ts.elapsed() < MAP_TTL {
                    return map.clone();
                }
            }
        }
        let fresh = device_to_dos_map();
        if let Ok(mut guard) = device_map_cache().write() {
            *guard = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    pub fn translate_nt_device_cached(nt_path: &str) -> String {
        const MAP_TTL: Duration = Duration::from_secs(60);
        const MISS_REFRESH_COOLDOWN: Duration = Duration::from_secs(2);

        let mut should_refresh = true;
        let mut stale_miss_eligible = false;
        if let Ok(guard) = device_map_cache().read() {
            if let Some((ts, ref map)) = *guard {
                if ts.elapsed() < MAP_TTL {
                    let translated = nt_device_path_to_dos(nt_path, map);
                    if !translated.starts_with(r"\device\") {
                        return translated;
                    }
                    should_refresh = false;
                    if ts.elapsed() >= MISS_REFRESH_COOLDOWN {
                        stale_miss_eligible = true;
                    }
                }
            }
        }

        if should_refresh || stale_miss_eligible {
            let fresh = device_to_dos_map();
            let translated = nt_device_path_to_dos(nt_path, &fresh);
            if let Ok(mut guard) = device_map_cache().write() {
                *guard = Some((Instant::now(), fresh));
            }
            return translated;
        }

        nt_path.trim_end_matches('\0').to_ascii_lowercase()
    }

    fn read_pe_entry_and_size(bytes: &[u8]) -> Option<(u32, u32)> {
        if bytes.len() < 0x40 || bytes[0] != b'M' || bytes[1] != b'Z' {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(bytes[0x3C..0x40].try_into().ok()?) as usize;
        if e_lfanew + 0x58 > bytes.len() {
            return None;
        }
        if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return None;
        }
        let opt = e_lfanew + 24;
        let entry = u32::from_le_bytes(bytes[opt + 16..opt + 20].try_into().ok()?);
        let size_of_image = u32::from_le_bytes(bytes[opt + 56..opt + 60].try_into().ok()?);
        Some((entry, size_of_image))
    }

    fn read_cmdline_from_peb(h: HANDLE, peb_addr: usize, is_wow64: bool) -> Option<String> {
        unsafe {
            let mut bytes_read: usize = 0;
            if is_wow64 {
                // 32-bit PEB: ProcessParameters at +0x10, RTL_USER_PROCESS_PARAMETERS.CommandLine UNICODE_STRING at +0x40 (Length u16, MaxLength u16, Buffer u32)
                let mut params_ptr32: u32 = 0;
                if ReadProcessMemory(
                    h,
                    (peb_addr + 0x10) as *const c_void,
                    (&mut params_ptr32 as *mut u32).cast(),
                    4,
                    &mut bytes_read,
                ) == 0
                    || params_ptr32 == 0
                {
                    return None;
                }
                #[repr(C)]
                struct UnicodeString32 {
                    length: u16,
                    max_length: u16,
                    buffer: u32,
                }
                let mut ustr = UnicodeString32 {
                    length: 0,
                    max_length: 0,
                    buffer: 0,
                };
                if ReadProcessMemory(
                    h,
                    (params_ptr32 as usize + 0x40) as *const c_void,
                    (&mut ustr as *mut UnicodeString32).cast(),
                    std::mem::size_of::<UnicodeString32>(),
                    &mut bytes_read,
                ) == 0
                    || ustr.length == 0
                    || ustr.buffer == 0
                {
                    return None;
                }
                let byte_len = (ustr.length as usize).min(16_384);
                let mut wide = vec![0u16; byte_len / 2];
                if ReadProcessMemory(
                    h,
                    ustr.buffer as usize as *const c_void,
                    wide.as_mut_ptr().cast(),
                    wide.len() * 2,
                    &mut bytes_read,
                ) == 0
                {
                    return None;
                }
                return Some(String::from_utf16_lossy(&wide));
            }

            let mut peb: PEB = std::mem::zeroed();
            if ReadProcessMemory(
                h,
                peb_addr as *const c_void,
                (&mut peb as *mut PEB).cast(),
                std::mem::size_of::<PEB>(),
                &mut bytes_read,
            ) == 0
                || peb.ProcessParameters.is_null()
            {
                return None;
            }
            let mut params: RTL_USER_PROCESS_PARAMETERS = std::mem::zeroed();
            if ReadProcessMemory(
                h,
                peb.ProcessParameters.cast(),
                (&mut params as *mut RTL_USER_PROCESS_PARAMETERS).cast(),
                std::mem::size_of::<RTL_USER_PROCESS_PARAMETERS>(),
                &mut bytes_read,
            ) == 0
                || params.CommandLine.Length == 0
                || params.CommandLine.Buffer.is_null()
            {
                return None;
            }
            let byte_len = (params.CommandLine.Length as usize).min(16_384);
            let mut wide = vec![0u16; byte_len / 2];
            if ReadProcessMemory(
                h,
                params.CommandLine.Buffer.cast(),
                wide.as_mut_ptr().cast(),
                wide.len() * 2,
                &mut bytes_read,
            ) == 0
            {
                return None;
            }
            Some(String::from_utf16_lossy(&wide))
        }
    }

    fn loopback_listening_ports_for_pid(pid: u32) -> Vec<u16> {
        let mut ports = Vec::new();
        unsafe {
            // IPv4 TCP
            let mut size: u32 = 0;
            let _ = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size > 0 && size <= 4 * 1024 * 1024 {
                let mut buf = vec![0u8; size as usize];
                if GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let count = table.dwNumEntries as usize;
                    let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                    for r in rows {
                        if r.dwOwningPid == pid && r.dwState == MIB_TCP_STATE_LISTEN {
                            let ip = std::net::Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                            if ip.is_loopback() {
                                let port = u16::from_be(r.dwLocalPort as u16);
                                if port != 0 && !ports.contains(&port) {
                                    ports.push(port);
                                }
                            }
                        }
                    }
                }
            }

            // IPv6 TCP
            let mut size6: u32 = 0;
            let _ = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size6 > 0 && size6 <= 4 * 1024 * 1024 {
                let mut buf6 = vec![0u8; size6 as usize];
                if GetExtendedTcpTable(
                    buf6.as_mut_ptr().cast(),
                    &mut size6,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == 0
                {
                    let table6 = &*(buf6.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                    let count = table6.dwNumEntries as usize;
                    let rows = std::slice::from_raw_parts(table6.table.as_ptr(), count);
                    for r in rows {
                        if r.dwOwningPid == pid && r.dwState == MIB_TCP_STATE_LISTEN {
                            let ip6 = std::net::Ipv6Addr::from(r.ucLocalAddr);
                            if ip6.is_loopback() {
                                let port = u16::from_be(r.dwLocalPort as u16);
                                if port != 0 && !ports.contains(&port) {
                                    ports.push(port);
                                }
                            }
                        }
                    }
                }
            }
        }
        ports.sort_unstable();
        ports
    }

    fn verify_dll_cached(gate: &ProcessIntegrityGate, dll_path: &str) -> (bool, String) {
        let key = normalize_dos_path(dll_path);
        if let Ok(guard) = gate.dll_sig_cache.read() {
            if let Some(hit) = guard.get(&key) {
                return hit.clone();
            }
        }
        let (valid, status, cn) = verify_authenticode_win32(dll_path);
        let label = if cn.is_empty() { status } else { cn };
        if let Ok(mut guard) = gate.dll_sig_cache.write() {
            if guard.len() >= MAX_DLL_SIG_CACHE {
                guard.clear();
            }
            guard.insert(key, (valid, label.clone()));
        }
        (valid, label)
    }

    fn apply_expected_owners(
        base: &ProcessIntegrityVerdict,
        expected_owners: &[String],
    ) -> ProcessIntegrityVerdict {
        let mut out = base.clone();
        if !expected_owners.is_empty() {
            let base_name = extract_basename_lower(&out.exe_path);
            if !expected_owners
                .iter()
                .any(|o| o.eq_ignore_ascii_case(&base_name))
            {
                out.canonical_path_ok = false;
                out.trusted = false;
                out.failure_reasons.push(format!(
                    "Gate 1 Process '{base_name}' is not in trusted owners {expected_owners:?}"
                ));
            }
        }
        out
    }

    pub fn verify_pid_impl(
        gate: &ProcessIntegrityGate,
        pid: u32,
        expected_owners: &[String],
    ) -> ProcessIntegrityVerdict {
        let Some((exe_path, create_time_100ns)) = query_process_path_and_times(pid) else {
            return ProcessIntegrityVerdict {
                pid,
                checked_at: utc_now_iso(),
                failure_reasons: vec![format!("Unable to query PID {pid} image path")],
                ..Default::default()
            };
        };

        // Check owner-independent cache keyed by (pid, create_time_100ns)
        if let Ok(guard) = gate.cache.read() {
            if let Some(hit) = guard.get(&(pid, create_time_100ns)) {
                if hit.cached_at.elapsed() < CACHE_TTL {
                    return apply_expected_owners(&hit.verdict, expected_owners);
                }
            }
        }

        let mut verdict = ProcessIntegrityVerdict {
            pid,
            create_time_100ns,
            process_name: extract_basename_lower(&exe_path),
            exe_path: exe_path.clone(),
            peb_image_base_ok: true,
            parent_sane: true,
            checked_at: utc_now_iso(),
            ..Default::default()
        };

        // Gate 1: Canonical install path + WinVerifyTrust CN (owner-independent for clean caching)
        let (sig_ok, sig_status, signer_cn) = verify_authenticode_win32(&exe_path);
        verdict.signature_valid = sig_ok;
        verdict.signer_cn = signer_cn.clone();
        if !sig_ok {
            verdict
                .failure_reasons
                .push(format!("Gate 1 Authenticode failed ({sig_status})"));
        }

        let (canon_ok, canon_err) =
            check_canonical_path_and_signer(&exe_path, &signer_cn, &[]);
        verdict.canonical_path_ok = canon_ok;
        if let Some(err) = canon_err {
            verdict.failure_reasons.push(format!("Gate 1 {err}"));
        }

        // Open process for Gates 2, 3, 4
        let h_proc = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if h_proc.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED
                && sig_ok
                && signer_cn.to_ascii_lowercase().contains("microsoft")
            {
                verdict.ppl_skipped = true;
            } else {
                verdict.peb_image_base_ok = false;
                verdict.failure_reasons.push(format!(
                    "Unable to open PID {pid} for VM inspection (Win32 error {err})"
                ));
            }
        } else {
            unsafe {
                let dev_map = device_to_dos_map();
                let mut pbi: PROCESS_BASIC_INFORMATION = std::mem::zeroed();
                let mut ret_len: u32 = 0;
                let st_pbi = NtQueryInformationProcess(
                    h_proc,
                    ProcessBasicInformation,
                    (&mut pbi as *mut PROCESS_BASIC_INFORMATION).cast(),
                    std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                    &mut ret_len,
                );

                let mut wow64_peb: usize = 0;
                let _ = NtQueryInformationProcess(
                    h_proc,
                    ProcessWow64Information,
                    (&mut wow64_peb as *mut usize).cast(),
                    std::mem::size_of::<usize>() as u32,
                    &mut ret_len,
                );
                let is_wow64 = wow64_peb != 0;

                if st_pbi == 0 && !pbi.PebBaseAddress.is_null() {
                    verdict.parent_pid = pbi.InheritedFromUniqueProcessId as u32;
                    if verdict.parent_pid > 4 {
                        if let Some((ppath, _)) = query_process_path_and_times(verdict.parent_pid) {
                            verdict.parent_name = extract_basename_lower(&ppath);
                            if matches!(
                                verdict.process_name.as_str(),
                                "chrome.exe" | "brave.exe" | "msedge.exe" | "firefox.exe"
                            ) && is_suspicious_parent_name(&verdict.parent_name)
                            {
                                verdict.parent_sane = false;
                                verdict.failure_reasons.push(format!(
                                    "Gate 4 suspicious parent '{}' (PID {}) spawned browser",
                                    verdict.parent_name, verdict.parent_pid
                                ));
                            }
                        }
                    }

                    // Gate 2: Anti-hollowing (PEB.ImageBaseAddress vs mapped file & disk PE header)
                    let mut bytes_read: usize = 0;
                    let mut image_base: usize = 0;
                    if is_wow64 {
                        let mut img32: u32 = 0;
                        if ReadProcessMemory(
                            h_proc,
                            (wow64_peb + 0x08) as *const c_void,
                            (&mut img32 as *mut u32).cast(),
                            4,
                            &mut bytes_read,
                        ) != 0
                        {
                            image_base = img32 as usize;
                        }
                    } else {
                        let mut peb: PEB = std::mem::zeroed();
                        if ReadProcessMemory(
                            h_proc,
                            pbi.PebBaseAddress.cast(),
                            (&mut peb as *mut PEB).cast(),
                            std::mem::size_of::<PEB>(),
                            &mut bytes_read,
                        ) != 0
                        {
                            image_base = peb.Reserved3[1] as usize;
                        }
                    }

                    if image_base == 0 {
                        verdict.peb_image_base_ok = false;
                        verdict
                            .failure_reasons
                            .push("Gate 2 failed to read PEB.ImageBaseAddress".to_string());
                    } else {
                        let mut mapped_buf = [0u16; 1024];
                        let mlen = K32GetMappedFileNameW(
                            h_proc,
                            image_base as *const c_void,
                            mapped_buf.as_mut_ptr(),
                            mapped_buf.len() as u32,
                        );
                        if mlen == 0 {
                            verdict.peb_image_base_ok = false;
                            verdict.failure_reasons.push(
                                "Gate 2 PEB.ImageBaseAddress is unbacked/hollowed".to_string(),
                            );
                        } else {
                            let mapped_nt =
                                String::from_utf16_lossy(&mapped_buf[..mlen as usize]);
                            let mapped_dos = nt_device_path_to_dos(&mapped_nt, &dev_map);
                            let expected_dos = normalize_dos_path(&exe_path);
                            if !mapped_dos.is_empty() && mapped_dos != expected_dos {
                                verdict.peb_image_base_ok = false;
                                verdict.failure_reasons.push(format!(
                                    "Gate 2 hollowing mismatch: mapped '{mapped_dos}' != '{expected_dos}'"
                                ));
                            }
                        }

                        // Compare in-memory PE EntryPoint/SizeOfImage against on-disk PE header
                        let mut mem_hdr = [0u8; 4096];
                        if ReadProcessMemory(
                            h_proc,
                            image_base as *const c_void,
                            mem_hdr.as_mut_ptr().cast(),
                            mem_hdr.len(),
                            &mut bytes_read,
                        ) != 0
                            && bytes_read >= 0x100
                        {
                            if let Some((mem_ep, mem_sz)) = read_pe_entry_and_size(&mem_hdr[..bytes_read])
                            {
                                if let Ok(mut f) = File::open(&exe_path) {
                                    let mut disk_hdr = [0u8; 4096];
                                    if let Ok(dn) = f.read(&mut disk_hdr) {
                                        if let Some((disk_ep, disk_sz)) =
                                            read_pe_entry_and_size(&disk_hdr[..dn])
                                        {
                                            if mem_ep != disk_ep || mem_sz != disk_sz {
                                                verdict.peb_image_base_ok = false;
                                                verdict.failure_reasons.push(format!(
                                                    "Gate 2 PE header mismatch (mem ep=0x{mem_ep:X}/sz=0x{mem_sz:X} vs disk ep=0x{disk_ep:X}/sz=0x{disk_sz:X})"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Gate 4a: PEB CommandLine CDP flags
                    let peb_for_cmd = if is_wow64 {
                        wow64_peb
                    } else {
                        pbi.PebBaseAddress as usize
                    };
                    if let Some(cmdline) = read_cmdline_from_peb(h_proc, peb_for_cmd, is_wow64) {
                        let flags = detect_cdp_flags(&cmdline);
                        if !flags.is_empty() {
                            verdict.failure_reasons.push(format!(
                                "Gate 4 CDP/extension bypass flags detected: {}",
                                flags.join(", ")
                            ));
                            verdict.cdp_flags_detected = flags;
                        }
                    }
                }

                // Gate 3a: EnumProcessModulesEx -> check non-system DLLs for sideloading
                let mut needed: u32 = 0;
                let mut modules = vec![std::ptr::null_mut(); 256];
                let ptr_size = std::mem::size_of::<*mut c_void>();
                if K32EnumProcessModulesEx(
                    h_proc,
                    modules.as_mut_ptr(),
                    (modules.len() * ptr_size) as u32,
                    &mut needed,
                    LIST_MODULES_ALL,
                ) != 0
                {
                    let needed_count = (needed as usize / ptr_size).min(2048);
                    if needed_count > modules.len() {
                        modules.resize(needed_count, std::ptr::null_mut());
                        let _ = K32EnumProcessModulesEx(
                            h_proc,
                            modules.as_mut_ptr(),
                            (modules.len() * ptr_size) as u32,
                            &mut needed,
                            LIST_MODULES_ALL,
                        );
                    }
                    let count = (needed as usize / ptr_size).min(modules.len());
                    let mut checked_non_sys = 0usize;
                    for &hmod in modules.iter().take(count) {
                        if hmod.is_null() {
                            continue;
                        }
                        let mut mbuf = [0u16; 1024];
                        let mlen = K32GetMappedFileNameW(
                            h_proc,
                            hmod.cast(),
                            mbuf.as_mut_ptr(),
                            mbuf.len() as u32,
                        );
                        if mlen == 0 {
                            continue;
                        }
                        let mnt = String::from_utf16_lossy(&mbuf[..mlen as usize]);
                        let mdos = nt_device_path_to_dos(&mnt, &dev_map);
                        if mdos.is_empty() || mdos == normalize_dos_path(&exe_path) {
                            continue;
                        }
                        let is_system_dll = mdos.starts_with(r"c:\windows\system32\")
                            || mdos.starts_with(r"c:\windows\syswow64\")
                            || mdos.starts_with(r"c:\windows\winsxs\");
                        if is_system_dll {
                            continue;
                        }
                        checked_non_sys += 1;
                        if checked_non_sys > 64 {
                            break;
                        }
                        let (dll_ok, dll_label) = verify_dll_cached(gate, &mdos);
                        if !dll_ok {
                            verdict
                                .untrusted_dlls
                                .push(format!("{mdos} ({dll_label})"));
                        }
                    }
                    if !verdict.untrusted_dlls.is_empty() {
                        verdict.failure_reasons.push(format!(
                            "Gate 3 untrusted/sideloaded DLLs: {}",
                            verdict.untrusted_dlls.len()
                        ));
                    }
                }

                // Gate 3b: Thread start addresses in unbacked MEM_PRIVATE memory
                let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
                    let mut te = THREADENTRY32 {
                        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
                        cntUsage: 0,
                        th32ThreadID: 0,
                        th32OwnerProcessID: 0,
                        tpBasePri: 0,
                        tpDeltaPri: 0,
                        dwFlags: 0,
                    };
                    if Thread32First(snap, &mut te) != 0 {
                        loop {
                            if te.th32OwnerProcessID == pid {
                                let ht =
                                    OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, te.th32ThreadID);
                                if !ht.is_null() {
                                    let mut start_addr: usize = 0;
                                    let mut rlen: u32 = 0;
                                    let qst = NtQueryInformationThread(
                                        ht,
                                        ThreadQuerySetWin32StartAddress,
                                        (&mut start_addr as *mut usize).cast(),
                                        std::mem::size_of::<usize>() as u32,
                                        &mut rlen,
                                    );
                                    CloseHandle(ht);
                                    if qst == 0 && start_addr != 0 {
                                        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                                        let vq = VirtualQueryEx(
                                            h_proc,
                                            start_addr as *const c_void,
                                            &mut mbi,
                                            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                                        );
                                        if vq > 0
                                            && mbi.State == MEM_COMMIT
                                            && mbi.Type == MEM_PRIVATE
                                            && (mbi.Protect == PAGE_EXECUTE_READWRITE
                                                || !matches!(
                                                    verdict.process_name.as_str(),
                                                    "chrome.exe"
                                                        | "brave.exe"
                                                        | "msedge.exe"
                                                        | "firefox.exe"
                                                        | "node.exe"
                                                        | "code.exe"
                                                ))
                                        {
                                            verdict.unbacked_thread_count += 1;
                                        }
                                    }
                                }
                            }
                            if Thread32Next(snap, &mut te) == 0 {
                                break;
                            }
                        }
                    }
                    CloseHandle(snap);
                    if verdict.unbacked_thread_count > 0 {
                        verdict.failure_reasons.push(format!(
                            "Gate 3 {} thread(s) starting in unbacked MEM_PRIVATE memory",
                            verdict.unbacked_thread_count
                        ));
                    }
                }

                CloseHandle(h_proc);
            }
        }

        // Gate 4b: Loopback CDP listening sockets owned by PID
        let loopback_ports = loopback_listening_ports_for_pid(pid);
        if !loopback_ports.is_empty() {
            let is_browser = matches!(
                verdict.process_name.as_str(),
                "chrome.exe" | "brave.exe" | "msedge.exe" | "firefox.exe"
            );
            if is_browser {
                verdict.cdp_loopback_ports = loopback_ports.clone();
                if !verdict.cdp_flags_detected.is_empty()
                    || loopback_ports.contains(&9222)
                    || loopback_ports.contains(&9229)
                {
                    verdict.failure_reasons.push(format!(
                        "Gate 4 browser loopback CDP listener ports active: {:?}",
                        loopback_ports
                    ));
                }
            }
        }

        verdict.trusted = verdict.canonical_path_ok
            && verdict.signature_valid
            && verdict.peb_image_base_ok
            && verdict.unbacked_thread_count == 0
            && verdict.untrusted_dlls.is_empty()
            && verdict.cdp_flags_detected.is_empty()
            && verdict.parent_sane
            && !verdict
                .failure_reasons
                .iter()
                .any(|r| r.contains("CDP listener"));

        if let Ok(mut guard) = gate.cache.write() {
            if guard.len() >= MAX_VERDICT_CACHE {
                guard.retain(|_, v| v.cached_at.elapsed() < CACHE_TTL);
                if guard.len() >= MAX_VERDICT_CACHE {
                    guard.clear();
                }
            }
            guard.insert(
                (pid, create_time_100ns),
                CachedVerdict {
                    verdict: verdict.clone(),
                    cached_at: Instant::now(),
                },
            );
        }

        apply_expected_owners(&verdict, expected_owners)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate1_winverifytrust_verifies_cmd_and_rejects_dummy_temp_file() {
        let cmd_path = r"C:\Windows\System32\cmd.exe";
        if Path::new(cmd_path).exists() {
            let (valid, status, cn) = verify_authenticode_native(cmd_path);
            assert!(valid, "cmd.exe should pass WinVerifyTrust/Catalog: {status}");
            assert!(
                cn.to_ascii_lowercase().contains("microsoft"),
                "expected Microsoft signer CN for cmd.exe, got '{cn}'"
            );
        }

        let dummy = std::env::temp_dir().join(format!(
            "tracebox_unsigned_dummy_{}.exe",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&dummy, b"NOT_A_SIGNED_PE_BINARY").expect("write dummy");
        let (valid, status, _) = verify_authenticode_native(&dummy.to_string_lossy());
        let _ = std::fs::remove_file(&dummy);
        assert!(!valid, "dummy temp file must not be valid signed ({status})");
    }

    #[test]
    fn gate1_and_gate4_pure_validators_catch_masquerading_and_cdp_flags() {
        let (ok, err) = check_canonical_path_and_signer(
            r"C:\Temp\chrome.exe",
            "Google LLC",
            &["chrome.exe".into()],
        );
        assert!(!ok);
        assert!(err.unwrap_or_default().contains("staging"));

        let (ok_noncanon, _) = check_canonical_path_and_signer(
            r"C:\Tools\chrome.exe",
            "Google LLC",
            &["chrome.exe".into()],
        );
        assert!(!ok_noncanon);

        let (ok_canon, _) = check_canonical_path_and_signer(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "Google LLC",
            &["chrome.exe".into()],
        );
        assert!(ok_canon);

        let flags = detect_cdp_flags(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --load-extension=C:\tmp\ext"#,
        );
        assert!(flags.contains(&"--remote-debugging-port".to_string()));
        assert!(flags.contains(&"--load-extension".to_string()));
        assert!(is_suspicious_parent_name(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        assert!(!is_suspicious_parent_name(r"C:\Windows\explorer.exe"));
    }

    #[test]
    fn self_process_passes_gate2_and_gate4_and_hits_cache() {
        let gate = ProcessIntegrityGate::new();
        let pid = std::process::id();
        let v1 = gate.verify_pid(pid, &[]);
        assert!(
            v1.peb_image_base_ok,
            "self process PEB.ImageBaseAddress should verify cleanly: {:?}",
            v1.failure_reasons
        );
        assert!(v1.cdp_flags_detected.is_empty());

        let v2 = gate.verify_pid(pid, &[]);
        assert_eq!(v1.checked_at, v2.checked_at, "repeat lookup should hit cache");
        assert!(!gate.cached_verdicts().is_empty());
        gate.invalidate_pid(pid);
        assert!(gate.cached_verdicts().is_empty());
    }

    #[test]
    fn regression_comma_separated_disable_features_detected() {
        let flags = detect_cdp_flags(
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --disable-features=SomeFeature,LockProfileCookieDatabase"#,
        );
        assert!(
            !flags.is_empty(),
            "comma-separated --disable-features must detect LockProfileCookieDatabase"
        );
        assert!(flags.contains(&"--disable-features=lockprofilecookiedatabase".to_string()));
    }

    #[test]
    fn regression_nt_device_path_to_dos_respects_volume_boundary() {
        let dev_map = vec![
            (r"\device\harddiskvolume1".to_string(), "c:".to_string()),
            (r"\device\harddiskvolume10".to_string(), "d:".to_string()),
        ];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume10\foo\bar.txt", &dev_map),
            r"d:\foo\bar.txt"
        );
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume1\Users\test", &dev_map),
            r"c:\users\test"
        );

        let only_vol1 = vec![(r"\device\harddiskvolume1".to_string(), "c:".to_string())];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume10\foo", &only_vol1),
            r"\device\harddiskvolume10\foo",
            "Volume1 prefix MUST NOT corrupt Volume10 path"
        );
    }

    #[test]
    fn regression_live_query_process_image_path_and_nt_normalization() {
        let pid = std::process::id();
        let live_exe = query_process_image_path(pid).expect("current process image path");
        assert!(!live_exe.is_empty());

        let map = current_device_to_dos_map();
        assert!(!map.is_empty(), "Windows drive->device map should not be empty");
        let live_lower = normalize_dos_path(&live_exe);
        if let Some((dev, dos)) = map.iter().find(|(_, d)| live_lower.starts_with(d.as_str())) {
            if let Some(rest) = live_lower.strip_prefix(dos.as_str()) {
                let nt_form = format!("{dev}{rest}");
                assert_eq!(normalize_nt_device_path(&nt_form), live_lower);
            }
        }
    }

    #[test]
    fn regression_normalize_nt_device_path_utf8_no_panic() {
        let cases = [
            (
                r"C:\Users\Jé\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                r"c:\users\jé\appdata\local\google\chrome\user data\default\login data",
            ),
            (r"C:\Tmp\日本語", r"c:\tmp\日本語"),
            (r"C:\Tmp\日", r"c:\tmp\日"),
            ("éééééé", "éééééé"),
            (r"\\server\ééchrome.exe", r"\\server\ééchrome.exe"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_nt_device_path(input), expected);
        }

        // Verify \\.\GLOBALROOT\Device\... also normalizes cleanly without panicking
        let map = current_device_to_dos_map();
        if let Some((dev, dos)) = map.first() {
            let suffix = r"\Users\Jé\Test";
            let dev_rel = dev.trim_start_matches('\\');
            let globalroot_dot = format!(r"\\.\GLOBALROOT\{dev_rel}{suffix}");
            assert_eq!(
                normalize_nt_device_path(&globalroot_dot),
                format!("{dos}{}", suffix.to_ascii_lowercase())
            );
        }
    }

    #[test]
    fn regression_edge_canonical_path_requires_trailing_backslash() {
        let (ok_evil, err_evil) = check_canonical_path_and_signer(
            r"C:\Program Files\Microsoft\EdgeEvil\msedge.exe",
            "Microsoft Corporation",
            &["msedge.exe".to_string()],
        );
        assert!(!ok_evil, "EdgeEvil directory MUST be rejected");
        assert!(err_evil.unwrap_or_default().contains("Non-canonical Edge path"));

        let (ok_x86, err_x86) = check_canonical_path_and_signer(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "Microsoft Corporation",
            &["msedge.exe".to_string()],
        );
        assert!(ok_x86, "canonical Edge x86 path should pass: {err_x86:?}");

        let (ok_webview, err_webview) = check_canonical_path_and_signer(
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0.0.0\msedgewebview2.exe",
            "Microsoft Corporation",
            &["msedgewebview2.exe".to_string()],
        );
        assert!(ok_webview, "canonical EdgeWebView path should pass: {err_webview:?}");

        let (ok_webview_evil, _) = check_canonical_path_and_signer(
            r"C:\Program Files\Microsoft\EdgeEvil\msedgewebview2.exe",
            "Microsoft Corporation",
            &["msedgewebview2.exe".to_string()],
        );
        assert!(!ok_webview_evil, "EdgeEvil msedgewebview2.exe MUST be rejected");
    }

    #[test]
    fn regression_canonical_path_rejects_dotdot_traversal() {
        let cases = [
            r"C:\Program Files\Microsoft\Edge\..\EdgeEvil\msedge.exe",
            r"\\?\C:\Program Files\Microsoft\Edge\..\EdgeEvil\msedge.exe",
            r"C:/Program Files/Microsoft/Edge/../EdgeEvil/msedge.exe",
            r"C:\Program Files\Microsoft\Edge\..",
        ];
        for path in cases {
            let (ok, err) = check_canonical_path_and_signer(
                path,
                "Microsoft Corporation",
                &["msedge.exe".to_string()],
            );
            assert!(!ok, "Parent traversal path '{path}' MUST be rejected");
            assert!(
                err.as_deref().unwrap_or("").contains(".."),
                "Expected traversal reason for '{path}', got {err:?}"
            );
        }

        let (ok_clean, err_clean) = check_canonical_path_and_signer(
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            "Microsoft Corporation",
            &["msedge.exe".to_string()],
        );
        assert!(ok_clean, "Clean canonical Edge path should still pass: {err_clean:?}");
    }

    #[test]
    fn t5_expected_owners_mismatch_does_not_poison_cache() {
        let gate = ProcessIntegrityGate::new();
        let pid = std::process::id();
        let exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "tracebox.exe".to_string());

        let v_wrong = gate.verify_pid(pid, &["wrong_owner.exe".to_string()]);
        assert!(!v_wrong.trusted);
        assert!(
            v_wrong
                .failure_reasons
                .iter()
                .any(|r| r.contains("wrong_owner.exe")),
            "expected wrong_owner.exe in failure_reasons, got {:?}",
            v_wrong.failure_reasons
        );

        let v_match = gate.verify_pid(pid, std::slice::from_ref(&exe_name));
        assert!(
            !v_match
                .failure_reasons
                .iter()
                .any(|r| r.contains("wrong_owner.exe")),
            "cache poisoned with prior wrong_owner.exe failure reason: {:?}",
            v_match.failure_reasons
        );

        let v_baseline = gate.verify_pid(pid, &[]);
        assert_eq!(v_match.trusted, v_baseline.trusted);
        assert_eq!(v_match.canonical_path_ok, v_baseline.canonical_path_ok);
        assert_eq!(v_match.failure_reasons, v_baseline.failure_reasons);
    }
}
