//! In-box `Microsoft-Windows-PktMon` (`{4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC}`)
//! ETW & `PktMonApi.dll` live capture backend + link-layer frame decoder.
//!
//! Supports Ethernet (`1`, including 802.1Q VLAN), Wi-Fi (`2`, 802.11 + LLC/SNAP),
//! and raw IPv4/IPv6 (`3`, Mullvad Wintun inner-tunnel & loopback frames), with
//! clean non-elevated `SocketFallbackNeedsAdmin` degradation (zero error/panic strings).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

pub const PKTMON_PROVIDER_GUID: &str = "4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC";

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktMonPacketType {
    Unknown = 0,
    Ethernet = 1,
    WiFi = 2,
    Ip = 3,
}

impl From<u16> for PktMonPacketType {
    fn from(v: u16) -> Self {
        match v {
            1 => Self::Ethernet,
            2 => Self::WiFi,
            3 => Self::Ip,
            _ => Self::Unknown,
        }
    }
}

/// Extracts `(ip_version, ip_packet_slice)` from a PktMon frame of `pkt_type`:
/// - `Ethernet (1)`: 14 B MAC + up to 2 802.1Q/802.1ad VLAN tags -> `0x0800` (IPv4) / `0x86DD` (IPv6)
/// - `WiFi (2)`: 24 B (or 26 B QoS) 802.11 header + 8 B LLC/SNAP (`AA AA 03 ...`) -> `0x0800`/`0x86DD`
/// - `Ip (3)` / Wintun / Loopback: raw IPv4 (`version == 4`) or IPv6 (`version == 6`)
pub fn extract_ip_packet(pkt_type: u16, raw: &[u8]) -> Option<(u8, &[u8])> {
    if raw.is_empty() {
        return None;
    }
    match PktMonPacketType::from(pkt_type) {
        PktMonPacketType::Ethernet => {
            if raw.len() < 14 + 20 {
                return None;
            }
            let mut offset = 12usize;
            let mut ethertype = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
            offset += 2;
            // Strip up to 2 802.1Q (0x8100) / 802.1ad (0x88A8) VLAN tags
            for _ in 0..2 {
                if matches!(ethertype, 0x8100 | 0x88A8) {
                    if offset + 4 > raw.len() {
                        return None;
                    }
                    ethertype = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
                    offset += 4;
                } else {
                    break;
                }
            }
            dispatch_ethertype(ethertype, &raw[offset..])
        }
        PktMonPacketType::WiFi => {
            if raw.len() < 24 + 8 + 20 {
                return None;
            }
            // Frame Control (LE): Data subtype QoS bit is 0x80 on byte 0
            let is_qos = (raw[0] & 0x0C) == 0x08 && (raw[0] & 0x80) != 0;
            let has_addr4 = (raw[1] & 0x03) == 0x03;
            let mut offset = 24usize;
            if has_addr4 {
                offset += 6;
            }
            if is_qos {
                offset += 2;
            }
            if offset + 8 > raw.len() {
                return None;
            }
            // LLC/SNAP: AA AA 03 00 00 00 <ethertype:2>
            if raw[offset..offset + 3] != [0xAA, 0xAA, 0x03] {
                return None;
            }
            let ethertype = u16::from_be_bytes([raw[offset + 6], raw[offset + 7]]);
            dispatch_ethertype(ethertype, &raw[offset + 8..])
        }
        PktMonPacketType::Ip => dispatch_raw_ip(raw),
        PktMonPacketType::Unknown => {
            // Best-effort heuristic: check raw IP first, then Ethernet
            dispatch_raw_ip(raw).or_else(|| extract_ip_packet(PktMonPacketType::Ethernet as u16, raw))
        }
    }
}

#[inline]
fn dispatch_ethertype(ethertype: u16, payload: &[u8]) -> Option<(u8, &[u8])> {
    match ethertype {
        0x0800 if payload.len() >= 20 && (payload[0] >> 4) == 4 => Some((4, payload)),
        0x86DD if payload.len() >= 40 && (payload[0] >> 4) == 6 => Some((6, payload)),
        _ => None,
    }
}

#[inline]
fn dispatch_raw_ip(raw: &[u8]) -> Option<(u8, &[u8])> {
    match raw[0] >> 4 {
        4 if raw.len() >= 20 => Some((4, raw)),
        6 if raw.len() >= 40 => Some((6, raw)),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct PktMonParsedEvent {
    pub event_id: u16,
    pub packet_type: u16,
    pub is_drop: bool,
    pub ip_version: u8,
    pub ip_packet: Vec<u8>,
}

/// Parses a `Microsoft-Windows-PktMon` (`4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC`) ETW record
/// via `ferrisetw2` TDH schema (`PacketType`, `Payload`) for Event IDs `160`/`170`/`200`–`240`.
#[cfg(windows)]
pub fn parse_pktmon_etw_record(
    event_id: u16,
    parser: &ferrisetw2::parser::Parser<'_, '_>,
) -> Option<PktMonParsedEvent> {
    if !matches!(event_id, 160 | 170 | 200 | 210 | 220 | 230 | 240) {
        return None;
    }
    let pkt_type = parser
        .try_parse::<u16>("PacketType")
        .or_else(|_| parser.try_parse::<u32>("PacketType").map(|v| v as u16))
        .unwrap_or(PktMonPacketType::Ethernet as u16);
    let payload: Vec<u8> = parser.try_parse::<Vec<u8>>("Payload").ok()?;
    let (ip_version, ip_slice) = extract_ip_packet(pkt_type, &payload)?;
    Some(PktMonParsedEvent {
        event_id,
        packet_type: pkt_type,
        is_drop: event_id == 170 || event_id == 210,
        ip_version,
        ip_packet: ip_slice.to_vec(),
    })
}

pub struct PktMonRuntimeStats {
    pub active: AtomicBool,
    pub packets_received: AtomicU64,
    pub packets_dropped: AtomicU64,
}

impl Default for PktMonRuntimeStats {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            packets_received: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
        }
    }
}

pub struct PktMonSessionGuard {
    pub stats: Arc<PktMonRuntimeStats>,
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    handles: Option<PktMonApiHandles>,
}

#[cfg(windows)]
struct PktMonApiHandles {
    dll: windows_sys::Win32::Foundation::HMODULE,
    root: *mut core::ffi::c_void,
    session: *mut core::ffi::c_void,
    stream: *mut core::ffi::c_void,
    ctx_ptr: *mut PktMonCallbackContext,
}

#[cfg(windows)]
unsafe impl Send for PktMonApiHandles {}
#[cfg(windows)]
unsafe impl Sync for PktMonApiHandles {}

#[cfg(windows)]
type PktMonPacketCallback = Arc<dyn Fn(u8, &[u8]) + Send + Sync>;

#[cfg(windows)]
struct PktMonCallbackContext {
    stats: Arc<PktMonRuntimeStats>,
    callback: PktMonPacketCallback,
}

#[cfg(windows)]
impl Drop for PktMonSessionGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.stats.active.store(false, Ordering::Release);
        if let Some(h) = self.handles.take() {
            unsafe {
                type FnSetActive =
                    unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32;
                type FnClose = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
                use windows_sys::Win32::Foundation::FreeLibrary;
                use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

                if let Some(p) =
                    GetProcAddress(h.dll, c"PacketMonitorSetSessionActive".as_ptr().cast())
                {
                    let f: FnSetActive = std::mem::transmute(p);
                    let _ = f(h.session, 0);
                }
                if !h.stream.is_null() {
                    if let Some(p) = GetProcAddress(
                        h.dll,
                        c"PacketMonitorCloseRealtimeStream".as_ptr().cast(),
                    ) {
                        let f: FnClose = std::mem::transmute(p);
                        let _ = f(h.stream);
                    }
                }
                if !h.session.is_null() {
                    if let Some(p) = GetProcAddress(
                        h.dll,
                        c"PacketMonitorCloseSessionHandle".as_ptr().cast(),
                    ) {
                        let f: FnClose = std::mem::transmute(p);
                        let _ = f(h.session);
                    }
                }
                if !h.root.is_null() {
                    if let Some(p) =
                        GetProcAddress(h.dll, c"PacketMonitorUninitialize".as_ptr().cast())
                    {
                        let f: FnClose = std::mem::transmute(p);
                        let _ = f(h.root);
                    }
                }
                if !h.ctx_ptr.is_null() {
                    drop(Box::from_raw(h.ctx_ptr));
                }
                let _ = FreeLibrary(h.dll);
            }
        }
    }
}

#[cfg(not(windows))]
impl Drop for PktMonSessionGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.stats.active.store(false, Ordering::Release);
    }
}

#[cfg(windows)]
#[repr(C)]
struct PacketMonitorRealtimeStreamConfiguration {
    user_context: *mut core::ffi::c_void,
    event_callback: *const core::ffi::c_void,
    data_callback: *const core::ffi::c_void,
    buffer_size_multiplier: u16,
    truncation_size: u16,
}

#[cfg(windows)]
#[repr(C)]
struct PacketMonitorStreamDataDescriptor {
    data: *const u8,
    data_size: u32,
    metadata_offset: u32,
    packet_offset: u32,
    packet_length: u32,
    missed_packet_write_count: u32,
    missed_packet_read_count: u32,
}

#[cfg(windows)]
#[repr(C)]
struct PacketMonitorStreamMetadata {
    pkt_group_id: u64,
    pkt_count: u16,
    appearance_count: u16,
    direction_name: u16,
    packet_type: u16,
    component_id: u16,
    edge_id: u16,
    reserved: u16,
    drop_reason: u32,
    drop_location: u32,
    processor: u16,
    timestamp: i64,
}

#[cfg(windows)]
unsafe extern "system" fn pktmon_data_callback(
    context: *mut core::ffi::c_void,
    desc: *const PacketMonitorStreamDataDescriptor,
) {
    let _ = std::panic::catch_unwind(|| {
        if context.is_null() || desc.is_null() {
            return;
        }
        let ctx = &*(context as *const PktMonCallbackContext);
        let d = &*desc;
        let missed = (d.missed_packet_write_count as u64) + (d.missed_packet_read_count as u64);
        if missed > 0 {
            ctx.stats.packets_dropped.fetch_add(missed, Ordering::Relaxed);
        }
        if d.data.is_null()
            || d.packet_length == 0
            || (d.packet_offset as usize).saturating_add(d.packet_length as usize)
                > d.data_size as usize
        {
            return;
        }
        let pkt_type = if (d.metadata_offset as usize)
            .saturating_add(std::mem::size_of::<PacketMonitorStreamMetadata>())
            <= d.data_size as usize
        {
            let meta =
                &*(d.data.add(d.metadata_offset as usize) as *const PacketMonitorStreamMetadata);
            if meta.drop_reason != 0 {
                ctx.stats.packets_dropped.fetch_add(1, Ordering::Relaxed);
            }
            meta.packet_type
        } else {
            PktMonPacketType::Ethernet as u16
        };
        let raw_slice =
            std::slice::from_raw_parts(d.data.add(d.packet_offset as usize), d.packet_length as usize);
        if let Some((ip_ver, ip_pkt)) = extract_ip_packet(pkt_type, raw_slice) {
            ctx.stats.packets_received.fetch_add(1, Ordering::Relaxed);
            (ctx.callback)(ip_ver, ip_pkt);
        }
    });
}

/// Attempts to start a live in-box `PktMonApi.dll` session (only when elevated).
/// Returns `Ok(guard)` on success, or `Err(reason)` cleanly when non-elevated or unavailable.
pub fn try_start_pktmon_session<F>(on_packet: F) -> Result<PktMonSessionGuard, String>
where
    F: Fn(u8, &[u8]) + Send + Sync + 'static,
{
    #[cfg(not(windows))]
    {
        let _ = on_packet;
        Err("PktMon requires Windows".to_string())
    }
    #[cfg(windows)]
    {
        if !crate::engine::blocker::is_windows_admin() {
            return Err("SocketFallbackNeedsAdmin".to_string());
        }
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        let dll_name: Vec<u16> = "PktMonApi.dll\0".encode_utf16().collect();
        let dll = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if dll.is_null() {
            return Err("PktMonApi.dll unavailable on this OS build".to_string());
        }

        type FnInit = unsafe extern "system" fn(
            u32,
            *mut core::ffi::c_void,
            *mut *mut core::ffi::c_void,
        ) -> i32;
        type FnCreateSession = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *const u16,
            *mut *mut core::ffi::c_void,
        ) -> i32;
        type FnCreateStream = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *const PacketMonitorRealtimeStreamConfiguration,
            *mut *mut core::ffi::c_void,
        ) -> i32;
        type FnAttachOutput = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
        ) -> i32;
        type FnSetActive = unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32;
        type FnClose = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;

        unsafe {
            let Some(p_init) = GetProcAddress(dll, c"PacketMonitorInitialize".as_ptr().cast())
            else {
                let _ = FreeLibrary(dll);
                return Err("PacketMonitorInitialize export missing".to_string());
            };
            let Some(p_sess) =
                GetProcAddress(dll, c"PacketMonitorCreateLiveSession".as_ptr().cast())
            else {
                let _ = FreeLibrary(dll);
                return Err("PacketMonitorCreateLiveSession export missing".to_string());
            };
            let Some(p_stream) =
                GetProcAddress(dll, c"PacketMonitorCreateRealtimeStream".as_ptr().cast())
            else {
                let _ = FreeLibrary(dll);
                return Err("PacketMonitorCreateRealtimeStream export missing".to_string());
            };
            let Some(p_attach) = GetProcAddress(
                dll,
                c"PacketMonitorAttachOutputToSession".as_ptr().cast(),
            ) else {
                let _ = FreeLibrary(dll);
                return Err("PacketMonitorAttachOutputToSession export missing".to_string());
            };
            let Some(p_active) =
                GetProcAddress(dll, c"PacketMonitorSetSessionActive".as_ptr().cast())
            else {
                let _ = FreeLibrary(dll);
                return Err("PacketMonitorSetSessionActive export missing".to_string());
            };

            let f_init: FnInit = std::mem::transmute(p_init);
            let f_sess: FnCreateSession = std::mem::transmute(p_sess);
            let f_stream: FnCreateStream = std::mem::transmute(p_stream);
            let f_attach: FnAttachOutput = std::mem::transmute(p_attach);
            let f_active: FnSetActive = std::mem::transmute(p_active);

            let mut root: *mut core::ffi::c_void = std::ptr::null_mut();
            // PACKETMONITOR_API_VERSION_1_0 = 0x0001_0000
            let hr = f_init(0x0001_0000, std::ptr::null_mut(), &mut root);
            if hr < 0 || root.is_null() {
                let _ = FreeLibrary(dll);
                return Err(format!("PacketMonitorInitialize failed (hr=0x{hr:08x})"));
            }

            let sess_name: Vec<u16> = "Tracebox-PktMon\0".encode_utf16().collect();
            let mut session: *mut core::ffi::c_void = std::ptr::null_mut();
            let hr = f_sess(root, sess_name.as_ptr(), &mut session);
            if hr < 0 || session.is_null() {
                if let Some(p_u) = GetProcAddress(dll, c"PacketMonitorUninitialize".as_ptr().cast())
                {
                    let f_u: FnClose = std::mem::transmute(p_u);
                    let _ = f_u(root);
                }
                let _ = FreeLibrary(dll);
                return Err(format!("PacketMonitorCreateLiveSession failed (hr=0x{hr:08x})"));
            }

            let stats = Arc::new(PktMonRuntimeStats::default());
            let ctx = Box::new(PktMonCallbackContext {
                stats: Arc::clone(&stats),
                callback: Arc::new(on_packet),
            });
            let ctx_ptr = Box::into_raw(ctx);

            let cfg = PacketMonitorRealtimeStreamConfiguration {
                user_context: ctx_ptr.cast(),
                event_callback: std::ptr::null(),
                data_callback: pktmon_data_callback as *const core::ffi::c_void,
                buffer_size_multiplier: 4,
                truncation_size: 4096,
            };
            let mut stream: *mut core::ffi::c_void = std::ptr::null_mut();
            let hr = f_stream(root, &cfg, &mut stream);
            if hr < 0 || stream.is_null() {
                if let Some(p_c) =
                    GetProcAddress(dll, c"PacketMonitorCloseSessionHandle".as_ptr().cast())
                {
                    let f_c: FnClose = std::mem::transmute(p_c);
                    let _ = f_c(session);
                }
                if let Some(p_u) = GetProcAddress(dll, c"PacketMonitorUninitialize".as_ptr().cast())
                {
                    let f_u: FnClose = std::mem::transmute(p_u);
                    let _ = f_u(root);
                }
                drop(Box::from_raw(ctx_ptr));
                let _ = FreeLibrary(dll);
                return Err(format!("PacketMonitorCreateRealtimeStream failed (hr=0x{hr:08x})"));
            }

            let hr = f_attach(session, stream);
            if hr < 0 {
                if let Some(p_cs) =
                    GetProcAddress(dll, c"PacketMonitorCloseRealtimeStream".as_ptr().cast())
                {
                    let f_cs: FnClose = std::mem::transmute(p_cs);
                    let _ = f_cs(stream);
                }
                if let Some(p_c) =
                    GetProcAddress(dll, c"PacketMonitorCloseSessionHandle".as_ptr().cast())
                {
                    let f_c: FnClose = std::mem::transmute(p_c);
                    let _ = f_c(session);
                }
                if let Some(p_u) = GetProcAddress(dll, c"PacketMonitorUninitialize".as_ptr().cast())
                {
                    let f_u: FnClose = std::mem::transmute(p_u);
                    let _ = f_u(root);
                }
                drop(Box::from_raw(ctx_ptr));
                let _ = FreeLibrary(dll);
                return Err(format!("PacketMonitorAttachOutputToSession failed (hr=0x{hr:08x})"));
            }

            let hr = f_active(session, 1);
            if hr < 0 {
                if let Some(p_cs) =
                    GetProcAddress(dll, c"PacketMonitorCloseRealtimeStream".as_ptr().cast())
                {
                    let f_cs: FnClose = std::mem::transmute(p_cs);
                    let _ = f_cs(stream);
                }
                if let Some(p_c) =
                    GetProcAddress(dll, c"PacketMonitorCloseSessionHandle".as_ptr().cast())
                {
                    let f_c: FnClose = std::mem::transmute(p_c);
                    let _ = f_c(session);
                }
                if let Some(p_u) = GetProcAddress(dll, c"PacketMonitorUninitialize".as_ptr().cast())
                {
                    let f_u: FnClose = std::mem::transmute(p_u);
                    let _ = f_u(root);
                }
                drop(Box::from_raw(ctx_ptr));
                let _ = FreeLibrary(dll);
                return Err(format!("PacketMonitorSetSessionActive failed (hr=0x{hr:08x})"));
            }

            stats.active.store(true, Ordering::Release);
            Ok(PktMonSessionGuard {
                stats,
                stop_flag: Arc::new(AtomicBool::new(false)),
                handles: Some(PktMonApiHandles {
                    dll,
                    root,
                    session,
                    stream,
                    ctx_ptr,
                }),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_ip_packet_handles_ethernet_vlan_wifi_and_raw_wintun_ipv6() {
        // Minimal 20-byte IPv4 header
        let mut ipv4 = vec![0x45u8; 20];
        ipv4[9] = 6; // TCP

        // 1. Ethernet (14 B) + IPv4
        let mut eth_v4 = vec![0u8; 14];
        eth_v4[12] = 0x08;
        eth_v4[13] = 0x00;
        eth_v4.extend_from_slice(&ipv4);
        let (ver, slice) = extract_ip_packet(PktMonPacketType::Ethernet as u16, &eth_v4).unwrap();
        assert_eq!(ver, 4);
        assert_eq!(slice.len(), 20);

        // 2. Ethernet + 802.1Q VLAN (0x8100) + IPv6 (0x86DD)
        let mut ipv6 = vec![0x60u8; 40];
        ipv6[6] = 17; // UDP
        let mut eth_vlan_v6 = vec![0u8; 18];
        eth_vlan_v6[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        eth_vlan_v6[16..18].copy_from_slice(&0x86DDu16.to_be_bytes());
        eth_vlan_v6.extend_from_slice(&ipv6);
        let (ver6, slice6) =
            extract_ip_packet(PktMonPacketType::Ethernet as u16, &eth_vlan_v6).unwrap();
        assert_eq!(ver6, 6);
        assert_eq!(slice6.len(), 40);

        // 3. Wi-Fi 802.11 QoS Data (26 B) + LLC/SNAP (8 B) + IPv4
        let mut wifi_v4 = vec![0u8; 26 + 8];
        wifi_v4[0] = 0x88; // Data + QoS
        wifi_v4[26..29].copy_from_slice(&[0xAA, 0xAA, 0x03]);
        wifi_v4[32..34].copy_from_slice(&0x0800u16.to_be_bytes());
        wifi_v4.extend_from_slice(&ipv4);
        let (ver_w, slice_w) =
            extract_ip_packet(PktMonPacketType::WiFi as u16, &wifi_v4).unwrap();
        assert_eq!(ver_w, 4);
        assert_eq!(slice_w.len(), 20);

        // 4. Raw IP / Wintun / Loopback (PacketType::Ip = 3)
        let (ver_raw4, _) = extract_ip_packet(PktMonPacketType::Ip as u16, &ipv4).unwrap();
        let (ver_raw6, _) = extract_ip_packet(PktMonPacketType::Ip as u16, &ipv6).unwrap();
        assert_eq!(ver_raw4, 4);
        assert_eq!(ver_raw6, 6);
    }

    #[test]
    fn non_elevated_pktmon_returns_clean_fallback_reason() {
        if !crate::engine::blocker::is_windows_admin() {
            let err = try_start_pktmon_session(|_, _| {}).err().expect("non-admin must fall back");
            assert_eq!(err, "SocketFallbackNeedsAdmin");
        }
    }
}
