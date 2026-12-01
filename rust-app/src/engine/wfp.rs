use crate::engine::blocker::is_windows_admin;
use crate::engine::types::{utc_now_iso, WfpDropEvent, WfpFilterRecord, WfpRuleSpec, WfpStatusSnapshot};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tracing::{info, warn};

const MAX_RECENT_DROPS: usize = 200;
const DROP_CHANNEL_CAPACITY: usize = 1024;

#[derive(Debug, Clone)]
pub struct RawWfpDrop {
    pub ts: String,
    pub filter_id: u64,
    pub layer_id: u16,
    pub direction: String,
    pub is_loopback: bool,
    pub ip_protocol: u8,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub app_path: Option<String>,
}

#[derive(Default)]
pub struct WfpTelemetryState {
    pub active_filters: HashMap<u64, WfpFilterRecord>,
    pub recent_drops: VecDeque<WfpDropEvent>,
    pub total_rules_enforced: u64,
    pub total_drops_observed: u64,
    pub tracebox_drops_observed: u64,
    pub latency_sum_ms: f64,
    pub latency_count: u64,
    pub last_enforcement_ms: Option<f64>,
    pub last_error: Option<String>,
}

impl WfpTelemetryState {
    pub fn record_filter(&mut self, record: WfpFilterRecord) {
        self.total_rules_enforced = self.total_rules_enforced.saturating_add(1);
        self.latency_sum_ms += record.latency_ms;
        self.latency_count = self.latency_count.saturating_add(1);
        self.last_enforcement_ms = Some(record.latency_ms);
        self.active_filters.insert(record.filter_id, record);
    }

    pub fn correlate_and_record_drop(&mut self, raw: RawWfpDrop) -> WfpDropEvent {
        self.total_drops_observed = self.total_drops_observed.saturating_add(1);
        let tracebox_rule_name = self
            .active_filters
            .get(&raw.filter_id)
            .map(|f| f.rule_name.clone());
        if tracebox_rule_name.is_some() {
            self.tracebox_drops_observed = self.tracebox_drops_observed.saturating_add(1);
        }
        let ev = WfpDropEvent {
            ts: raw.ts,
            filter_id: raw.filter_id,
            layer_id: raw.layer_id,
            direction: raw.direction,
            is_loopback: raw.is_loopback,
            ip_protocol: raw.ip_protocol,
            local_ip: raw.local_ip,
            remote_ip: raw.remote_ip,
            local_port: raw.local_port,
            remote_port: raw.remote_port,
            app_path: raw.app_path,
            tracebox_rule_name,
        };
        if self.recent_drops.len() >= MAX_RECENT_DROPS {
            self.recent_drops.pop_back();
        }
        self.recent_drops.push_front(ev.clone());
        ev
    }
}

pub fn validate_rule_spec(spec: &WfpRuleSpec) -> Result<Option<IpAddr>, String> {
    let parsed_ip = match spec.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            raw.parse::<IpAddr>()
                .map_err(|_| format!("Invalid WFP IP address: '{raw}'"))?,
        ),
        None => None,
    };
    let has_app = spec
        .app_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();
    if parsed_ip.is_none() && spec.remote_port.is_none() && !has_app {
        return Err(
            "WFP rule requires at least one selector (ip, remote_port, or app_path).".to_string(),
        );
    }
    Ok(parsed_ip)
}

pub fn ipv4_to_wfp_host_order(v4: std::net::Ipv4Addr) -> u32 {
    u32::from_be_bytes(v4.octets())
}

pub fn decode_utf16_blob(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    if u16s.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&u16s))
}

#[cfg(windows)]
mod win32_wfp {
    use super::*;
    use std::ffi::c_void;
    use std::sync::mpsc::SyncSender;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HANDLE, HLOCAL};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineGetOption0, FwpmEngineOpen0, FwpmEngineSetOption0,
        FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        FwpmNetEventSubscribe4, FwpmNetEventUnsubscribe0, FWPM_ACTION0, FWPM_ACTION0_0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_ENGINE_COLLECT_NET_EVENTS,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_NET_EVENT5, FWPM_NET_EVENT_FLAG_APP_ID_SET,
        FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET, FWPM_NET_EVENT_FLAG_IP_VERSION_SET,
        FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET, FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET,
        FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET, FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET,
        FWPM_NET_EVENT_SUBSCRIPTION0, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER_UNIVERSAL, FWP_ACTION_BLOCK, FWP_BYTE_BLOB,
        FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DIRECTION_INBOUND,
        FWP_DIRECTION_OUTBOUND, FWP_EMPTY, FWP_IP_VERSION_V4, FWP_IP_VERSION_V6, FWP_MATCH_EQUAL,
        FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    pub struct CallbackCtx {
        pub tx: SyncSender<RawWfpDrop>,
    }

    pub struct WfpHandleInner {
        pub engine_handle: HANDLE,
        pub events_handle: HANDLE,
        pub ctx_ptr: *mut CallbackCtx,
        pub prev_collect_net_events: Option<u32>,
    }

    unsafe impl Send for WfpHandleInner {}

    impl Default for WfpHandleInner {
        fn default() -> Self {
            Self {
                engine_handle: std::ptr::null_mut(),
                events_handle: std::ptr::null_mut(),
                ctx_ptr: std::ptr::null_mut(),
                prev_collect_net_events: None,
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn format_guid(g: &GUID) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7]
        )
    }

    fn uuid_to_guid(u: uuid::Uuid) -> GUID {
        let (d1, d2, d3, d4) = u.as_fields();
        GUID {
            data1: d1,
            data2: d2,
            data3: d3,
            data4: *d4,
        }
    }

    pub unsafe extern "system" fn wfp_net_event_callback(
        context: *mut c_void,
        event: *const FWPM_NET_EVENT5,
    ) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if context.is_null() || event.is_null() {
                return;
            }
            let ctx = &*(context as *const CallbackCtx);
            let ev = &*event;
            if ev.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
                return;
            }
            let drop_ptr = ev.Anonymous.classifyDrop;
            if drop_ptr.is_null() {
                return;
            }
            let drop_info = &*drop_ptr;
            let hdr = &ev.header;
            let flags = hdr.flags;

            let ip_protocol = if (flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0 {
                hdr.ipProtocol
            } else {
                0
            };

            let (local_ip, remote_ip) = if (flags & FWPM_NET_EVENT_FLAG_IP_VERSION_SET) != 0 {
                if hdr.ipVersion == FWP_IP_VERSION_V4 {
                    let lip = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0 {
                        Some(std::net::Ipv4Addr::from(hdr.Anonymous1.localAddrV4).to_string())
                    } else {
                        None
                    };
                    let rip = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0 {
                        Some(std::net::Ipv4Addr::from(hdr.Anonymous2.remoteAddrV4).to_string())
                    } else {
                        None
                    };
                    (lip, rip)
                } else if hdr.ipVersion == FWP_IP_VERSION_V6 {
                    let lip = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0 {
                        Some(
                            std::net::Ipv6Addr::from(hdr.Anonymous1.localAddrV6.byteArray16)
                                .to_string(),
                        )
                    } else {
                        None
                    };
                    let rip = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0 {
                        Some(
                            std::net::Ipv6Addr::from(hdr.Anonymous2.remoteAddrV6.byteArray16)
                                .to_string(),
                        )
                    } else {
                        None
                    };
                    (lip, rip)
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };

            let local_port = if (flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0 {
                hdr.localPort
            } else {
                0
            };
            let remote_port = if (flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0 {
                hdr.remotePort
            } else {
                0
            };

            let app_path = if (flags & FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0
                && !hdr.appId.data.is_null()
                && hdr.appId.size >= 2
                && hdr.appId.size <= 65_536
            {
                let slice = std::slice::from_raw_parts(hdr.appId.data, hdr.appId.size as usize);
                decode_utf16_blob(slice)
            } else {
                None
            };

            let direction = if drop_info.msFwpDirection == FWP_DIRECTION_OUTBOUND as u32 {
                "outbound"
            } else if drop_info.msFwpDirection == FWP_DIRECTION_INBOUND as u32 {
                "inbound"
            } else {
                "unknown"
            }
            .to_string();

            let raw = RawWfpDrop {
                ts: utc_now_iso(),
                filter_id: drop_info.filterId,
                layer_id: drop_info.layerId,
                direction,
                is_loopback: drop_info.isLoopback != 0,
                ip_protocol,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                app_path,
            };
            let _ = ctx.tx.try_send(raw);
        }));
    }

    pub fn open_dynamic_engine() -> Result<HANDLE, String> {
        let mut session_name = to_wide_null("Tracebox v2.0 Dynamic WFP Session");
        let mut session_desc =
            to_wide_null("tracebox v2.0 native Win32 WFP containment session");
        let session = FWPM_SESSION0 {
            sessionKey: uuid_to_guid(uuid::Uuid::new_v4()),
            displayData: FWPM_DISPLAY_DATA0 {
                name: session_name.as_mut_ptr(),
                description: session_desc.as_mut_ptr(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 0,
            processId: 0,
            sid: std::ptr::null_mut(),
            username: std::ptr::null_mut(),
            kernelMode: 0,
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut handle,
            )
        };
        if rc != 0 || handle.is_null() {
            return Err(format!("FwpmEngineOpen0 failed with Win32 status 0x{rc:08X}"));
        }
        Ok(handle)
    }

    pub fn enable_net_events_and_subscribe(
        inner: &mut WfpHandleInner,
        tx: SyncSender<RawWfpDrop>,
    ) -> Result<(), String> {
        if inner.engine_handle.is_null() {
            return Err("WFP engine handle not open".to_string());
        }
        if !inner.events_handle.is_null() {
            return Ok(());
        }

        unsafe {
            let mut val_ptr: *mut FWP_VALUE0 = std::ptr::null_mut();
            let rc_get = FwpmEngineGetOption0(
                inner.engine_handle,
                FWPM_ENGINE_COLLECT_NET_EVENTS,
                &mut val_ptr,
            );
            let mut prev_val: Option<u32> = None;
            if rc_get == 0 && !val_ptr.is_null() {
                if (*val_ptr).r#type == FWP_UINT32 {
                    prev_val = Some((*val_ptr).Anonymous.uint32);
                }
                FwpmFreeMemory0((&mut val_ptr as *mut *mut FWP_VALUE0).cast());
            }

            if prev_val != Some(1) {
                let enable_val = FWP_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_VALUE0_0 { uint32: 1 },
                };
                let rc_set = FwpmEngineSetOption0(
                    inner.engine_handle,
                    FWPM_ENGINE_COLLECT_NET_EVENTS,
                    &enable_val,
                );
                if rc_set == 0 {
                    inner.prev_collect_net_events = prev_val;
                } else {
                    warn!(
                        "FwpmEngineSetOption0(FWPM_ENGINE_COLLECT_NET_EVENTS) failed: 0x{rc_set:08X}"
                    );
                }
            }

            let ctx = Box::new(CallbackCtx { tx });
            let ctx_ptr = Box::into_raw(ctx);
            let sub = FWPM_NET_EVENT_SUBSCRIPTION0 {
                enumTemplate: std::ptr::null_mut(),
                flags: 0,
                sessionKey: std::mem::zeroed(),
            };
            let mut events_handle: HANDLE = std::ptr::null_mut();
            let rc_sub = FwpmNetEventSubscribe4(
                inner.engine_handle,
                &sub,
                Some(wfp_net_event_callback),
                ctx_ptr.cast(),
                &mut events_handle,
            );
            if rc_sub != 0 || events_handle.is_null() {
                drop(Box::from_raw(ctx_ptr));
                return Err(format!(
                    "FwpmNetEventSubscribe4 failed with Win32 status 0x{rc_sub:08X}"
                ));
            }
            inner.ctx_ptr = ctx_ptr;
            inner.events_handle = events_handle;
        }
        Ok(())
    }

    pub fn add_block_filters(
        engine_handle: HANDLE,
        spec: &WfpRuleSpec,
        parsed_ip: Option<IpAddr>,
    ) -> Result<Vec<WfpFilterRecord>, String> {
        let mut wide_name = to_wide_null(&spec.rule_name);
        let mut wide_desc = to_wide_null(if spec.description.is_empty() {
            "tracebox v2.0 WFP containment block filter"
        } else {
            &spec.description
        });

        let mut v4_mask_storage: Option<FWP_V4_ADDR_AND_MASK> = None;
        let mut v6_mask_storage: Option<FWP_V6_ADDR_AND_MASK> = None;
        let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();

        if let Some(ip) = parsed_ip {
            match ip {
                IpAddr::V4(v4) => {
                    v4_mask_storage = Some(FWP_V4_ADDR_AND_MASK {
                        addr: ipv4_to_wfp_host_order(v4),
                        mask: 0xFFFF_FFFF,
                    });
                }
                IpAddr::V6(v6) => {
                    v6_mask_storage = Some(FWP_V6_ADDR_AND_MASK {
                        addr: v6.octets(),
                        prefixLength: 128,
                    });
                }
            }
        }

        if let Some(app_path) = spec
            .app_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let wide_app = to_wide_null(app_path);
            let rc_app = unsafe { FwpmGetAppIdFromFileName0(wide_app.as_ptr(), &mut app_blob) };
            if rc_app != 0 || app_blob.is_null() {
                return Err(format!(
                    "FwpmGetAppIdFromFileName0('{app_path}') failed with status 0x{rc_app:08X}"
                ));
            }
        }

        let target_layers: Vec<(&'static str, GUID)> = match parsed_ip {
            Some(IpAddr::V4(_)) => {
                vec![("ALE_AUTH_CONNECT_V4", FWPM_LAYER_ALE_AUTH_CONNECT_V4)]
            }
            Some(IpAddr::V6(_)) => {
                vec![("ALE_AUTH_CONNECT_V6", FWPM_LAYER_ALE_AUTH_CONNECT_V6)]
            }
            None => vec![
                ("ALE_AUTH_CONNECT_V4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                ("ALE_AUTH_CONNECT_V6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            ],
        };

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(4);
        if let Some(ref mut v4m) = v4_mask_storage {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: v4m as *mut FWP_V4_ADDR_AND_MASK,
                    },
                },
            });
        }
        if let Some(ref mut v6m) = v6_mask_storage {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: v6m as *mut FWP_V6_ADDR_AND_MASK,
                    },
                },
            });
        }
        if let Some(port) = spec.remote_port {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            });
        }
        if let Some(proto) = spec.protocol {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                },
            });
        }
        if !app_blob.is_null() {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_blob },
                },
            });
        }

        let mut records = Vec::with_capacity(target_layers.len());
        let mut add_err: Option<String> = None;

        for (layer_name, layer_guid) in target_layers {
            let t0 = Instant::now();
            let filter_key = uuid_to_guid(uuid::Uuid::new_v4());
            let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
            filter.filterKey = filter_key;
            filter.displayData = FWPM_DISPLAY_DATA0 {
                name: wide_name.as_mut_ptr(),
                description: wide_desc.as_mut_ptr(),
            };
            filter.flags = 0;
            filter.layerKey = layer_guid;
            filter.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
            filter.weight = FWP_VALUE0 {
                r#type: FWP_EMPTY,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            };
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = if conditions.is_empty() {
                std::ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            };
            filter.action = FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                Anonymous: FWPM_ACTION0_0 {
                    filterType: unsafe { std::mem::zeroed() },
                },
            };

            let mut filter_id: u64 = 0;
            let rc = unsafe {
                FwpmFilterAdd0(engine_handle, &filter, std::ptr::null_mut(), &mut filter_id)
            };
            let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
            if rc != 0 {
                add_err = Some(format!(
                    "FwpmFilterAdd0 on {layer_name} failed with Win32 status 0x{rc:08X}"
                ));
                break;
            }

            records.push(WfpFilterRecord {
                filter_id,
                filter_key: format_guid(&filter_key),
                layer: layer_name.to_string(),
                rule_name: spec.rule_name.clone(),
                ip: spec.ip.clone(),
                remote_port: spec.remote_port,
                protocol: spec.protocol,
                app_path: spec.app_path.clone(),
                created_at: utc_now_iso(),
                latency_ms,
            });
        }

        if !app_blob.is_null() {
            unsafe {
                FwpmFreeMemory0((&mut app_blob as *mut *mut FWP_BYTE_BLOB).cast());
            }
        }

        if let Some(err) = add_err {
            for rec in &records {
                unsafe {
                    let _ = FwpmFilterDeleteById0(engine_handle, rec.filter_id);
                }
            }
            return Err(err);
        }

        Ok(records)
    }

    pub fn delete_filter(engine_handle: HANDLE, filter_id: u64) -> Result<(), String> {
        if engine_handle.is_null() {
            return Err("WFP engine handle not open".to_string());
        }
        let rc = unsafe { FwpmFilterDeleteById0(engine_handle, filter_id) };
        if rc != 0 {
            return Err(format!(
                "FwpmFilterDeleteById0({filter_id}) failed with status 0x{rc:08X}"
            ));
        }
        Ok(())
    }

    pub fn close_inner(inner: &mut WfpHandleInner) {
        unsafe {
            if !inner.engine_handle.is_null() && !inner.events_handle.is_null() {
                let _ = FwpmNetEventUnsubscribe0(inner.engine_handle, inner.events_handle);
                inner.events_handle = std::ptr::null_mut();
            }
            if !inner.ctx_ptr.is_null() {
                drop(Box::from_raw(inner.ctx_ptr));
                inner.ctx_ptr = std::ptr::null_mut();
            }
            if !inner.engine_handle.is_null() {
                if let Some(prev) = inner.prev_collect_net_events.take() {
                    let restore_val = FWP_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_VALUE0_0 { uint32: prev },
                    };
                    let _ = FwpmEngineSetOption0(
                        inner.engine_handle,
                        FWPM_ENGINE_COLLECT_NET_EVENTS,
                        &restore_val,
                    );
                }
                let _ = FwpmEngineClose0(inner.engine_handle);
                inner.engine_handle = std::ptr::null_mut();
            }
        }
    }

    #[allow(dead_code)]
    fn _unused_hlocal(_: HLOCAL) {}
}

pub struct WfpManager {
    #[cfg(windows)]
    inner: Mutex<win32_wfp::WfpHandleInner>,
    telemetry: Arc<RwLock<WfpTelemetryState>>,
    session_active: std::sync::atomic::AtomicBool,
    net_events_subscribed: std::sync::atomic::AtomicBool,
    is_admin: bool,
}

impl WfpManager {
    pub fn new() -> Arc<Self> {
        let is_admin = is_windows_admin();
        Arc::new(Self {
            #[cfg(windows)]
            inner: Mutex::new(win32_wfp::WfpHandleInner::default()),
            telemetry: Arc::new(RwLock::new(WfpTelemetryState::default())),
            session_active: std::sync::atomic::AtomicBool::new(false),
            net_events_subscribed: std::sync::atomic::AtomicBool::new(false),
            is_admin,
        })
    }

    pub fn ensure_session_open(&self) -> Result<(), String> {
        if !self.is_admin {
            return Err("elevation_required".to_string());
        }
        #[cfg(windows)]
        {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| "WFP mutex poisoned".to_string())?;
            if inner.engine_handle.is_null() {
                let handle = win32_wfp::open_dynamic_engine()?;
                inner.engine_handle = handle;
                self.session_active
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err("WFP is only supported on Windows".to_string())
        }
    }

    pub fn start_drop_subscriber(
        &self,
        on_drop: Arc<dyn Fn(WfpDropEvent) + Send + Sync>,
    ) -> Result<(), String> {
        if !self.is_admin {
            if let Ok(mut st) = self.telemetry.write() {
                st.last_error = Some(
                    "Running non-elevated; native WFP enforcement & net-event drop telemetry require Administrator privileges.".to_string(),
                );
            }
            return Ok(());
        }

        #[cfg(windows)]
        {
            self.ensure_session_open()?;
            let (tx, rx) = std::sync::mpsc::sync_channel::<RawWfpDrop>(DROP_CHANNEL_CAPACITY);
            {
                let mut inner = self
                    .inner
                    .lock()
                    .map_err(|_| "WFP mutex poisoned".to_string())?;
                if !inner.events_handle.is_null() {
                    return Ok(());
                }
                if let Err(e) = win32_wfp::enable_net_events_and_subscribe(&mut inner, tx) {
                    if let Ok(mut st) = self.telemetry.write() {
                        st.last_error = Some(e.clone());
                    }
                    return Err(e);
                }
            }
            self.net_events_subscribed
                .store(true, std::sync::atomic::Ordering::Relaxed);

            let telemetry = Arc::clone(&self.telemetry);
            let _ = std::thread::Builder::new()
                .name("tracebox-wfp-drops".to_string())
                .spawn(move || {
                    while let Ok(raw) = rx.recv() {
                        let drop_ev = {
                            if let Ok(mut st) = telemetry.write() {
                                st.correlate_and_record_drop(raw)
                            } else {
                                continue;
                            }
                        };
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            on_drop(drop_ev);
                        }));
                    }
                });

            info!("Native Win32 WFP dynamic session + FwpmNetEventSubscribe4 live drop telemetry ACTIVE");
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = on_drop;
            Ok(())
        }
    }

    pub fn add_block_filter(&self, spec: &WfpRuleSpec) -> Result<Vec<WfpFilterRecord>, String> {
        let parsed_ip = validate_rule_spec(spec)?;
        if !self.is_admin {
            return Err("elevation_required".to_string());
        }

        #[cfg(windows)]
        {
            self.ensure_session_open()?;
            let records = {
                let inner = self
                    .inner
                    .lock()
                    .map_err(|_| "WFP mutex poisoned".to_string())?;
                win32_wfp::add_block_filters(inner.engine_handle, spec, parsed_ip)?
            };
            if let Ok(mut st) = self.telemetry.write() {
                st.last_error = None;
                for rec in &records {
                    st.record_filter(rec.clone());
                }
            }
            Ok(records)
        }
        #[cfg(not(windows))]
        {
            let _ = parsed_ip;
            Err("WFP is only supported on Windows".to_string())
        }
    }

    pub fn remove_filter(&self, filter_id: u64) -> Result<(), String> {
        if !self.is_admin {
            return Err("elevation_required".to_string());
        }
        #[cfg(windows)]
        {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "WFP mutex poisoned".to_string())?;
            win32_wfp::delete_filter(inner.engine_handle, filter_id)?;
            if let Ok(mut st) = self.telemetry.write() {
                st.active_filters.remove(&filter_id);
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = filter_id;
            Err("WFP is only supported on Windows".to_string())
        }
    }

    pub fn status(&self) -> WfpStatusSnapshot {
        let session_active = self
            .session_active
            .load(std::sync::atomic::Ordering::Relaxed);
        let net_events_subscribed = self
            .net_events_subscribed
            .load(std::sync::atomic::Ordering::Relaxed);
        let backend = if session_active {
            "win32_wfp_dynamic".to_string()
        } else if !self.is_admin {
            "elevation_required".to_string()
        } else {
            "standby".to_string()
        };

        let Ok(st) = self.telemetry.read() else {
            return WfpStatusSnapshot {
                backend,
                session_active,
                is_admin: self.is_admin,
                net_events_subscribed,
                ..Default::default()
            };
        };

        let avg_enforcement_ms = if st.latency_count > 0 {
            ((st.latency_sum_ms / st.latency_count as f64) * 1000.0).round() / 1000.0
        } else {
            0.0
        };
        let mut active_filters: Vec<WfpFilterRecord> = st.active_filters.values().cloned().collect();
        active_filters.sort_by(|a, b| b.created_at.cmp(&a.created_at));

        WfpStatusSnapshot {
            backend,
            session_active,
            is_admin: self.is_admin,
            net_events_subscribed,
            active_filter_count: st.active_filters.len(),
            total_rules_enforced: st.total_rules_enforced,
            total_drops_observed: st.total_drops_observed,
            tracebox_drops_observed: st.tracebox_drops_observed,
            avg_enforcement_ms,
            last_enforcement_ms: st.last_enforcement_ms,
            last_error: st.last_error.clone(),
            active_filters,
            recent_drops: st.recent_drops.iter().cloned().collect(),
        }
    }

    pub fn shutdown(&self) {
        #[cfg(windows)]
        {
            if let Ok(mut inner) = self.inner.lock() {
                win32_wfp::close_inner(&mut inner);
            }
        }
        self.session_active
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.net_events_subscribed
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for WfpManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn validates_wfp_rule_specs_and_encodes_v4_host_order() {
        let empty = WfpRuleSpec {
            rule_name: "empty".into(),
            ..Default::default()
        };
        assert!(validate_rule_spec(&empty).is_err());

        let bad_ip = WfpRuleSpec {
            ip: Some("not-an-ip".into()),
            rule_name: "bad".into(),
            ..Default::default()
        };
        assert!(validate_rule_spec(&bad_ip).is_err());

        let valid_ip = WfpRuleSpec {
            ip: Some("198.51.100.42".into()),
            remote_port: Some(443),
            protocol: Some(6),
            rule_name: "Tracebox-Block-198.51.100.42".into(),
            ..Default::default()
        };
        let parsed = validate_rule_spec(&valid_ip).expect("valid spec");
        assert_eq!(parsed, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
        assert_eq!(
            ipv4_to_wfp_host_order(Ipv4Addr::new(198, 51, 100, 42)),
            0xC633_642A
        );

        let app_only = WfpRuleSpec {
            app_path: Some(r"C:\Temp\evil.exe".into()),
            rule_name: "Tracebox-Block-App".into(),
            ..Default::default()
        };
        assert_eq!(validate_rule_spec(&app_only).expect("app only"), None);
    }

    #[test]
    fn decodes_utf16le_app_id_and_correlates_drops_without_live_bfe() {
        let path = r"\device\harddiskvolume3\windows\system32\curl.exe";
        let bytes: Vec<u8> = path
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(decode_utf16_blob(&bytes).as_deref(), Some(path));
        assert_eq!(decode_utf16_blob(&[]), None);

        let mut st = WfpTelemetryState::default();
        st.record_filter(WfpFilterRecord {
            filter_id: 4242,
            filter_key: "00000000-0000-0000-0000-000000000001".into(),
            layer: "ALE_AUTH_CONNECT_V4".into(),
            rule_name: "Tracebox-Block-198.51.100.42".into(),
            ip: Some("198.51.100.42".into()),
            created_at: utc_now_iso(),
            latency_ms: 0.42,
            ..Default::default()
        });

        let matched = st.correlate_and_record_drop(RawWfpDrop {
            ts: utc_now_iso(),
            filter_id: 4242,
            layer_id: 48,
            direction: "outbound".into(),
            is_loopback: false,
            ip_protocol: 6,
            local_ip: Some("192.0.2.10".into()),
            remote_ip: Some("198.51.100.42".into()),
            local_port: 55100,
            remote_port: 443,
            app_path: Some(path.into()),
        });
        assert_eq!(
            matched.tracebox_rule_name.as_deref(),
            Some("Tracebox-Block-198.51.100.42")
        );

        let unmatched = st.correlate_and_record_drop(RawWfpDrop {
            ts: utc_now_iso(),
            filter_id: 99999,
            layer_id: 48,
            direction: "inbound".into(),
            is_loopback: false,
            ip_protocol: 17,
            local_ip: None,
            remote_ip: None,
            local_port: 53,
            remote_port: 5353,
            app_path: None,
        });
        assert_eq!(unmatched.tracebox_rule_name, None);
        assert_eq!(st.total_drops_observed, 2);
        assert_eq!(st.tracebox_drops_observed, 1);
    }

    #[test]
    fn non_elevated_wfp_manager_reports_clean_status_without_panicking() {
        let mgr = WfpManager::new();
        let st = mgr.status();
        assert_eq!(st.active_filter_count, 0);
        if !st.is_admin {
            assert_eq!(st.backend, "elevation_required");
            assert!(!st.session_active);
            let spec = WfpRuleSpec {
                ip: Some("198.51.100.42".into()),
                rule_name: "Test".into(),
                ..Default::default()
            };
            assert_eq!(mgr.add_block_filter(&spec).unwrap_err(), "elevation_required");
        }
    }
}
