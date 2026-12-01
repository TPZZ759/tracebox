use crate::engine::blocker::is_windows_admin;
use crate::engine::types::{utc_now_iso, EtwEventPayload, EtwSpineStatus, NormalizedEtwEvent};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use tokio::sync::broadcast;
use tracing::{info, warn};

pub const ETW_SESSION_NAME: &str = "Tracebox-ETW-Spine";
pub const ETW_BUS_CAPACITY: usize = 4096;
const MAX_STACK_FRAMES: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct EtwProviderSpec {
    pub name: &'static str,
    pub guid: &'static str,
    pub any_keywords: u64,
    pub level: u8,
    pub stack_walk: bool,
    pub is_core: bool,
}

pub const ETW_PROVIDERS: &[EtwProviderSpec] = &[
    EtwProviderSpec {
        name: "Kernel-Process",
        guid: "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716",
        any_keywords: 0x70, // PROCESS | THREAD | IMAGE
        level: 4,
        stack_walk: true,
        is_core: true,
    },
    EtwProviderSpec {
        name: "Kernel-File",
        guid: "EDD08927-9CC4-4E65-B970-C2560FB5C289",
        any_keywords: 0x1E90, // FILENAME | CREATE | WRITE | DELETE_PATH | RENAME | CREATE_NEW_FILE
        level: 4,
        stack_walk: true,
        is_core: true,
    },
    EtwProviderSpec {
        name: "Kernel-Network",
        guid: "7DD42A49-5329-4832-8DFD-43D979153A88",
        any_keywords: 0x30, // IPV4 | IPV6
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "Kernel-Audit-API-Calls",
        guid: "E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23",
        any_keywords: 0x0,
        level: 4,
        stack_walk: true,
        is_core: false,
    },
    EtwProviderSpec {
        name: "Kernel-Memory",
        guid: "D1D93EF7-E1F2-4F45-9943-03D245FE6C00",
        any_keywords: 0x8000_0000_0000_0160, // Analytic | MEMINFO | MEMINFO_EX | ACG
        level: 4,
        stack_walk: true,
        is_core: false,
    },
    EtwProviderSpec {
        name: "DNS-Client",
        guid: "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D",
        any_keywords: 0x8000_0000_0000_0000, // Operational
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "Crypto-DPAPI",
        guid: "89FE8F40-CDCE-464E-8217-15EF97D4C7C3",
        any_keywords: 0x8000_0000_0000_000F, // Operational | Backup | MasterKey | DataProt | CredKey
        level: 4,
        stack_walk: true,
        is_core: false,
    },
    EtwProviderSpec {
        name: "Win32k",
        guid: "8C416C79-D49B-4F01-A467-E56D3AA8234C",
        any_keywords: 0x400, // AuditApiCalls
        level: 4,
        stack_walk: true,
        is_core: false,
    },
    EtwProviderSpec {
        name: "AMSI",
        guid: "2A576B87-09A7-520E-C21A-4942F0271D67",
        any_keywords: 0x8000_0000_0000_0001, // Event1 | AMSI/Debug
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "DotNETRuntime",
        guid: "E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4",
        any_keywords: 0x2438, // Loader | Jit | NGen | Security | Interop
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "PowerShell",
        guid: "A0C1853B-5C40-4B15-8766-3CF1C58F985A",
        any_keywords: 0x8000_0000_0000_0423, // Operational | Runspace | Pipeline | Cmdlets | AmsiState
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "RPC",
        guid: "6AD52B32-D609-4BE9-AE07-CE8DAE937E39",
        any_keywords: 0x8000_0000_0000_0000, // EEInfo
        level: 4,
        stack_walk: false,
        is_core: false,
    },
    EtwProviderSpec {
        name: "WMI-Activity",
        guid: "1418EF04-B0B4-4623-BF7E-D74AB47BBDAA",
        any_keywords: 0xC000_0000_0000_0000, // Trace | Operational
        level: 4,
        stack_walk: false,
        is_core: false,
    },
];

struct EtwSpineCounters {
    active: AtomicBool,
    elevation_required: AtomicBool,
    stack_walk_enabled: AtomicBool,
    events_total: AtomicU64,
    events_dropped: AtomicU64,
    providers_active: RwLock<Vec<String>>,
    last_event_ts: RwLock<Option<String>>,
    fallback_mode: RwLock<String>,
    last_error: RwLock<Option<String>>,
}

impl Default for EtwSpineCounters {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            elevation_required: AtomicBool::new(false),
            stack_walk_enabled: AtomicBool::new(false),
            events_total: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
            providers_active: RwLock::new(Vec::new()),
            last_event_ts: RwLock::new(None),
            fallback_mode: RwLock::new("evtsubscribe_polling_fallback".to_string()),
            last_error: RwLock::new(None),
        }
    }
}

struct ControllerHandle {
    stop_tx: std::sync::mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

pub struct EtwSpine {
    tx: broadcast::Sender<NormalizedEtwEvent>,
    counters: Arc<EtwSpineCounters>,
    controller: Mutex<Option<ControllerHandle>>,
    own_pid: u32,
}

impl EtwSpine {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(ETW_BUS_CAPACITY);
        Arc::new(Self {
            tx,
            counters: Arc::new(EtwSpineCounters::default()),
            controller: Mutex::new(None),
            own_pid: std::process::id(),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NormalizedEtwEvent> {
        self.tx.subscribe()
    }

    pub fn note_lagged(&self, dropped_count: u64) {
        self.counters
            .events_dropped
            .fetch_add(dropped_count, Ordering::Relaxed);
    }

    pub fn publish_event(&self, event: NormalizedEtwEvent) {
        self.counters.events_total.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.counters.last_event_ts.write() {
            *guard = Some(event.ts.clone());
        }
        if self.tx.send(event).is_err() {
            // No active receivers — count only if spine is supposed to be live?
            // Do not inflate dropped on normal zero-subscriber idle tests.
        }
    }

    pub fn start(&self) {
        let Ok(mut slot) = self.controller.lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }

        if !is_windows_admin() {
            self.counters.active.store(false, Ordering::Relaxed);
            self.counters
                .elevation_required
                .store(true, Ordering::Relaxed);
            if let Ok(mut fm) = self.counters.fallback_mode.write() {
                *fm = "evtsubscribe_polling_fallback".to_string();
            }
            if let Ok(mut err) = self.counters.last_error.write() {
                *err = Some(
                    "Non-elevated runtime: unified ferrisetw2 ETW spine requires Administrator privileges; using Win32 EvtSubscribe + polling fallback."
                        .to_string(),
                );
            }
            info!("Unified ETW Spine: non-elevated -> using Win32 EvtSubscribe + polling fallback");
            return;
        }

        #[cfg(windows)]
        {
            let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
            let tx = self.tx.clone();
            let counters = Arc::clone(&self.counters);
            let own_pid = self.own_pid;

            match std::thread::Builder::new()
                .name("tracebox-etw-spine".to_string())
                .spawn(move || {
                    win32_etw::run_etw_controller(tx, counters, own_pid, stop_rx);
                }) {
                Ok(thread) => {
                    *slot = Some(ControllerHandle {
                        stop_tx,
                        thread: Some(thread),
                    });
                }
                Err(e) => {
                    warn!("Failed to spawn ETW controller thread: {e}");
                    if let Ok(mut err) = self.counters.last_error.write() {
                        *err = Some(format!("Failed to spawn ETW controller thread: {e}"));
                    }
                }
            }
        }
    }

    pub fn stop(&self) {
        let handle_opt = self
            .controller
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(mut handle) = handle_opt {
            let _ = handle.stop_tx.send(());
            if let Some(t) = handle.thread.take() {
                let _ = t.join();
            }
        }
        #[cfg(windows)]
        {
            let _ = ferrisetw2::trace::stop_trace_by_name(ETW_SESSION_NAME);
        }
        self.counters.active.store(false, Ordering::Relaxed);
    }

    pub fn status(&self) -> EtwSpineStatus {
        let providers_active = self
            .counters
            .providers_active
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        let last_event_ts = self
            .counters
            .last_event_ts
            .read()
            .ok()
            .and_then(|v| v.clone());
        let fallback_mode = self
            .counters
            .fallback_mode
            .read()
            .map(|v| v.clone())
            .unwrap_or_else(|_| "evtsubscribe_polling_fallback".to_string());
        let error = self
            .counters
            .last_error
            .read()
            .ok()
            .and_then(|v| v.clone());

        EtwSpineStatus {
            active: self.counters.active.load(Ordering::Relaxed),
            session_name: ETW_SESSION_NAME.to_string(),
            elevation_required: self.counters.elevation_required.load(Ordering::Relaxed),
            stack_walk_enabled: self.counters.stack_walk_enabled.load(Ordering::Relaxed),
            providers_configured: ETW_PROVIDERS.len(),
            providers_active,
            events_total: self.counters.events_total.load(Ordering::Relaxed),
            events_dropped: self.counters.events_dropped.load(Ordering::Relaxed),
            last_event_ts,
            fallback_mode,
            error,
        }
    }
}

impl Drop for EtwSpine {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn stop_orphaned_session() {
    #[cfg(windows)]
    {
        let _ = ferrisetw2::trace::stop_trace_by_name(ETW_SESSION_NAME);
    }
}

#[cfg(windows)]
mod win32_etw {
    use super::*;
    use ferrisetw2::native::ExtendedDataItem;
    use ferrisetw2::parser::Parser;
    use ferrisetw2::provider::{Provider, TraceFlags};
    use ferrisetw2::trace::{TraceProperties, TraceTrait, UserTrace};
    use ferrisetw2::{EventRecord, SchemaLocator};
    use serde_json::json;
    use std::panic::AssertUnwindSafe;

    fn build_provider(
        spec: EtwProviderSpec,
        tx: broadcast::Sender<NormalizedEtwEvent>,
        counters: Arc<EtwSpineCounters>,
        own_pid: u32,
    ) -> Provider {
        let mut builder = Provider::by_guid(spec.guid)
            .any(spec.any_keywords)
            .level(spec.level);

        if spec.stack_walk {
            builder = builder.trace_flags(TraceFlags::EVENT_ENABLE_PROPERTY_STACK_TRACE);
        }

        let name = spec.name;
        builder
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    if record.process_id() == own_pid {
                        return;
                    }
                    let ev = normalize_record(name, record, locator);
                    counters.events_total.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut ts_g) = counters.last_event_ts.write() {
                        *ts_g = Some(ev.ts.clone());
                    }
                    let _ = tx.send(ev);
                }));
            })
            .build()
    }

    fn normalize_record(
        provider_name: &str,
        record: &EventRecord,
        locator: &SchemaLocator,
    ) -> NormalizedEtwEvent {
        let event_id = record.event_id();
        let opcode = record.opcode();
        let pid = record.process_id();
        let tid = record.thread_id();

        let mut stack_ips: Vec<u64> = Vec::new();
        for ext in record.extended_data() {
            match ext.to_extended_data_item() {
                ExtendedDataItem::StackTrace64(st) => {
                    stack_ips.extend(st.addresses().iter().copied().take(MAX_STACK_FRAMES));
                    break;
                }
                ExtendedDataItem::StackTrace32(st) => {
                    stack_ips.extend(
                        st.addresses()
                            .iter()
                            .take(MAX_STACK_FRAMES)
                            .map(|&a| u64::from(a)),
                    );
                    break;
                }
                _ => {}
            }
        }

        let schema_opt = locator.event_schema(record).ok();
        let payload = match schema_opt {
            Some(ref schema) => {
                let parser = Parser::create(record, schema);
                extract_payload(provider_name, event_id, opcode, &parser)
            }
            None => EtwEventPayload::Generic {
                fields: json!({ "schema": "unavailable" }),
            },
        };

        NormalizedEtwEvent {
            ts: utc_now_iso(),
            provider: provider_name.to_string(),
            event_id,
            opcode,
            pid,
            tid,
            stack_ips,
            payload,
        }
    }

    fn try_str(parser: &Parser<'_, '_>, name: &str) -> String {
        parser.try_parse::<String>(name).unwrap_or_default()
    }

    fn try_u32(parser: &Parser<'_, '_>, name: &str) -> u32 {
        parser.try_parse::<u32>(name).unwrap_or(0)
    }

    fn try_u64(parser: &Parser<'_, '_>, name: &str) -> u64 {
        parser
            .try_parse::<u64>(name)
            .or_else(|_| parser.try_parse::<u32>(name).map(u64::from))
            .unwrap_or(0)
    }

    fn try_u16(parser: &Parser<'_, '_>, name: &str) -> u16 {
        parser
            .try_parse::<u16>(name)
            .or_else(|_| parser.try_parse::<u32>(name).map(|v| v as u16))
            .unwrap_or(0)
    }

    fn extract_payload(
        provider: &str,
        event_id: u16,
        opcode: u8,
        parser: &Parser<'_, '_>,
    ) -> EtwEventPayload {
        match provider {
            "Kernel-Process" => match event_id {
                1 => EtwEventPayload::ProcessStart {
                    child_pid: try_u32(parser, "ProcessID"),
                    parent_pid: try_u32(parser, "ParentProcessID"),
                    image_name: try_str(parser, "ImageName"),
                    command_line: try_str(parser, "CommandLine"),
                },
                2 => EtwEventPayload::ProcessStop {
                    child_pid: try_u32(parser, "ProcessID"),
                    exit_code: parser.try_parse::<i32>("ExitCode").unwrap_or(0),
                },
                3 => EtwEventPayload::ThreadStart {
                    thread_id: try_u32(parser, "ThreadID"),
                    start_addr: try_u64(parser, "StackBase"),
                    win32_start_addr: try_u64(parser, "Win32StartAddr"),
                },
                5 | 6 => EtwEventPayload::ImageLoad {
                    image_base: try_u64(parser, "ImageBase"),
                    image_size: try_u64(parser, "ImageSize"),
                    file_name: try_str(parser, "ImageName"),
                },
                _ => EtwEventPayload::Generic {
                    fields: json!({ "event_id": event_id, "opcode": opcode }),
                },
            },
            "Kernel-File" => {
                let op = match event_id {
                    10 | 12 | 30 => "create",
                    11 => "delete",
                    14 | 19 | 27 => "rename",
                    16 => "write",
                    _ => "file_op",
                }
                .to_string();
                let mut file_path = try_str(parser, "FileName");
                if file_path.is_empty() {
                    file_path = try_str(parser, "OpenPath");
                }
                EtwEventPayload::FileOp {
                    op,
                    file_path,
                    file_object: try_u64(parser, "FileObject"),
                }
            }
            "Kernel-Network" => {
                let is_v6 = matches!(event_id, 26..=34 | 43 | 58);
                let proto = if matches!(event_id, 10..=18 | 26..=34) {
                    "tcp"
                } else {
                    "udp"
                }
                .to_string();
                EtwEventPayload::NetworkFlow {
                    is_v6,
                    proto,
                    saddr: parser
                        .try_parse::<std::net::IpAddr>("saddr")
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    sport: try_u16(parser, "sport"),
                    daddr: parser
                        .try_parse::<std::net::IpAddr>("daddr")
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    dport: try_u16(parser, "dport"),
                    size: try_u32(parser, "size"),
                }
            }
            "Kernel-Audit-API-Calls" => {
                let api_name = match event_id {
                    1 | 2 => "DuplicateHandle",
                    4 => "SetThreadContext",
                    5 => "OpenProcess",
                    6 => "OpenThread",
                    7 => "QueueApcThread",
                    _ => "ApiCall",
                }
                .to_string();
                EtwEventPayload::ApiAudit {
                    target_pid: try_u32(parser, "TargetProcessId"),
                    desired_access: try_u32(parser, "DesiredAccess"),
                    api_name,
                }
            }
            "Kernel-Memory" => EtwEventPayload::MemoryOp {
                op: format!("mem_ev_{event_id}"),
                base_addr: try_u64(parser, "BaseAddress"),
                region_size: try_u64(parser, "RegionSize"),
                protect: try_u32(parser, "ProtectionMask"),
            },
            "DNS-Client" => EtwEventPayload::DnsEvent {
                query_name: try_str(parser, "QueryName"),
                query_type: try_u32(parser, "QueryType"),
                query_status: try_u32(parser, "QueryStatus"),
                query_results: try_str(parser, "QueryResults"),
            },
            "Crypto-DPAPI" => EtwEventPayload::DpapiOp {
                op: format!("dpapi_ev_{event_id}"),
                key_guid: try_str(parser, "MasterKeyGUID"),
                data_description: try_str(parser, "DataDescription"),
                status: try_u32(parser, "ReturnValue"),
            },
            "Win32k" => {
                let mut api_name = try_str(parser, "ApiName");
                if api_name.is_empty() {
                    api_name = match event_id {
                        1001 => "RegisterRawInputDevices".to_string(),
                        1002 => "SetWindowsHookEx".to_string(),
                        1003 => "GetAsyncKeyState".to_string(),
                        _ => format!("Win32k_{event_id}"),
                    };
                }
                EtwEventPayload::Win32kApi {
                    api_name,
                    target_pid: try_u32(parser, "TargetProcessId"),
                }
            }
            "AMSI" => {
                let raw = try_str(parser, "content");
                let content_preview: String = raw.chars().take(512).collect();
                EtwEventPayload::AmsiScan {
                    app_name: try_str(parser, "appname"),
                    content_name: try_str(parser, "contentname"),
                    scan_result: try_u32(parser, "scanResult"),
                    content_preview,
                }
            }
            "DotNETRuntime" => {
                let assembly_name = try_str(parser, "FullyQualifiedAssemblyName");
                let flags = try_u32(parser, "AssemblyFlags");
                EtwEventPayload::DotNetLoad {
                    assembly_name,
                    is_dynamic: (flags & 0x2) != 0 || event_id == 154,
                }
            }
            "PowerShell" => EtwEventPayload::PowerShellScript {
                script_block_id: try_str(parser, "ScriptBlockId"),
                script_text: try_str(parser, "ScriptBlockText").chars().take(2048).collect(),
                path: try_str(parser, "Path"),
            },
            "RPC" | "WMI-Activity" => {
                let mut target = try_str(parser, "Operation");
                if target.is_empty() {
                    target = try_str(parser, "InterfaceUuid");
                }
                EtwEventPayload::RpcOrWmi {
                    operation: format!("{provider}_{event_id}"),
                    target,
                    namespace: try_str(parser, "NamespaceName"),
                }
            }
            _ => EtwEventPayload::Generic {
                fields: json!({ "event_id": event_id, "opcode": opcode }),
            },
        }
    }

    pub fn run_etw_controller(
        tx: broadcast::Sender<NormalizedEtwEvent>,
        counters: Arc<EtwSpineCounters>,
        own_pid: u32,
        stop_rx: std::sync::mpsc::Receiver<()>,
    ) {
        let _ = ferrisetw2::trace::stop_trace_by_name(ETW_SESSION_NAME);

        let mut builder = UserTrace::new()
            .named(ETW_SESSION_NAME.to_string())
            .stop_if_exist(true)
            .set_trace_properties(TraceProperties {
                buffer_size: 64,
                min_buffer: 16,
                max_buffer: 64,
                ..Default::default()
            });

        let mut active_names: Vec<String> = Vec::new();
        let core_specs: Vec<EtwProviderSpec> =
            ETW_PROVIDERS.iter().copied().filter(|p| p.is_core).collect();
        let optional_specs: Vec<EtwProviderSpec> = ETW_PROVIDERS
            .iter()
            .copied()
            .filter(|p| !p.is_core)
            .collect();

        for spec in &core_specs {
            let p = build_provider(*spec, tx.clone(), Arc::clone(&counters), own_pid);
            builder = builder.enable(p);
            active_names.push(spec.name.to_string());
        }

        let (trace, trace_handle) = match builder.start() {
            Ok(pair) => pair,
            Err(e) => {
                let msg = format!("ferrisetw2 UserTrace::start failed: {e:?}");
                warn!("{msg}");
                counters.active.store(false, Ordering::Relaxed);
                counters.elevation_required.store(true, Ordering::Relaxed);
                if let Ok(mut err) = counters.last_error.write() {
                    *err = Some(msg);
                }
                return;
            }
        };

        for spec in optional_specs {
            let p = build_provider(spec, tx.clone(), Arc::clone(&counters), own_pid);
            match trace.enable_provider(p) {
                Ok(()) => active_names.push(spec.name.to_string()),
                Err(e) => {
                    warn!(
                        "ETW optional provider '{}' ({}) skipped: {e:?}",
                        spec.name, spec.guid
                    );
                }
            }
        }

        if let Ok(mut pa) = counters.providers_active.write() {
            *pa = active_names.clone();
        }
        counters.active.store(true, Ordering::Relaxed);
        counters.elevation_required.store(false, Ordering::Relaxed);
        counters.stack_walk_enabled.store(true, Ordering::Relaxed);
        if let Ok(mut fm) = counters.fallback_mode.write() {
            *fm = "ferrisetw2_live".to_string();
        }
        if let Ok(mut err) = counters.last_error.write() {
            *err = None;
        }
        info!(
            "Unified ferrisetw2 ETW Spine ACTIVE ({}/{} providers, stack_walk=true)",
            active_names.len(),
            ETW_PROVIDERS.len()
        );

        let proc_thread = std::thread::Builder::new()
            .name("tracebox-etw-proc".to_string())
            .spawn(move || {
                let _ = UserTrace::process_from_handle(trace_handle);
            });

        // Wait until shutdown requested
        let _ = stop_rx.recv();

        counters.active.store(false, Ordering::Relaxed);
        let _ = trace.stop();
        if let Ok(handle) = proc_thread {
            let _ = handle.join();
        }
        info!("Unified ferrisetw2 ETW Spine stopped cleanly.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrisetw2::GUID;

    #[test]
    fn all_13_etw_provider_guids_parse_and_payload_roundtrips() {
        assert_eq!(ETW_PROVIDERS.len(), 13);
        for spec in ETW_PROVIDERS {
            let parsed = GUID::try_from(spec.guid);
            assert!(
                parsed.is_ok(),
                "ETW provider '{}' GUID '{}' must parse cleanly",
                spec.name,
                spec.guid
            );
        }

        let sample = NormalizedEtwEvent {
            ts: utc_now_iso(),
            provider: "DNS-Client".to_string(),
            event_id: 3008,
            opcode: 0,
            pid: 1234,
            tid: 5678,
            stack_ips: vec![0x7FFA_0001_0000, 0x7FFA_0002_0000],
            payload: EtwEventPayload::DnsEvent {
                query_name: "example.com".to_string(),
                query_type: 1,
                query_status: 0,
                query_results: "93.184.216.34".to_string(),
            },
        };
        let raw = serde_json::to_string(&sample).expect("serialize");
        let back: NormalizedEtwEvent = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(back.provider, "DNS-Client");
        assert_eq!(back.event_id, 3008);
        assert_eq!(back.stack_ips.len(), 2);
    }

    #[test]
    fn broadcast_lag_tracks_dropped_events_and_non_elevated_start_is_clean() {
        let spine = EtwSpine::new();
        let mut rx = spine.subscribe();
        for i in 0..(ETW_BUS_CAPACITY + 25) {
            spine.publish_event(NormalizedEtwEvent {
                ts: utc_now_iso(),
                provider: "Kernel-Process".into(),
                event_id: 1,
                pid: i as u32,
                ..Default::default()
            });
        }
        match rx.try_recv() {
            Err(broadcast::error::TryRecvError::Lagged(n)) => {
                spine.note_lagged(n);
            }
            other => panic!("expected Lagged after overflowing 4096-slot bus, got {other:?}"),
        }
        let st = spine.status();
        assert_eq!(st.events_total as usize, ETW_BUS_CAPACITY + 25);
        assert!(st.events_dropped >= 25);

        if !is_windows_admin() {
            spine.start();
            let st2 = spine.status();
            assert!(!st2.active);
            assert!(st2.elevation_required);
            assert_eq!(st2.fallback_mode, "evtsubscribe_polling_fallback");
            spine.stop();
        }
    }
}
