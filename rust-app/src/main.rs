#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use tracing::{info, warn};
use tray_icon::menu::MenuEvent;
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
use wry::{WebContext, WebViewBuilder};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use tao::platform::windows::WindowExtWindows;

use tracebox::autostart;
use tracebox::engine::{resolve_project_root, TraceboxEngine};
use tracebox::icon::{build_window_icon, ShieldState};
use tracebox::mullvad::{DnsUpdateRequest, MullvadController, SettingsUpdateRequest};
use tracebox::server::{self, resolve_bind_addr, AppState, UiCommand};
use tracebox::tray::{
    TraceboxTray, TraySnapshot, ID_AUTOSTART, ID_MULLVAD_CONNECT, ID_MULLVAD_DISCONNECT,
    ID_MULLVAD_DNS_SHIELD, ID_MULLVAD_LOCKDOWN, ID_MULLVAD_PQ_DAITA, ID_MULLVAD_RECONNECT,
    ID_OPEN_BROWSER, ID_OPEN_WINDOW, ID_QUIT, ID_RESTART_ENGINE,
};

const WINDOW_TITLE: &str = "tracebox v2.0 — Pure Rust Kernel EDR, Credential Guard & Mullvad";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug)]
enum UserEvent {
    ShowWindow,
    HideWindow,
    TrayRefresh(TraySnapshot),
    MenuAction(String),
}

// ============================================================================
// Single-Instance Windows Named Mutex Guard
// ============================================================================

#[cfg(windows)]
struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl SingleInstanceGuard {
    /// Returns `Some(guard)` if this process owns the single-instance mutex,
    /// or `None` if another instance of tracebox v1 is already running.
    fn acquire() -> Option<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = OsStr::new(r"Local\TraceboxSingleInstanceMutex")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                // Fail-open if mutex creation itself unexpectedly fails
                return Some(Self { handle });
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
struct SingleInstanceGuard;

#[cfg(not(windows))]
impl SingleInstanceGuard {
    fn acquire() -> Option<Self> {
        Some(Self)
    }
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn parse_cli_port(args: &[String]) -> Option<u16> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if let Some(rest) = arg.strip_prefix("--port=") {
            if let Ok(port) = rest.trim().parse::<u16>() {
                return Some(port);
            }
        } else if arg.eq_ignore_ascii_case("--port") {
            if let Some(next) = iter.next() {
                if let Ok(port) = next.trim().parse::<u16>() {
                    return Some(port);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn attach_parent_console_if_available() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_available() {}

fn try_dispatch_cli_subcommand(args: &[String]) -> Option<i32> {
    let sub = args.get(1)?.trim();
    if !matches!(sub, "bench" | "telemetry" | "export-forensics") {
        return None;
    }

    attach_parent_console_if_available();
    let rest = &args[2..];

    match sub {
        "bench" => {
            let mut has_atomic = false;
            let mut as_json = false;
            for arg in rest {
                match arg.as_str() {
                    "--atomic" => has_atomic = true,
                    "--json" => as_json = true,
                    other => {
                        eprintln!("Unknown bench flag: {other}");
                        return Some(1);
                    }
                }
            }
            if !has_atomic {
                eprintln!("Usage: tracebox bench --atomic [--json]");
                return Some(1);
            }
            match tracebox::engine::bench::run_atomic_benchmark(None, None) {
                Ok(report) => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        print!("{}", tracebox::engine::bench::format_bench_table(&report));
                    }
                    Some(if report.passed { 0 } else { 1 })
                }
                Err((_, msg)) => {
                    eprintln!(
                        "{}",
                        tracebox::engine::sigmerge::sanitize_r5_text(&msg)
                    );
                    Some(1)
                }
            }
        }
        "telemetry" => {
            let mut has_matrix = false;
            let mut as_json = false;
            let mut as_markdown = false;
            for arg in rest {
                match arg.as_str() {
                    "--matrix" => has_matrix = true,
                    "--json" => as_json = true,
                    "--markdown" => as_markdown = true,
                    other => {
                        eprintln!("Unknown telemetry flag: {other}");
                        return Some(1);
                    }
                }
            }
            if !has_matrix {
                eprintln!("Usage: tracebox telemetry --matrix [--json | --markdown]");
                return Some(1);
            }
            if as_json && as_markdown {
                eprintln!("Conflicting flags: specify either --json or --markdown, not both.");
                return Some(1);
            }
            let root = resolve_project_root();
            let scorecard =
                tracebox::engine::edr_telemetry::evaluate_edr_telemetry_standalone(&root);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&scorecard).unwrap_or_else(|_| "{}".into())
                );
            } else if as_markdown {
                print!(
                    "{}",
                    tracebox::engine::edr_telemetry::format_telemetry_markdown(&scorecard)
                );
            } else {
                print!(
                    "{}",
                    tracebox::engine::edr_telemetry::format_telemetry_table(&scorecard)
                );
            }
            Some(0)
        }
        "export-forensics" => {
            let mut out_path: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                let arg = &rest[i];
                if let Some(val) = arg.strip_prefix("--out=") {
                    if val.trim().is_empty() {
                        eprintln!("--out requires a non-empty file path");
                        return Some(1);
                    }
                    out_path = Some(PathBuf::from(val.trim()));
                } else if arg == "--out" {
                    i += 1;
                    let Some(next) = rest.get(i) else {
                        eprintln!("--out requires a destination .zip file path");
                        return Some(1);
                    };
                    if next.trim().is_empty() || next.starts_with("--") {
                        eprintln!("--out requires a valid destination .zip file path");
                        return Some(1);
                    }
                    out_path = Some(PathBuf::from(next.trim()));
                } else {
                    eprintln!("Unknown export-forensics flag: {arg}");
                    return Some(1);
                }
                i += 1;
            }
            let Some(dest) = out_path else {
                eprintln!("Usage: tracebox export-forensics --out <path.zip>");
                return Some(1);
            };
            if dest.is_dir() {
                eprintln!("Destination path is a directory; expected a .zip file path.");
                return Some(1);
            }
            if let Some(parent) = dest.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!(
                            "Failed to create output directory: {}",
                            tracebox::engine::sigmerge::sanitize_r5_text(&e.to_string())
                        );
                        return Some(1);
                    }
                }
            }
            let root = resolve_project_root();
            match tracebox::engine::forensic_export::build_forensic_zip_bundle_standalone(&root) {
                Ok((zip_bytes, meta)) => {
                    if let Err(e) = std::fs::write(&dest, &zip_bytes) {
                        eprintln!(
                            "Failed writing forensic bundle: {}",
                            tracebox::engine::sigmerge::sanitize_r5_text(&e.to_string())
                        );
                        return Some(1);
                    }
                    println!(
                        "Exported signed forensic bundle (entries={}, bytes={}, manifest_sha256={})",
                        meta.entry_count, meta.total_bytes, meta.manifest_sha256
                    );
                    Some(0)
                }
                Err(msg) => {
                    eprintln!(
                        "Forensic export failed: {}",
                        tracebox::engine::sigmerge::sanitize_r5_text(&msg)
                    );
                    Some(1)
                }
            }
        }
        _ => None,
    }
}

/// Signals an already-running instance on `bind_addr` to pop its native WebView2 window to the foreground.
fn notify_existing_instance_show(bind_addr: &str) {
    if let Ok(addr) = bind_addr.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return;
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "POST /api/desktop/show HTTP/1.1\r\nHost: {bind_addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(req.as_bytes());
            let _ = stream.flush();
        }
    }
}

// ============================================================================
// Win32 Native Window Styling & Focus Helpers
// ============================================================================

#[cfg(windows)]
fn apply_dark_titlebar(window: &Window) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;

    unsafe {
        let hwnd = window.hwnd() as HWND;
        // DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        let dark_mode: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            20,
            &dark_mode as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        // DWMWA_CAPTION_COLOR = 35 -> COLORREF BGR for #0A0B0D is 0x000D0B0A
        let caption_color: u32 = 0x000D_0B0A;
        let _ = DwmSetWindowAttribute(
            hwnd,
            35,
            &caption_color as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        // DWMWA_BORDER_COLOR = 34 -> COLORREF BGR for #22262E is 0x002E2622
        let border_color: u32 = 0x002E_2622;
        let _ = DwmSetWindowAttribute(
            hwnd,
            34,
            &border_color as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(not(windows))]
fn apply_dark_titlebar(_window: &Window) {}

fn show_and_focus_window(window: &Window, window_visible: &AtomicBool) {
    window.set_minimized(false);
    window.set_visible(true);
    window.set_focus();
    window_visible.store(true, Ordering::Relaxed);

    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetForegroundWindow, ShowWindow, SW_RESTORE,
        };
        let hwnd = window.hwnd() as HWND;
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
}

fn hide_window_to_tray(window: &Window, window_visible: &AtomicBool) {
    window.set_visible(false);
    window_visible.store(false, Ordering::Relaxed);
}

fn center_window_on_primary_monitor(window: &Window) {
    if let Some(monitor) = window
        .current_monitor()
        .or_else(|| window.primary_monitor())
    {
        let mon_pos = monitor.position();
        let mon_size = monitor.size();
        let win_size = window.outer_size();
        let x = mon_pos.x + ((mon_size.width as i32 - win_size.width as i32) / 2).max(0);
        let y = mon_pos.y + ((mon_size.height as i32 - win_size.height as i32) / 2).max(0);
        window.set_outer_position(PhysicalPosition::new(x, y));
    }
}

fn webview_data_dir() -> PathBuf {
    let base = std::env::var_os("TRACEBOX_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("Tracebox").join("WebView2");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn open_in_default_browser(url: &str) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.spawn();
    }
}

fn spawn_tray_refresh_once(
    rt: &tokio::runtime::Handle,
    mullvad: &Arc<MullvadController>,
    proxy: &EventLoopProxy<UserEvent>,
) {
    let mullvad = Arc::clone(mullvad);
    let proxy = proxy.clone();
    rt.spawn(async move {
        let status = mullvad.get_status().await;
        let snap = TraySnapshot::from_live(
            &status,
            mullvad.has_active_critical_alert(),
            autostart::is_enabled(),
        );
        let _ = proxy.send_event(UserEvent::TrayRefresh(snap));
    });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(exit_code) = try_dispatch_cli_subcommand(&args) {
        std::process::exit(exit_code);
    }
    let start_minimized = args.iter().any(|a| {
        a.eq_ignore_ascii_case("--minimized")
            || a.eq_ignore_ascii_case("-m")
            || a.eq_ignore_ascii_case("/minimized")
    });
    let headless = env_truthy("TRACEBOX_HEADLESS")
        || args.iter().any(|a| a.eq_ignore_ascii_case("--headless"));
    let skip_mutex = env_truthy("TRACEBOX_SKIP_MUTEX")
        || args.iter().any(|a| a.eq_ignore_ascii_case("--skip-mutex"));
    let cli_port = parse_cli_port(&args);
    let bind_addr = resolve_bind_addr(cli_port);
    let mut app_url = format!("http://{bind_addr}");

    if headless {
        attach_parent_console_if_available();
    }

    // Enforce Single-Instance Windows Named Mutex (skippable for isolated E2E runs)
    let _single_instance = if skip_mutex {
        None
    } else {
        match SingleInstanceGuard::acquire() {
            Some(guard) => Some(guard),
            None => {
                if !start_minimized && !headless {
                    notify_existing_instance_show(&bind_addr);
                }
                return;
            }
        }
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let project_root = resolve_project_root();
    info!(
        "Starting tracebox v2.0 100% Pure Rust (project_root={}, minimized={}, headless={}, bind={})",
        project_root.display(),
        start_minimized,
        headless,
        bind_addr
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    let shutdown = Arc::new(AtomicBool::new(false));
    let window_visible = Arc::new(AtomicBool::new(!start_minimized && !headless));
    let tray_active = Arc::new(AtomicBool::new(false));
    let started_at = Instant::now();

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let engine = TraceboxEngine::new(project_root.clone(), http_client)
        .expect("Failed to initialize 100% Pure Rust TraceboxEngine");
    let mullvad = MullvadController::new(&project_root);

    // Launch all pure-Rust background loops + Win32 EvtSubscribe Sysmon push + unified ETW + WFP + Threat->Mullvad guard
    {
        let _enter = rt.enter();
        engine.start(Arc::clone(&shutdown));
        mullvad.spawn_threat_defense_loop(Arc::clone(&engine), Arc::clone(&shutdown));
    }

    if headless {
        let app_state = Arc::new(AppState {
            engine: Arc::clone(&engine),
            mullvad: Arc::clone(&mullvad),
            started_at,
            window_visible: Arc::clone(&window_visible),
            tray_active: Arc::clone(&tray_active),
            ui_dispatch: Arc::new(|_| {}),
        });

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        rt.spawn(server::run_server_on_with_addr(
            Arc::clone(&app_state),
            bind_addr.clone(),
            ready_tx,
        ));
        match rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), ready_rx).await }) {
            Ok(Ok(Ok(actual))) => info!("Headless embedded server ready on http://{actual}"),
            Ok(Ok(Err(e))) => warn!("Headless server bind warning: {e}"),
            _ => warn!("Timed out waiting for headless Axum bind notification"),
        }

        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        info!("Shutdown signal received in headless mode; stopping tracebox v2.0 cleanly");
        shutdown.store(true, Ordering::Relaxed);
        engine.shutdown_sync();
        return;
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let ui_proxy = proxy.clone();

    let app_state = Arc::new(AppState {
        engine: Arc::clone(&engine),
        mullvad: Arc::clone(&mullvad),
        started_at,
        window_visible: Arc::clone(&window_visible),
        tray_active: Arc::clone(&tray_active),
        ui_dispatch: Arc::new(move |cmd| {
            let ev = match cmd {
                UiCommand::ShowWindow => UserEvent::ShowWindow,
                UiCommand::HideWindow => UserEvent::HideWindow,
            };
            let _ = ui_proxy.send_event(ev);
        }),
    });

    // Bind native Rust Axum server before loading WebView2
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    rt.spawn(server::run_server_on_with_addr(
        Arc::clone(&app_state),
        bind_addr.clone(),
        ready_tx,
    ));
    match rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), ready_rx).await }) {
        Ok(Ok(Ok(actual))) => {
            app_url = format!("http://{actual}");
            info!("Embedded server ready on {app_url}");
        }
        Ok(Ok(Err(e))) => warn!("Server bind warning: {e}"),
        _ => warn!("Timed out waiting for Axum bind notification"),
    }

    // Build native dark-mode desktop window (hidden immediately if --minimized)
    let window = WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_inner_size(LogicalSize::new(1480.0, 940.0))
        .with_min_inner_size(LogicalSize::new(1024.0, 680.0))
        .with_visible(!start_minimized)
        .with_window_icon(build_window_icon(ShieldState::Protected).ok())
        .build(&event_loop)
        .expect("Failed to create tracebox desktop window");

    apply_dark_titlebar(&window);
    center_window_on_primary_monitor(&window);

    // Embedded Edge WebView2 pointed directly at bind_addr with #0A0B0D matte-carbon canvas
    let mut web_context = WebContext::new(Some(webview_data_dir()));
    let _webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_url(&app_url)
        .with_background_color((10, 11, 13, 255))
        .build(&window)
        .expect("Failed to initialize Edge WebView2 runtime");

    // Native Windows Hidden-Icons System Tray
    let mut tray_opt = match TraceboxTray::new(autostart::is_enabled()) {
        Ok(t) => {
            tray_active.store(true, Ordering::Relaxed);
            Some(t)
        }
        Err(e) => {
            warn!("Tray initialization error: {e}");
            None
        }
    };

    // Route tray left-click / double-click directly to ShowWindow
    let tray_click_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| match event {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => {
            let _ = tray_click_proxy.send_event(UserEvent::ShowWindow);
        }
        _ => {}
    }));

    // Route tray context menu actions into event loop
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::MenuAction(event.id.0));
    }));

    // Background 5s live tray status/icon/checkmark refresh loop
    {
        let poll_mullvad = Arc::clone(&mullvad);
        let poll_proxy = proxy.clone();
        let poll_shutdown = Arc::clone(&shutdown);
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            while !poll_shutdown.load(Ordering::Relaxed) {
                let status = poll_mullvad.get_status().await;
                let snap = TraySnapshot::from_live(
                    &status,
                    poll_mullvad.has_active_critical_alert(),
                    autostart::is_enabled(),
                );
                let _ = poll_proxy.send_event(UserEvent::TrayRefresh(snap));
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    let rt_handle = rt.handle().clone();
    let mut last_window_icon_state = ShieldState::Protected;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // Closing window silently hides to Windows Hidden Icons tray
                hide_window_to_tray(&window, &window_visible);
            }
            Event::UserEvent(UserEvent::ShowWindow) => {
                show_and_focus_window(&window, &window_visible);
            }
            Event::UserEvent(UserEvent::HideWindow) => {
                hide_window_to_tray(&window, &window_visible);
            }
            Event::UserEvent(UserEvent::TrayRefresh(snap)) => {
                if let Some(ref mut tray) = tray_opt {
                    tray.apply_snapshot(&snap);
                }
                if snap.shield_state != last_window_icon_state {
                    if let Ok(win_icon) = build_window_icon(snap.shield_state) {
                        window.set_window_icon(Some(win_icon));
                        last_window_icon_state = snap.shield_state;
                    }
                }
            }
            Event::UserEvent(UserEvent::MenuAction(id)) => match id.as_str() {
                ID_OPEN_WINDOW => {
                    show_and_focus_window(&window, &window_visible);
                }
                ID_OPEN_BROWSER => {
                    open_in_default_browser(&app_url);
                }
                ID_MULLVAD_CONNECT => {
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let _ = m.connect("tray").await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_MULLVAD_DISCONNECT => {
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let _ = m.disconnect("tray").await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_MULLVAD_RECONNECT => {
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let _ = m.reconnect("tray").await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_MULLVAD_LOCKDOWN => {
                    let target = tray_opt
                        .as_ref()
                        .map(TraceboxTray::lockdown_checked)
                        .unwrap_or(false);
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let _ = m
                            .apply_settings(
                                &SettingsUpdateRequest {
                                    lockdown_mode: Some(target),
                                    ..Default::default()
                                },
                                "tray",
                            )
                            .await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_MULLVAD_PQ_DAITA => {
                    let target = tray_opt
                        .as_ref()
                        .map(TraceboxTray::pq_daita_checked)
                        .unwrap_or(false);
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let _ = m
                            .apply_settings(
                                &SettingsUpdateRequest {
                                    quantum_resistant: Some(target),
                                    daita: Some(target),
                                    ..Default::default()
                                },
                                "tray",
                            )
                            .await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_MULLVAD_DNS_SHIELD => {
                    let target = tray_opt
                        .as_ref()
                        .map(TraceboxTray::dns_shield_checked)
                        .unwrap_or(false);
                    let m = Arc::clone(&mullvad);
                    let p = proxy.clone();
                    let h = rt_handle.clone();
                    rt_handle.spawn(async move {
                        let current = m.get_status().await.dns_blocking;
                        let req = DnsUpdateRequest {
                            block_ads: current.block_ads,
                            block_trackers: target,
                            block_malware: target,
                            block_adult_content: current.block_adult_content,
                            block_gambling: current.block_gambling,
                            block_social_media: current.block_social_media,
                        };
                        let _ = m.set_dns(&req, "tray").await;
                        spawn_tray_refresh_once(&h, &m, &p);
                    });
                }
                ID_AUTOSTART => {
                    let target = tray_opt
                        .as_ref()
                        .map(TraceboxTray::autostart_checked)
                        .unwrap_or(false);
                    if let Err(e) = autostart::set_enabled(target) {
                        warn!("Autostart toggle failed: {e}");
                        if let Some(ref tray) = tray_opt {
                            tray.set_autostart_checked(autostart::is_enabled());
                        }
                    }
                }
                ID_RESTART_ENGINE => {
                    let eng = Arc::clone(&engine);
                    rt_handle.spawn(async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            eng.run_memory_and_ram_yara_sweep_sync(24, true);
                        })
                        .await;
                    });
                }
                ID_QUIT => {
                    info!("Quit requested from Windows System Tray; shutting down cleanly");
                    shutdown.store(true, Ordering::Relaxed);
                    engine.shutdown_sync();
                    tray_opt.take();
                    tray_active.store(false, Ordering::Relaxed);
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            },
            _ => {}
        }
    });
}
