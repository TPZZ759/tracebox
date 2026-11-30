#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod engine;
mod icon;
mod mullvad;
mod server;
mod tray;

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

use crate::engine::{resolve_project_root, TraceboxEngine};
use crate::icon::{build_window_icon, ShieldState};
use crate::mullvad::{DnsUpdateRequest, MullvadController, SettingsUpdateRequest};
use crate::server::{AppState, UiCommand, SERVER_BIND_ADDR};
use crate::tray::{
    TraceboxTray, TraySnapshot, ID_AUTOSTART, ID_MULLVAD_CONNECT, ID_MULLVAD_DISCONNECT,
    ID_MULLVAD_DNS_SHIELD, ID_MULLVAD_LOCKDOWN, ID_MULLVAD_PQ_DAITA, ID_MULLVAD_RECONNECT,
    ID_OPEN_BROWSER, ID_OPEN_WINDOW, ID_QUIT, ID_RESTART_ENGINE,
};

const WINDOW_TITLE: &str = "tracebox v1.0 — Pure Rust Kernel EDR, Credential Guard & Mullvad";
const APP_URL: &str = "http://127.0.0.1:5178";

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

/// Signals an already-running instance on 127.0.0.1:5178 to pop its native WebView2 window to the foreground.
fn notify_existing_instance_show() {
    if let Ok(addr) = SERVER_BIND_ADDR.parse::<SocketAddr>() {
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(
                b"POST /api/desktop/show HTTP/1.1\r\nHost: 127.0.0.1:5178\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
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
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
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
    let start_minimized = args.iter().any(|a| {
        a.eq_ignore_ascii_case("--minimized")
            || a.eq_ignore_ascii_case("-m")
            || a.eq_ignore_ascii_case("/minimized")
    });

    // Enforce Single-Instance Windows Named Mutex
    let _single_instance = match SingleInstanceGuard::acquire() {
        Some(guard) => guard,
        None => {
            if !start_minimized {
                notify_existing_instance_show();
            }
            return;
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
        "Starting tracebox v1.0 100% Pure Rust (project_root={}, minimized={})",
        project_root.display(),
        start_minimized
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    let shutdown = Arc::new(AtomicBool::new(false));
    let window_visible = Arc::new(AtomicBool::new(!start_minimized));
    let tray_active = Arc::new(AtomicBool::new(false));
    let started_at = Instant::now();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let engine = TraceboxEngine::new(project_root.clone(), http_client)
        .expect("Failed to initialize 100% Pure Rust TraceboxEngine");
    let mullvad = MullvadController::new(&project_root);

    // Launch all pure-Rust background loops + Win32 EvtSubscribe Sysmon push + in-process Threat->Mullvad guard
    {
        let _enter = rt.enter();
        engine.start(Arc::clone(&shutdown));
        mullvad.spawn_threat_defense_loop(Arc::clone(&engine), Arc::clone(&shutdown));
    }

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

    // Bind native Rust Axum server on 127.0.0.1:5178 before loading WebView2
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    rt.spawn(server::run_server(Arc::clone(&app_state), ready_tx));
    match rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), ready_rx).await }) {
        Ok(Ok(Ok(()))) => info!("Embedded server ready on {APP_URL}"),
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

    // Embedded Edge WebView2 pointed directly at 127.0.0.1:5178 with #0A0B0D matte-carbon canvas
    let mut web_context = WebContext::new(Some(webview_data_dir()));
    let _webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_url(APP_URL)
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
                    open_in_default_browser(APP_URL);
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
