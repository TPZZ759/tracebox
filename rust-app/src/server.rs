use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::autostart;
use crate::engine::ai_soc::{compile_natural_policy, generate_forensic_dossier_with_ml};
use crate::engine::sigmerge::{sanitize_r5_text, sanitize_r5_value};
use crate::engine::types::{
    AlertingConfigUpdate, AllowlistMutationRequest, AtomicBenchRequest, BacktestRequest,
    CredentialVaultConfigUpdate, EnforceWdacRequest, SplitProxyUpdateRequest,
};
use crate::engine::TraceboxEngine;
use crate::mullvad::{
    DnsUpdateRequest, LocationRequest, MullvadController, SettingsUpdateRequest,
    SplitTunnelRequest, ThreatDefenseUpdateRequest,
};

pub const SERVER_BIND_ADDR: &str = "127.0.0.1:5178";
pub const APP_VERSION: &str = "2.0.0";

pub fn resolve_bind_addr(cli_port: Option<u16>) -> String {
    if let Some(port) = cli_port {
        return format!("127.0.0.1:{port}");
    }
    if let Ok(raw) = std::env::var("TRACEBOX_BIND_ADDR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::SocketAddr>().is_ok() {
            return trimmed.to_string();
        }
    }
    SERVER_BIND_ADDR.to_string()
}

#[derive(RustEmbed)]
#[folder = "../dashboard/dist/"]
struct DashboardAssets;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiCommand {
    ShowWindow,
    HideWindow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSupervisorStatus {
    pub status: String,
    pub managed_by_rust: bool,
    pub engine_pid: Option<u32>,
    pub engine_url: String,
    pub restarts: u32,
    pub last_health_ok: bool,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopStatus {
    pub runtime: String,
    pub app_version: String,
    pub pid: u32,
    pub tray_active: bool,
    pub window_visible: bool,
    pub autostart_enabled: bool,
    pub autostart_command: String,
    pub engine_supervisor: EngineSupervisorStatus,
    pub embedded_ui: bool,
    pub rust_uptime_secs: u64,
}

#[derive(Debug, Deserialize)]
struct RelayQuery {
    #[serde(default)]
    refresh: bool,
}

#[derive(Debug, Deserialize)]
struct AutostartRequest {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct ProcessesQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    networked_only: Option<bool>,
    #[serde(default)]
    unsigned_only: Option<bool>,
    #[serde(default)]
    min_risk: Option<f64>,
    #[serde(default)]
    search: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ProcessControlBody {
    #[serde(default)]
    reason: Option<String>,
}

/// Extractor that treats an empty/whitespace body as `T::default()`, while strictly
/// rejecting malformed JSON or mismatched field types with `400 Bad Request`.
struct MaybeJson<T>(T);

#[axum::async_trait]
impl<S, T> axum::extract::FromRequest<S> for MaybeJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned + Default,
{
    type Rejection = Response;

    async fn from_request(
        req: axum::extract::Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "status": "invalid_body", "detail": e.to_string() })),
                )
                    .into_response()
            })?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(T::default()));
        }
        serde_json::from_slice::<T>(&bytes).map(Self).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "status": "invalid_json", "detail": e.to_string() })),
            )
                .into_response()
        })
    }
}

#[derive(Debug, Deserialize)]
struct NetworkQuery {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FirewallRuleBody {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    remote_port: Option<u16>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    app_path: Option<String>,
    #[serde(default = "default_preview")]
    action: String,
}

#[derive(Debug, Deserialize, Default)]
struct Profile99ArmBody {
    #[serde(default)]
    browser: Option<String>,
    #[serde(default)]
    custom_dir: Option<String>,
}

fn default_preview() -> String {
    "preview".into()
}

#[derive(Debug, Deserialize)]
struct WatchDirBody {
    path: String,
}

#[derive(Debug, Deserialize)]
struct EventLogsQuery {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct DetectionsQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct InvestigateBody {
    subject_type: String,
    subject_id: String,
    #[serde(default)]
    context: Value,
}

#[derive(Debug, Deserialize)]
struct CompilePolicyBody {
    prompt: String,
}

#[derive(Debug, Deserialize)]
struct LimitQuery {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SysmonQuery {
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SaclQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    exclude_self_pid: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct YaraXScanBody {
    #[serde(default = "default_file")]
    target_type: String,
    target: Value,
}

fn default_file() -> String {
    "file".into()
}

#[derive(Debug, Deserialize)]
struct AddSigmaRuleBody {
    yaml_content: String,
}

#[derive(Debug, Deserialize)]
struct ToastConfigBody {
    enabled: bool,
}

pub struct AppState {
    pub engine: Arc<TraceboxEngine>,
    pub mullvad: Arc<MullvadController>,
    pub started_at: Instant,
    pub window_visible: Arc<AtomicBool>,
    pub tray_active: Arc<AtomicBool>,
    pub ui_dispatch: Arc<dyn Fn(UiCommand) + Send + Sync>,
}

impl AppState {
    pub fn desktop_status(&self) -> DesktopStatus {
        let up = self.started_at.elapsed().as_secs();
        DesktopStatus {
            runtime: "pure-rust".to_string(),
            app_version: APP_VERSION.to_string(),
            pid: std::process::id(),
            tray_active: self.tray_active.load(Ordering::Relaxed),
            window_visible: self.window_visible.load(Ordering::Relaxed),
            autostart_enabled: autostart::is_enabled(),
            autostart_command: autostart::command_string(),
            engine_supervisor: EngineSupervisorStatus {
                status: "running".to_string(),
                managed_by_rust: true,
                engine_pid: Some(std::process::id()),
                engine_url: "in-process://pure-rust".to_string(),
                restarts: 0,
                last_health_ok: true,
                uptime_secs: up,
            },
            embedded_ui: DashboardAssets::get("index.html").is_some(),
            rust_uptime_secs: up,
        }
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        // ===== Native Rust Mullvad VPN endpoints =====
        .route("/api/mullvad/status", get(mullvad_status))
        .route("/api/mullvad/relays", get(mullvad_relays))
        .route("/api/mullvad/connect", post(mullvad_connect))
        .route("/api/mullvad/disconnect", post(mullvad_disconnect))
        .route("/api/mullvad/reconnect", post(mullvad_reconnect))
        .route("/api/mullvad/rotate-key", post(mullvad_rotate_key))
        .route("/api/mullvad/location", post(mullvad_location))
        .route("/api/mullvad/settings", post(mullvad_settings))
        .route("/api/mullvad/dns", post(mullvad_dns))
        .route("/api/mullvad/split-tunnel", post(mullvad_split_tunnel))
        .route("/api/mullvad/threat-defense", post(mullvad_threat_defense))
        // ===== Native Rust Desktop, Hidden-Icons Tray & Autostart endpoints =====
        .route("/api/desktop/status", get(desktop_status))
        .route("/api/desktop/autostart", post(desktop_autostart))
        .route("/api/desktop/show", post(desktop_show))
        .route("/api/desktop/hide", post(desktop_hide))
        .route("/api/desktop/restart-engine", post(desktop_refresh_engine))
        // ===== 100% In-Process Pure-Rust tracebox EDR / Frontier / AI SOC endpoints =====
        .route("/api/tracebox/live/overview", get(tracebox_overview))
        .route("/api/tracebox/live/topology", get(tracebox_topology))
        .route("/api/tracebox/live/processes", get(tracebox_processes))
        .route("/api/tracebox/runtime/process/:pid/suspend", post(tracebox_process_suspend))
        .route("/api/tracebox/runtime/process/:pid/resume", post(tracebox_process_resume))
        .route("/api/tracebox/runtime/process/:pid/kill", post(tracebox_process_kill))
        .route("/api/tracebox/runtime/probe/canary-touch", post(tracebox_probe_canary))
        .route("/api/tracebox/runtime/probe/unauthorized-exec", post(tracebox_probe_exec))
        .route("/api/tracebox/live/network", get(tracebox_network))
        .route("/api/tracebox/live/network/firewall-rule", post(tracebox_firewall_rule))
        .route("/api/tracebox/live/deception", get(tracebox_deception))
        .route("/api/tracebox/live/deception/watch-dir", post(tracebox_add_watch_dir))
        .route("/api/tracebox/live/eventlogs", get(tracebox_eventlogs))
        .route("/api/tracebox/live/detections", get(tracebox_detections))
        .route("/api/tracebox/live/investigate", post(tracebox_investigate))
        .route("/api/tracebox/policies", get(tracebox_policies))
        .route("/api/tracebox/policies/compile", post(tracebox_compile_policy))
        .route("/api/tracebox/policies/:policy_id/toggle", post(tracebox_toggle_policy))
        .route("/api/tracebox/audit/verify", get(tracebox_audit_verify))
        .route("/api/tracebox/audit/entries", get(tracebox_audit_entries))
        .route("/api/tracebox/live/sysmon", get(tracebox_sysmon))
        .route("/api/tracebox/live/security-sacl", get(tracebox_security_sacl))
        .route("/api/tracebox/live/alerting", get(tracebox_alerting_get))
        .route("/api/tracebox/live/alerting/config", post(tracebox_alerting_update))
        .route("/api/tracebox/live/alerting/test", post(tracebox_alerting_test))
        // ===== Frontier v3/v5 Endpoints (In-RAM YARA-X, VirtualQueryEx, Provenance, Sigma, ASEP) =====
        .route("/api/tracebox/v3/memory/overview", get(tracebox_v3_memory_overview))
        .route("/api/tracebox/v3/memory/scan/:pid", post(tracebox_v3_memory_scan_pid))
        .route("/api/tracebox/v3/yarax/status", get(tracebox_v3_yarax_status))
        .route("/api/tracebox/v3/yarax/scan", post(tracebox_v3_yarax_scan))
        .route("/api/tracebox/v3/provenance/graph", get(tracebox_v3_provenance_graph))
        .route("/api/tracebox/v3/sigma/status", get(tracebox_v3_sigma_status))
        .route("/api/tracebox/v3/sigma/rules", post(tracebox_v3_sigma_add))
        .route("/api/tracebox/v3/sigma/rules/:rule_id/toggle", post(tracebox_v3_sigma_toggle))
        .route("/api/tracebox/v3/persistence", get(tracebox_v3_persistence_get))
        .route("/api/tracebox/v3/persistence/scan", post(tracebox_v3_persistence_scan))
        .route("/api/tracebox/v3/persistence/baseline", post(tracebox_v3_persistence_baseline))
        // ===== v1.0 Endpoints (Credential-Vault Guard, Smart Allowlist, Win11 Toasts, Wire DPI/JA4) =====
        .route("/api/tracebox/v6/credential-guard", get(tracebox_v6_credential_guard_get))
        .route("/api/tracebox/v6/credential-guard/config", post(tracebox_v6_credential_guard_config))
        .route("/api/tracebox/v6/allowlist", get(tracebox_v6_allowlist_get))
        .route("/api/tracebox/v6/allowlist/add", post(tracebox_v6_allowlist_add))
        .route("/api/tracebox/v6/allowlist/remove", post(tracebox_v6_allowlist_remove))
        .route("/api/tracebox/v6/toast/config", post(tracebox_v6_toast_config))
        .route("/api/tracebox/v6/toast/test", post(tracebox_v6_toast_test))
        .route("/api/tracebox/v6/wire-dpi", get(tracebox_v6_wire_dpi))
        // ===== v2.0 Wave 1 Endpoints (Native WFP, Unified ETW, Process Integrity, Profile 99) =====
        .route("/api/tracebox/v2/wfp/status", get(tracebox_v2_wfp_status))
        .route("/api/tracebox/v2/etw/status", get(tracebox_v2_etw_status))
        .route("/api/tracebox/v2/integrity/processes", get(tracebox_v2_integrity_processes))
        .route("/api/tracebox/v2/deception/profile99/arm", post(tracebox_v2_profile99_arm))
        .route("/api/tracebox/v2/deception/profile99/status", get(tracebox_v2_profile99_status))
        // ===== v2.0 Wave 2 Endpoints (Wire v2, Anti-Evasion Memory v2, BYOVD/WDAC, Surveillance) =====
        .route("/api/tracebox/v2/wire/status", get(tracebox_v2_wire_status))
        .route("/api/tracebox/v2/memory/anti-evasion", get(tracebox_v2_memory_anti_evasion))
        .route("/api/tracebox/v2/byovd", get(tracebox_v2_byovd_get))
        .route("/api/tracebox/v2/byovd/enforce-wdac", post(tracebox_v2_byovd_enforce_wdac))
        .route("/api/tracebox/v2/surveillance", get(tracebox_v2_surveillance_get))
        // ===== v2.0 Wave 3 Endpoints (Inline ML, Local LLM & SIGMERGE, Split-Proxy & PAC) =====
        .route("/api/tracebox/v2/ai/status", get(tracebox_v2_ai_status))
        .route("/api/tracebox/v2/ai/backtest", post(tracebox_v2_ai_backtest))
        .route(
            "/api/mullvad/split-proxy",
            get(mullvad_split_proxy_get).post(mullvad_split_proxy_post),
        )
        .route("/api/mullvad/split-proxy/pac", get(mullvad_split_proxy_pac))
        .route("/proxy.pac", get(mullvad_split_proxy_pac))
        // ===== v2.0 Wave 4 Endpoints (Sensor Backend, Atomic Bench, Forensic ZIP, EDR Telemetry) =====
        .route("/api/tracebox/v2/sensor/status", get(tracebox_v2_sensor_status))
        .route("/api/tracebox/v2/bench/atomic", post(tracebox_v2_bench_atomic))
        .route("/api/tracebox/v2/forensics/export", post(tracebox_v2_forensics_export))
        .route("/api/tracebox/v2/edr-telemetry", get(tracebox_v2_edr_telemetry))
        // ===== v2.0 GPU Compute Offload & Low-CPU Efficiency Endpoints =====
        .route("/api/tracebox/v2/gpu/status", get(tracebox_v2_gpu_status))
        .route("/api/tracebox/v2/gpu/toggle", post(tracebox_v2_gpu_toggle))
        .route("/api/tracebox/v2/gpu/benchmark", post(tracebox_v2_gpu_benchmark))
        // ===== Native In-Process WebSocket Live Stream =====
        .route("/ws/live", get(ws_live_handler))
        // ===== Embedded React UI Static Server + SPA Fallback =====
        .fallback(serve_embedded_ui)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

#[allow(dead_code)]
pub async fn run_server(
    state: Arc<AppState>,
    ready_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    run_server_on(state, resolve_bind_addr(None), ready_tx).await;
}

enum ReadySink {
    Unit(tokio::sync::oneshot::Sender<Result<(), String>>),
    Addr(tokio::sync::oneshot::Sender<Result<String, String>>),
}

impl ReadySink {
    fn send_ok(self, addr: String) {
        match self {
            ReadySink::Unit(tx) => {
                let _ = tx.send(Ok(()));
            }
            ReadySink::Addr(tx) => {
                let _ = tx.send(Ok(addr));
            }
        }
    }

    fn send_err(self, err: String) {
        match self {
            ReadySink::Unit(tx) => {
                let _ = tx.send(Err(err));
            }
            ReadySink::Addr(tx) => {
                let _ = tx.send(Err(err));
            }
        }
    }
}

pub async fn run_server_on(
    state: Arc<AppState>,
    bind_addr: String,
    ready_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    run_server_inner(state, bind_addr, ReadySink::Unit(ready_tx)).await;
}

pub async fn run_server_on_with_addr(
    state: Arc<AppState>,
    bind_addr: String,
    ready_tx: tokio::sync::oneshot::Sender<Result<String, String>>,
) {
    run_server_inner(state, bind_addr, ReadySink::Addr(ready_tx)).await;
}

async fn run_server_inner(state: Arc<AppState>, bind_addr: String, ready_tx: ReadySink) {
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(l) => {
            let actual = l
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| bind_addr.clone());
            info!("tracebox v2.0 100% Pure Rust server listening on http://{actual}");
            ready_tx.send_ok(actual);
            l
        }
        Err(e) => {
            let msg = format!("Failed to bind {bind_addr}: {e}");
            warn!("{msg}");
            ready_tx.send_err(msg);
            return;
        }
    };

    let router = build_router(state);
    if let Err(e) = axum::serve(listener, router).await {
        warn!("Axum server terminated with error: {e}");
    }
}

// ============================================================================
// Mullvad Handlers
// ============================================================================

async fn mullvad_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.mullvad.get_status().await)
}

async fn mullvad_relays(
    State(state): State<Arc<AppState>>,
    Query(q): Query<RelayQuery>,
) -> Response {
    match state.mullvad.get_relays(q.refresh).await {
        Ok(list) => Json(list).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e, "total_countries": 0, "total_relays": 0, "countries": [] })),
        )
            .into_response(),
    }
}

async fn mullvad_connect(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.mullvad.connect("ui").await)
}

async fn mullvad_disconnect(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.mullvad.disconnect("ui").await)
}

async fn mullvad_reconnect(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.mullvad.reconnect("ui").await)
}

async fn mullvad_rotate_key(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.mullvad.rotate_key("ui").await)
}

async fn mullvad_location(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LocationRequest>,
) -> impl IntoResponse {
    Json(state.mullvad.set_location(&req, "ui").await)
}

async fn mullvad_settings(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SettingsUpdateRequest>,
) -> impl IntoResponse {
    Json(state.mullvad.apply_settings(&req, "ui").await)
}

async fn mullvad_dns(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DnsUpdateRequest>,
) -> impl IntoResponse {
    Json(state.mullvad.set_dns(&req, "ui").await)
}

async fn mullvad_split_tunnel(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SplitTunnelRequest>,
) -> impl IntoResponse {
    Json(state.mullvad.set_split_tunnel(&req, "ui").await)
}

async fn mullvad_threat_defense(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ThreatDefenseUpdateRequest>,
) -> impl IntoResponse {
    Json(state.mullvad.update_threat_defense(&req, "ui").await)
}

// ============================================================================
// Desktop, Hidden-Icons Tray & Autostart Handlers
// ============================================================================

async fn desktop_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.desktop_status())
}

async fn desktop_autostart(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AutostartRequest>,
) -> Response {
    if let Err(e) = autostart::set_enabled(req.enabled) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
    }
    Json(state.desktop_status()).into_response()
}

async fn desktop_show(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (state.ui_dispatch)(UiCommand::ShowWindow);
    Json(json!({ "ok": true }))
}

async fn desktop_hide(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (state.ui_dispatch)(UiCommand::HideWindow);
    Json(json!({ "ok": true }))
}

async fn desktop_refresh_engine(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // In pure-Rust v2.0, the engine runs in-process: run an instant telemetry, integrity & memory/YARA-X sweep!
    let eng = Arc::clone(&state.engine);
    let _ = tokio::task::spawn_blocking(move || {
        eng.run_sensor_sample_sync(true);
        eng.refresh_process_integrity_cache(10);
        eng.run_memory_and_ram_yara_sweep_sync(24, true);
    })
    .await;
    Json(state.desktop_status())
}

// ============================================================================
// 100% Pure-Rust In-Process tracebox Handlers
// ============================================================================

async fn tracebox_overview(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.build_overview())
}

async fn tracebox_topology(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.build_topology())
}

async fn tracebox_processes(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ProcessesQuery>,
) -> impl IntoResponse {
    if let Some(min_r) = q.min_risk {
        if !min_r.is_finite() || min_r < 0.0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "Invalid non-negative finite 'min_risk' parameter" })),
            )
                .into_response();
        }
    }
    let mut procs = state.engine.get_enriched_processes();
    if q.networked_only.unwrap_or(false) {
        procs.retain(|p| p.socket_count > 0 || p.external_socket_count > 0);
    }
    if q.unsigned_only.unwrap_or(false) {
        procs.retain(|p| p.signature_status.eq_ignore_ascii_case("UNSIGNED"));
    }
    if let Some(min_r) = q.min_risk {
        procs.retain(|p| p.risk_score >= min_r);
    }
    if let Some(ref s) = q.search {
        let needle = s.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            procs.retain(|p| {
                p.name.to_ascii_lowercase().contains(&needle)
                    || p.cmdline.to_ascii_lowercase().contains(&needle)
                    || p.exe.to_ascii_lowercase().contains(&needle)
                    || p.signer.to_ascii_lowercase().contains(&needle)
                    || p.sha256.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            });
        }
    }
    procs.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.external_socket_count.cmp(&a.external_socket_count))
            .then_with(|| {
                b.read_mbps
                    .partial_cmp(&a.read_mbps)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    let total = procs.len();
    if let Some(lim) = q.limit {
        procs.truncate(lim.clamp(1, 500));
    }
    Json(json!({ "processes": procs, "total": total })).into_response()
}

async fn tracebox_process_suspend(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    MaybeJson(body): MaybeJson<ProcessControlBody>,
) -> Response {
    let reason = body
        .reason
        .unwrap_or_else(|| "Operator manual suspend".into());
    match state.engine.handle_process_control(pid, "suspend", &reason) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_process_resume(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    MaybeJson(body): MaybeJson<ProcessControlBody>,
) -> Response {
    let reason = body
        .reason
        .unwrap_or_else(|| "Operator manual resume".into());
    match state.engine.handle_process_control(pid, "resume", &reason) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_process_kill(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    MaybeJson(body): MaybeJson<ProcessControlBody>,
) -> Response {
    let reason = body
        .reason
        .unwrap_or_else(|| "Operator manual kill".into());
    match state.engine.handle_process_control(pid, "kill", &reason) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_probe_canary(State(state): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || eng.trigger_canary_probe()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e.to_string() }))).into_response(),
    }
}

async fn tracebox_probe_exec(State(state): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || eng.trigger_unauthorized_exec_probe()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e.to_string() }))).into_response(),
    }
}

async fn tracebox_network(
    State(state): State<Arc<AppState>>,
    Query(q): Query<NetworkQuery>,
) -> impl IntoResponse {
    let lim = q.limit.unwrap_or(250).clamp(20, 1000);
    let eng = Arc::clone(&state.engine);
    let net = tokio::task::spawn_blocking(move || eng.build_network(lim))
        .await
        .unwrap_or_default();
    Json(net)
}

async fn tracebox_firewall_rule(
    State(state): State<Arc<AppState>>,
    Json(body): Json<FirewallRuleBody>,
) -> Response {
    let ip_opt = (!body.ip.trim().is_empty()).then_some(body.ip.as_str());
    match state.engine.handle_firewall_v2(
        ip_opt,
        body.remote_port,
        body.protocol.as_deref(),
        body.app_path.as_deref(),
        &body.action,
    ) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_deception(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.canary.get_status())
}

async fn tracebox_add_watch_dir(
    State(state): State<Arc<AppState>>,
    Json(body): Json<WatchDirBody>,
) -> Response {
    match state.engine.canary.add_watch_dir(Path::new(&body.path)) {
        Ok(()) => {
            let audit = state.engine.store.append_audit(
                "watch_dir_added",
                "operator",
                &body.path,
                &format!("Added Canary/ReadDirectoryChangesW watch directory: {}", body.path),
                json!({ "path": body.path }),
            );
            Json(json!({
                "status": "added",
                "path": body.path,
                "audit_hash": audit.entry_hash,
                "deception": state.engine.canary.get_status(),
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_eventlogs(
    Query(q): Query<EventLogsQuery>,
) -> impl IntoResponse {
    let src = q.source.unwrap_or_else(|| "all".into());
    let lim = q.limit.unwrap_or(80).clamp(1, 250);
    let events = tokio::task::spawn_blocking(move || {
        crate::engine::sysmon::collect_windows_event_logs(&src, lim)
    })
    .await
    .unwrap_or_default();
    let count = events.len();
    Json(json!({ "events": events, "count": count }))
}

async fn tracebox_detections(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DetectionsQuery>,
) -> impl IntoResponse {
    let lim = q.limit.unwrap_or(100).clamp(1, 500);
    let dets = state
        .engine
        .store
        .list_detections(lim, q.category.as_deref(), q.severity.as_deref());
    let count = dets.len();
    Json(json!({ "detections": dets, "count": count }))
}

async fn tracebox_investigate(
    State(state): State<Arc<AppState>>,
    Json(body): Json<InvestigateBody>,
) -> impl IntoResponse {
    state.engine.ensure_telemetry_seeded_for_backtest();
    let dossier = generate_forensic_dossier_with_ml(
        &state.engine.http_client,
        &body.subject_type,
        &body.subject_id,
        &body.context,
        Some(&state.engine.ml_classifier),
    )
    .await;
    let safe_subject_type = sanitize_r5_text(&body.subject_type);
    let safe_mode = sanitize_r5_text(&dossier.mode);
    state.engine.store.append_audit(
        "ai_investigate",
        "ai_soc_rust",
        &dossier.subject_id,
        &format!(
            "Generated {} forensic dossier for {}:{}",
            safe_mode, safe_subject_type, dossier.subject_id
        ),
        json!({ "mode": safe_mode, "oaic_notifiable": dossier.oaic_ndb_assessment.likely_notifiable }),
    );
    Json(dossier)
}

async fn tracebox_policies(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let policies = state.engine.store.list_policies();
    Json(json!({ "policies": policies }))
}

async fn tracebox_compile_policy(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CompilePolicyBody>,
) -> Response {
    if body.prompt.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "detail": "Prompt cannot be empty" })))
            .into_response();
    }
    let compiled = compile_natural_policy(&body.prompt);
    if let Err(e) = state.engine.store.upsert_policy(&compiled.policy) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e }))).into_response();
    }
    state.engine.store.append_audit(
        "policy_compiled",
        "operator",
        &compiled.policy.policy_id,
        &format!("Compiled & armed live policy '{}'", compiled.policy.name),
        json!({ "prompt": body.prompt, "action": compiled.policy.action }),
    );
    state.engine.broadcast(
        "policy_updated",
        serde_json::to_value(&compiled.policy).unwrap_or_default(),
    );
    Json(compiled).into_response()
}

async fn tracebox_toggle_policy(
    State(state): State<Arc<AppState>>,
    AxumPath(policy_id): AxumPath<String>,
) -> Response {
    match state.engine.store.toggle_policy(&policy_id) {
        Ok(pol) => {
            state.engine.store.append_audit(
                "policy_toggled",
                "operator",
                &policy_id,
                &format!("Toggled policy '{}' -> enabled={}", pol.name, pol.enabled),
                json!({ "enabled": pol.enabled }),
            );
            state.engine.broadcast(
                "policy_updated",
                serde_json::to_value(&pol).unwrap_or_default(),
            );
            Json(json!({ "policy": pol })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_audit_verify(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.store.verify_audit_chain())
}

async fn tracebox_audit_entries(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LimitQuery>,
) -> impl IntoResponse {
    let mut entries = state
        .engine
        .store
        .list_audit_entries(q.limit.unwrap_or(25).clamp(1, 200));
    for entry in &mut entries {
        entry.event_type = sanitize_r5_text(&entry.event_type);
        entry.actor = sanitize_r5_text(&entry.actor);
        entry.subject_id = sanitize_r5_text(&entry.subject_id);
        entry.summary = sanitize_r5_text(&entry.summary);
        entry.payload = sanitize_r5_value(&entry.payload);
    }
    Json(json!({ "entries": entries }))
}

async fn tracebox_sysmon(
    State(state): State<Arc<AppState>>,
    Query(q): Query<SysmonQuery>,
) -> impl IntoResponse {
    let eid = q
        .event_id
        .as_deref()
        .filter(|s| !s.eq_ignore_ascii_case("all") && !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok());
    let lim = q.limit.unwrap_or(80).clamp(1, 250);
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.get_sysmon(eid, lim))
        .await
        .unwrap_or_default();
    Json(res)
}

async fn tracebox_security_sacl(
    State(state): State<Arc<AppState>>,
    Query(q): Query<SaclQuery>,
) -> impl IntoResponse {
    let lim = q.limit.unwrap_or(60).clamp(1, 250);
    let exclude_self = q.exclude_self_pid.unwrap_or(true);
    Json(state.engine.get_security_sacl(lim, exclude_self))
}

async fn tracebox_alerting_get(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.alerting.get_config())
}

async fn tracebox_alerting_update(
    State(state): State<Arc<AppState>>,
    Json(upd): Json<AlertingConfigUpdate>,
) -> Response {
    match state.engine.alerting.update_config(upd) {
        Ok(mut cfg) => {
            let audit = state.engine.store.append_audit(
                "alerting_config_updated",
                "operator",
                &cfg.provider,
                &format!("Updated off-host alerting config (enabled={})", cfg.enabled),
                json!({ "provider": cfg.provider, "enabled": cfg.enabled, "deadman": cfg.deadman_enabled }),
            );
            cfg.audit_hash = Some(audit.entry_hash);
            Json(cfg).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_alerting_test(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut res = state.engine.alerting.send_test().await;
    let audit = state.engine.store.append_audit(
        "alerting_test",
        "operator",
        res.channel.as_deref().unwrap_or("webhook"),
        &format!("Off-host alert test result: {}", res.status),
        serde_json::to_value(&res).unwrap_or_default(),
    );
    res.audit_hash = Some(audit.entry_hash);
    Json(res)
}

// ============================================================================
// Frontier v3/v5 Handlers (In-RAM YARA-X, VirtualQueryEx, Provenance, Sigma, ASEP)
// ============================================================================

async fn tracebox_v3_memory_overview(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.get_memory_overview())
}

async fn tracebox_v3_memory_scan_pid(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
) -> impl IntoResponse {
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.scan_pid_memory(pid))
        .await
        .unwrap_or_default();
    Json(res)
}

async fn tracebox_v3_yarax_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.yarax.status())
}

async fn tracebox_v3_yarax_scan(
    State(state): State<Arc<AppState>>,
    Json(body): Json<YaraXScanBody>,
) -> impl IntoResponse {
    let target_str = match body.target {
        Value::String(s) => s,
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    };
    let ttype = body.target_type;
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.run_yarax_scan_target(&ttype, &target_str))
        .await
        .unwrap_or_default();
    Json(res)
}

async fn tracebox_v3_provenance_graph(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let mut lim = 8usize;
    if let Some(raw_lim) = params.get("limit_chains") {
        match raw_lim.trim().parse::<usize>() {
            Ok(v) => lim = v.clamp(1, 32),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'limit_chains' parameter" })),
                )
                    .into_response();
            }
        }
    }
    let story_id = params.get("story_id").map(String::as_str);
    let node_id = params.get("node_id").map(String::as_str);
    Json(state.engine.provenance.get_graph_filtered(lim, story_id, node_id)).into_response()
}

fn sanitize_json_value_r5(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = crate::engine::sigmerge::sanitize_r5_text(s);
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                sanitize_json_value_r5(item);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                sanitize_json_value_r5(v);
            }
        }
        _ => {}
    }
}

async fn tracebox_v3_sigma_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mut st = state.engine.sigma.status();
    for hit in &mut st.recent_hits {
        hit.summary = crate::engine::sigmerge::sanitize_r5_text(&hit.summary);
        if let Some(p) = &mut hit.process_name {
            *p = crate::engine::sigmerge::sanitize_r5_text(p);
        }
        if let Some(eid) = &mut hit.event_id {
            *eid = crate::engine::sigmerge::sanitize_r5_text(eid);
        }
        sanitize_json_value_r5(&mut hit.details);
    }
    Json(st)
}

async fn tracebox_v3_sigma_add(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddSigmaRuleBody>,
) -> Response {
    match state.engine.sigma.add_rule_yaml(&body.yaml_content) {
        Ok(rule) => {
            let audit = state.engine.store.append_audit(
                "sigma_rule_added",
                "operator",
                &rule.id,
                &format!("Hot-compiled live Community Sigma rule '{}'", rule.title),
                serde_json::to_value(&rule).unwrap_or_default(),
            );
            Json(json!({ "status": "added", "rule": rule, "audit_hash": audit.entry_hash }))
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_v3_sigma_toggle(
    State(state): State<Arc<AppState>>,
    AxumPath(rule_id): AxumPath<String>,
) -> Response {
    match state.engine.sigma.toggle_rule(&rule_id) {
        Ok(rule) => {
            state.engine.store.append_audit(
                "sigma_rule_toggled",
                "operator",
                &rule.id,
                &format!("Toggled Sigma rule '{}' -> enabled={}", rule.title, rule.enabled),
                json!({ "enabled": rule.enabled }),
            );
            Json(json!({ "rule": rule })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_v3_persistence_get(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.get_persistence())
        .await
        .unwrap_or_default();
    Json(res)
}

async fn tracebox_v3_persistence_scan(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.run_persistence_scan_sync(true, true))
        .await
        .unwrap_or_default();
    Json(res)
}

async fn tracebox_v3_persistence_baseline(State(state): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || eng.lock_persistence_baseline()).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "detail": e.to_string() }))).into_response(),
    }
}

// ============================================================================
// v1.0 Handlers (Credential-Vault Guard, Allowlist, Toasts, Wire DPI)
// ============================================================================

async fn tracebox_v6_credential_guard_get(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.engine.sync_hardening_sacl_status();
    Json(state.engine.credential_guard.get_status())
}

async fn tracebox_v6_credential_guard_config(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CredentialVaultConfigUpdate>,
) -> impl IntoResponse {
    let updated = state.engine.credential_guard.update_config(body);
    state.engine.store.append_audit(
        "credential_guard_config",
        "operator",
        "credential_vault_guard",
        &format!(
            "Updated Credential-Vault Guard policy (enabled={}, auto_suspend={})",
            updated.enabled, updated.auto_suspend_unauthorized
        ),
        json!({
            "enabled": updated.enabled,
            "auto_suspend_unauthorized": updated.auto_suspend_unauthorized,
        }),
    );
    Json(updated)
}

async fn tracebox_v6_allowlist_get(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.allowlist.get_config())
}

async fn tracebox_v6_allowlist_add(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AllowlistMutationRequest>,
) -> Response {
    match state
        .engine
        .allowlist
        .add_entry(&body.kind, &body.value, &body.note)
    {
        Ok(_) => {
            let allow_ref = Arc::clone(&state.engine.allowlist);
            let cleared = state
                .engine
                .store
                .suppress_matching_detections(|det| allow_ref.is_detection_suppressed(det));
            let cfg = state.engine.allowlist.get_config();
            state.engine.store.append_audit(
                "allowlist_add",
                "operator",
                &format!("{}:{}", body.kind, body.value),
                &format!(
                    "Added {} '{}' to Smart Allowlist (cleared {} matching open detections)",
                    body.kind, body.value, cleared
                ),
                json!({ "kind": body.kind, "value": body.value, "note": body.note, "cleared": cleared }),
            );
            Json(cfg).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_v6_allowlist_remove(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AllowlistMutationRequest>,
) -> Response {
    match state
        .engine
        .allowlist
        .remove_entry(&body.kind, &body.value)
    {
        Ok(cfg) => {
            state.engine.store.append_audit(
                "allowlist_remove",
                "operator",
                &format!("{}:{}", body.kind, body.value),
                &format!("Removed {} '{}' from Smart Allowlist", body.kind, body.value),
                json!({ "kind": body.kind, "value": body.value }),
            );
            Json(cfg).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_v6_toast_config(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ToastConfigBody>,
) -> impl IntoResponse {
    let enabled = state.engine.allowlist.set_toast_enabled(body.enabled);
    state.engine.store.append_audit(
        "toast_config",
        "operator",
        "windows_toast",
        &format!("Set Windows 11 native toast notifications enabled={enabled}"),
        json!({ "enabled": enabled }),
    );
    Json(json!({ "enabled": enabled }))
}

async fn tracebox_v6_toast_test(State(state): State<Arc<AppState>>) -> Response {
    let toast = Arc::clone(&state.engine.toast);
    match tokio::task::spawn_blocking(move || toast.send_test()).await {
        Ok(Ok(())) => Json(json!({
            "ok": true,
            "message": "Windows 11 native toast notification dispatched."
        }))
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "message": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "message": e.to_string() })),
        )
            .into_response(),
    }
}

async fn tracebox_v6_wire_dpi(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.get_wire_dpi_snapshot())
}

// ============================================================================
// v2.0 Wave 1 Handlers (Native WFP, Unified ETW, Process Integrity, Profile 99)
// ============================================================================

async fn tracebox_v2_wfp_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.wfp.status())
}

async fn tracebox_v2_etw_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.etw.status())
}

async fn tracebox_v2_integrity_processes(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let eng = Arc::clone(&state.engine);
    let verdicts = tokio::task::spawn_blocking(move || eng.get_sanitized_process_integrity_verdicts())
        .await
        .unwrap_or_default();
    Json(verdicts)
}

async fn tracebox_v2_profile99_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.credential_guard.profile99_status())
}

async fn tracebox_v2_profile99_arm(
    State(state): State<Arc<AppState>>,
    MaybeJson(req): MaybeJson<Profile99ArmBody>,
) -> Response {
    let browser = req.browser.as_deref().unwrap_or("chrome");
    match state.engine.arm_profile99(browser, req.custom_dir.as_deref()) {
        Ok(st) => Json(st).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_v2_wire_status(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let mut limit = 100usize;
    if let Some(raw_lim) = params.get("limit") {
        match raw_lim.trim().parse::<usize>() {
            Ok(v) => limit = v.clamp(1, 200),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'limit' query parameter" })),
                )
                    .into_response();
            }
        }
    }
    let pqc_only = match params.get("pqc_only") {
        Some(raw_pqc) => match raw_pqc.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid boolean 'pqc_only' query parameter" })),
                )
                    .into_response();
            }
        },
        None => false,
    };
    let mut min_rtt_ratio: Option<f64> = None;
    if let Some(raw_rtt) = params.get("min_rtt_ratio") {
        match raw_rtt.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => min_rtt_ratio = Some(v),
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid non-negative finite 'min_rtt_ratio' parameter" })),
                )
                    .into_response();
            }
        }
    }

    let mut status = state.engine.get_wire_status_v2();
    if pqc_only {
        status.alerts.retain(|a| a.pqc);
    }
    if let Some(cat) = params.get("category").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        status
            .alerts
            .retain(|a| a.category.eq_ignore_ascii_case(cat));
    }
    if let Some(ja4_f) = params.get("ja4").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        status
            .alerts
            .retain(|a| a.ja4.as_deref().is_some_and(|j| j.contains(ja4_f)));
    }
    if let Some(min_r) = min_rtt_ratio {
        status.rtt_samples.retain(|s| s.rtt_ratio >= min_r);
        status
            .alerts
            .retain(|a| a.rtt_ratio.is_some_and(|r| r >= min_r));
    }
    status.alerts.truncate(limit);
    status.rtt_samples.truncate(limit);
    Json(status).into_response()
}

async fn tracebox_v2_memory_anti_evasion(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let limit = match params.get("limit") {
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => Some(v.clamp(1, 200)),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'limit' parameter" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let pid_filter = match params.get("pid") {
        Some(raw) => match raw.trim().parse::<u32>() {
            Ok(v) => Some(v),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid pid parameter" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    Json(state.engine.get_anti_evasion_overview(limit, pid_filter)).into_response()
}

async fn tracebox_v2_byovd_get(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let limit = match params.get("limit") {
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => Some(v.clamp(1, 500)),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'limit' parameter" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let sha256 = params.get("sha256").map(String::as_str);
    let driver = params.get("driver").map(String::as_str);
    Json(state.engine.get_byovd_status(limit, sha256, driver)).into_response()
}

async fn tracebox_v2_byovd_enforce_wdac(
    body: Result<Json<EnforceWdacRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(v) => v,
        Err(rej) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "status": "invalid_json",
                    "enforced": false,
                    "detail": rej.body_text(),
                })),
            )
                .into_response();
        }
    };
    let (code, resp) = crate::engine::byovd::handle_enforce_wdac(&req);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
    (status, Json(resp)).into_response()
}

async fn tracebox_v2_surveillance_get(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let limit = match params.get("limit") {
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => Some(v.clamp(1, 64)),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'limit' parameter" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let window_secs = match params.get("window") {
        Some(raw_win) => match raw_win.trim().parse::<i64>() {
            Ok(w) if w < 0 => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Negative 'window' parameter rejected" })),
                )
                    .into_response();
            }
            Ok(w) => Some(w as u64),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": "Invalid numeric 'window' parameter" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    let kind = params.get("kind").map(String::as_str);
    Json(state.engine.get_surveillance_status(limit, kind, window_secs)).into_response()
}

// ============================================================================
// v2.0 Wave 3 Handlers (Inline ML, Local LLM & SIGMERGE, Split-Proxy & PAC)
// ============================================================================

async fn tracebox_v2_ai_status(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let probe = params
        .get("probe")
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false);
    if probe {
        Json(state.engine.probe_and_get_ai_status().await)
    } else {
        Json(state.engine.get_ai_status())
    }
}

async fn tracebox_v2_ai_backtest(
    State(state): State<Arc<AppState>>,
    body: Result<Json<BacktestRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(v) => v,
        Err(rej) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "status": "invalid_json",
                    "armed": false,
                    "detail": rej.body_text(),
                })),
            )
                .into_response();
        }
    };
    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || eng.run_sigmerge_backtest(&req)).await {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err((code, msg))) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
            (status, Json(json!({ "armed": false, "detail": msg }))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "armed": false, "detail": e.to_string() })),
        )
            .into_response(),
    }
}

async fn mullvad_split_proxy_get(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.split_proxy.status())
}

async fn mullvad_split_proxy_post(
    State(state): State<Arc<AppState>>,
    body: Result<Json<SplitProxyUpdateRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(v) => v,
        Err(rej) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "status": "invalid_json",
                    "detail": rej.body_text(),
                })),
            )
                .into_response();
        }
    };

    if let Err(e) = state.engine.split_proxy.apply_update(&req).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response();
    }

    if req.exclude_mullvad_app == Some(true) {
        if let Ok(exe) = std::env::current_exe() {
            let exe_s = exe.to_string_lossy().to_string();
            match state.mullvad.exclude_app_explicit(&exe_s).await {
                Ok(_) => state
                    .engine
                    .split_proxy
                    .set_mullvad_exclusion_result(true, "excluded".to_string()),
                Err(err) => state
                    .engine
                    .split_proxy
                    .set_mullvad_exclusion_result(false, format!("exclusion_failed: {err}")),
            }
        }
    }

    let st = state.engine.split_proxy.status();
    state.engine.store.append_audit(
        "split_proxy_config",
        "operator",
        "split_proxy",
        &format!(
            "Updated Split-Proxy (enabled={}, domains={})",
            st.enabled,
            st.domains.len()
        ),
        json!({
            "enabled": st.enabled,
            "socks5_port": st.socks5_port,
            "http_port": st.http_port,
            "domains": st.domains,
        }),
    );

    Json(st).into_response()
}

async fn mullvad_split_proxy_pac(State(state): State<Arc<AppState>>) -> Response {
    let js = state.engine.split_proxy.generate_pac_js();
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "application/x-ns-proxy-autoconfig; charset=utf-8",
        )
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(js))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// ============================================================================
// v2.0 Wave 4 Handlers (F19 Sensor Backend, F20 Bench, F21 Forensics, F23 Matrix)
// ============================================================================

async fn tracebox_v2_sensor_status(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if let Some(raw_lim) = params.get("limit") {
        if raw_lim.trim().parse::<usize>().is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": "Invalid numeric 'limit' parameter" })),
            )
                .into_response();
        }
    }
    Json(state.engine.get_sensor_status()).into_response()
}

async fn tracebox_v2_bench_atomic(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let req: AtomicBenchRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        AtomicBenchRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "status": "invalid_json", "detail": e.to_string() })),
                )
                    .into_response();
            }
        }
    };

    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || eng.run_atomic_bench(Some(&req))).await {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err((code, msg))) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
            (status, Json(json!({ "status": "rejected", "detail": msg }))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": e.to_string() })),
        )
            .into_response(),
    }
}

async fn tracebox_v2_forensics_export(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> Response {
    let body_val: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "status": "invalid_json", "detail": e.to_string() })),
                )
                    .into_response();
            }
        }
    };

    let fmt = params
        .get("format")
        .map(String::as_str)
        .or_else(|| body_val.get("format").and_then(Value::as_str))
        .unwrap_or("zip")
        .trim()
        .to_ascii_lowercase();

    if !matches!(fmt.as_str(), "zip" | "meta") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": format!("Unsupported export format '{fmt}'; expected 'zip' or 'meta'") })),
        )
            .into_response();
    }

    let eng = Arc::clone(&state.engine);
    match tokio::task::spawn_blocking(move || {
        crate::engine::forensic_export::build_forensic_zip_bundle(&eng)
    })
    .await
    {
        Ok(Ok((zip_bytes, meta))) => {
            if fmt == "meta" {
                Json(meta).into_response()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/zip")
                    .header(
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"tracebox_forensic_bundle.zip\"",
                    )
                    .body(Body::from(zip_bytes))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": e.to_string() })),
        )
            .into_response(),
    }
}

async fn tracebox_v2_edr_telemetry(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if let Some(fmt) = params.get("format") {
        let f = fmt.trim().to_ascii_lowercase();
        if !matches!(f.as_str(), "json" | "markdown") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": format!("Unsupported telemetry format '{f}'") })),
            )
                .into_response();
        }
    }
    let eng = Arc::clone(&state.engine);
    let scorecard = tokio::task::spawn_blocking(move || eng.get_edr_telemetry())
        .await
        .unwrap_or_default();
    if params
        .get("format")
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("markdown"))
    {
        let md = crate::engine::edr_telemetry::format_telemetry_markdown(&scorecard);
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
            .body(Body::from(md))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Json(scorecard).into_response()
}

async fn tracebox_v2_gpu_status(State(state): State<Arc<AppState>>) -> Response {
    let eng = Arc::clone(&state.engine);
    let st = tokio::task::spawn_blocking(move || eng.get_gpu_compute_status())
        .await
        .unwrap_or_default();
    Json(st).into_response()
}

#[derive(Debug, Deserialize)]
struct GpuToggleBody {
    enabled: bool,
}

async fn tracebox_v2_gpu_toggle(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let parsed: GpuToggleBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": format!("Invalid JSON body: {err}") })),
            )
                .into_response();
        }
    };
    let eng = Arc::clone(&state.engine);
    let st = tokio::task::spawn_blocking(move || eng.set_gpu_compute_enabled(parsed.enabled))
        .await
        .unwrap_or_default();
    Json(st).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct GpuBenchmarkBody {
    size_mb: Option<usize>,
}

async fn tracebox_v2_gpu_benchmark(
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let parsed: GpuBenchmarkBody = if body.iter().all(|b| b.is_ascii_whitespace()) {
        GpuBenchmarkBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "detail": format!("Invalid JSON body: {err}") })),
                )
                    .into_response();
            }
        }
    };
    let size_mb = parsed.size_mb.unwrap_or(8).clamp(1, 32);
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.run_gpu_benchmark(size_mb))
        .await
        .unwrap_or_default();
    Json(res).into_response()
}

// ============================================================================
// Native In-Process WebSocket Broadcaster (`/ws/live`)
// ============================================================================

async fn ws_live_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_client(socket, state))
}

async fn handle_ws_client(socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.engine.ws_tx.subscribe();
    let (mut sink, mut stream) = socket.split();

    let send_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(env) => {
                    if let Ok(txt) = serde_json::to_string(&env) {
                        if sink.send(AxumWsMessage::Text(txt)).await.is_err() {
                            break;
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    while let Some(Ok(msg)) = stream.next().await {
        if matches!(msg, AxumWsMessage::Close(_)) {
            break;
        }
    }

    send_task.abort();
}

// ============================================================================
// Embedded React UI Server (`rust-embed` from `../dashboard/dist/`)
// ============================================================================

async fn serve_embedded_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let requested = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if requested == "api"
        || requested.starts_with("api/")
        || requested == "ws"
        || requested.starts_with("ws/")
        || requested.contains("..")
        || requested.contains('\\')
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Not found: /{requested}") })),
        )
            .into_response();
    }

    if let Some(asset) = DashboardAssets::get(requested) {
        return asset_response(requested, asset.data.into_owned());
    }

    if !requested.contains('.') {
        if let Some(index) = DashboardAssets::get("index.html") {
            return asset_response("index.html", index.data.into_owned());
        }
    }

    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": format!("Embedded asset not found: {requested}") })),
    )
        .into_response()
}

fn asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_ctrl = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, cache_ctrl)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dashboard_index_html_is_present() {
        let index = DashboardAssets::get("index.html")
            .expect("dashboard/dist/index.html must be embedded via rust-embed");
        let html = String::from_utf8_lossy(&index.data);
        assert!(html.contains("<div id=\"root\">"));
    }

    #[tokio::test]
    async fn server_serves_embedded_ui_desktop_mullvad_and_pure_rust_tracebox_endpoints() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_srv_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::create_dir_all(&root);
        let http = reqwest::Client::new();
        let engine = TraceboxEngine::new(root.clone(), http).expect("engine init");
        engine.run_sensor_sample_sync(false);
        let mullvad = MullvadController::new(&root);

        let state = Arc::new(AppState {
            engine,
            mullvad,
            started_at: Instant::now(),
            window_visible: Arc::new(AtomicBool::new(false)),
            tray_active: Arc::new(AtomicBool::new(true)),
            ui_dispatch: Arc::new(|_| {}),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral bind");
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Embedded HTML
        let r_root = client.get(format!("{base}/")).send().await.unwrap();
        assert_eq!(r_root.status(), StatusCode::OK);

        // 2. Desktop status reports pure-rust
        let ds: DesktopStatus = client
            .get(format!("{base}/api/desktop/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ds.runtime, "pure-rust");
        assert_eq!(ds.app_version, "2.0.0");
        assert!(ds.embedded_ui);

        // 3. Pure-Rust in-process tracebox overview, YARA-X, Sigma, Provenance, Audit
        let ov: Value = client
            .get(format!("{base}/api/tracebox/live/overview"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ov["metrics"]["total_processes"].as_u64().unwrap_or(0) > 0);
        assert_eq!(ov["frontier_status"]["yarax_rules"].as_u64(), Some(10));
        assert_eq!(ov["frontier_status"]["sigma_rules"].as_u64(), Some(24));

        let aud: Value = client
            .get(format!("{base}/api/tracebox/audit/verify"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(aud["valid"].as_bool(), Some(true));

        // 3b. v1.0 endpoints (Credential-Vault Guard, Allowlist, Wire DPI)
        let cg: Value = client
            .get(format!("{base}/api/tracebox/v6/credential-guard"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(cg.get("vaults").and_then(Value::as_array).is_some());
        assert_eq!(cg["enabled"].as_bool(), Some(true));

        let al: Value = client
            .get(format!("{base}/api/tracebox/v6/allowlist"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(al["domains"].as_array().map(|a| !a.is_empty()).unwrap_or(false));

        let wd: Value = client
            .get(format!("{base}/api/tracebox/v6/wire-dpi"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(wd.get("capture_mode").and_then(Value::as_str).is_some());

        // 4. Read-only live Mullvad status
        let ms: Value = client
            .get(format!("{base}/api/mullvad/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ms.get("state").is_some());

        // 5. v2.0 Wave 1 endpoints (WFP, ETW, Process Integrity, Profile 99)
        let wfp: Value = client
            .get(format!("{base}/api/tracebox/v2/wfp/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wfp["active_filter_count"].as_u64(), Some(0));

        let etw: Value = client
            .get(format!("{base}/api/tracebox/v2/etw/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(etw["providers_configured"].as_u64(), Some(13));

        let integ: Value = client
            .get(format!("{base}/api/tracebox/v2/integrity/processes"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(integ.is_array());

        let p99_dir = root.join("chrome_user_data_test");
        let p99_arm: Value = client
            .post(format!("{base}/api/tracebox/v2/deception/profile99/arm"))
            .json(&json!({ "browser": "chrome", "custom_dir": p99_dir.to_string_lossy() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p99_arm["armed"].as_bool(), Some(true));
        assert_eq!(p99_arm["local_state_untouched"].as_bool(), Some(true));

        let p99_st: Value = client
            .get(format!("{base}/api/tracebox/v2/deception/profile99/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(p99_st["armed"].as_bool(), Some(true));

        // 6. v2.0 Wave 2 endpoints (Wire v2, Anti-Evasion Memory v2, BYOVD/WDAC, Surveillance)
        let wire_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/wire/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(wire_v2["reassembly_buffer_cap_bytes"].as_u64().unwrap_or(0) <= 16_384);
        assert!(wire_v2.get("ja4s").is_none() && wire_v2.get("ja4t").is_none());
        assert!(wire_v2.get("error").is_none());

        let wire_bad = client
            .get(format!("{base}/api/tracebox/v2/wire/status?limit=bad&min_rtt_ratio=NaN"))
            .send()
            .await
            .unwrap();
        assert_eq!(wire_bad.status(), StatusCode::BAD_REQUEST);
        assert!(wire_bad
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json")));

        let ae_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/memory/anti-evasion?limit=0&pid=0"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ae_v2.get("cow_stomping_hits").is_some());
        assert!(ae_v2["findings"].is_array());

        let ae_overflow = client
            .get(format!("{base}/api/tracebox/v2/memory/anti-evasion?pid=4294967296"))
            .send()
            .await
            .unwrap();
        assert_eq!(ae_overflow.status(), StatusCode::BAD_REQUEST);
        assert!(ae_overflow
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json")));

        let byovd_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/byovd"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(byovd_v2["loldrivers_index_count"].as_u64().unwrap_or(0) >= 10);
        assert!(byovd_v2["loaded_drivers_count"].as_u64().unwrap_or(0) > 0);

        let wdac_bad_json = client
            .post(format!("{base}/api/tracebox/v2/byovd/enforce-wdac"))
            .header(header::CONTENT_TYPE, "application/json")
            .body("{bad json")
            .send()
            .await
            .unwrap();
        assert_eq!(wdac_bad_json.status(), StatusCode::BAD_REQUEST);
        assert!(wdac_bad_json
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json")));
        let wdac_bad_val: Value = wdac_bad_json.json().await.unwrap();
        assert_eq!(wdac_bad_val["status"].as_str(), Some("invalid_json"));

        let wdac_trav = client
            .post(format!("{base}/api/tracebox/v2/byovd/enforce-wdac"))
            .json(&json!({
                "dry_run": true,
                "output_path": r"..\..\Windows\System32\CodeIntegrity\SiPolicy.p7b",
                "policy_name": "A".repeat(300)
            }))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            wdac_trav.status(),
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
        ));

        let surv_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/surveillance?limit=0&window=60&kind=%00%2e%2e"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(surv_v2.get("clipper_rollbacks").is_some());
        assert!(surv_v2.get("error").is_none());

        let surv_neg_win = client
            .get(format!("{base}/api/tracebox/v2/surveillance?window=-1"))
            .send()
            .await
            .unwrap();
        assert_eq!(surv_neg_win.status(), StatusCode::BAD_REQUEST);
        assert!(surv_neg_win
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json")));

        // 7. v2.0 Wave 3 endpoints (Provenance v3, Inline ML + SIGMERGE, Split-Proxy + PAC)
        let prov_v3: Value = client
            .get(format!("{base}/api/tracebox/v3/provenance/graph?limit_chains=0"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(prov_v3["graph_memory_bytes"].as_u64().unwrap_or(u64::MAX) <= 20 * 1024 * 1024);
        assert!(prov_v3["attack_stories"].is_array());
        assert!(prov_v3["wl_baseline_size"].is_u64());

        let prov_bad = client
            .get(format!("{base}/api/tracebox/v3/provenance/graph?limit_chains=-5"))
            .send()
            .await
            .unwrap();
        assert_eq!(prov_bad.status(), StatusCode::BAD_REQUEST);

        let ai_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/ai/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ai_v2["enabled"].as_bool(), Some(true));
        assert!(ai_v2["model_bytes"].as_u64().unwrap_or(0) > 0);
        assert!(ai_v2.get("sigmerge").is_some());
        assert!(ai_v2.get("llm_bridge").is_some());

        let gpu_st: Value = client
            .get(format!("{base}/api/tracebox/v2/gpu/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(gpu_st.get("adapter_name").is_some());
        assert!(gpu_st.get("cpu_efficiency").is_some());

        let gpu_off: Value = client
            .post(format!("{base}/api/tracebox/v2/gpu/toggle"))
            .json(&json!({ "enabled": false }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gpu_off["enabled"].as_bool(), Some(false));
        let gpu_on: Value = client
            .post(format!("{base}/api/tracebox/v2/gpu/toggle"))
            .json(&json!({ "enabled": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gpu_on["enabled"].as_bool(), Some(true));

        let gpu_bench: Value = client
            .post(format!("{base}/api/tracebox/v2/gpu/benchmark"))
            .json(&json!({ "size_mb": 2 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gpu_bench["flags_exact_match"].as_bool(), Some(true));
        assert!(gpu_bench["max_entropy_delta"].as_f64().unwrap_or(1.0) <= 0.005);

        let bt_ok: Value = client
            .post(format!("{base}/api/tracebox/v2/ai/backtest"))
            .json(&json!({
                "yaml_content": "title: ServerTest\nid: srv-bt-1\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\\\nonexistent_srv_bt.exe'\n  condition: selection\nlevel: high\n",
                "arm": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bt_ok["fp_count"].as_u64(), Some(0));

        let sp_on: Value = client
            .post(format!("{base}/api/mullvad/split-proxy"))
            .json(&json!({ "enabled": true, "domains": ["streaming.example.com"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sp_on["enabled"].as_bool(), Some(true));
        assert!(sp_on["socks5_port"].as_u64().unwrap_or(0) > 0);

        let pac_txt = client
            .get(format!("{base}/proxy.pac"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(pac_txt.contains("FindProxyForURL") && pac_txt.contains("streaming.example.com"));

        let _ = client
            .post(format!("{base}/api/mullvad/split-proxy"))
            .json(&json!({ "enabled": false }))
            .send()
            .await
            .unwrap();

        // 8. v2.0 Wave 4 endpoints (Sensor Backend, Atomic Bench, Forensics ZIP, EDR Telemetry, 404 JSON)
        let sensor_v2: Value = client
            .get(format!("{base}/api/tracebox/v2/sensor/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!sensor_v2["backend"].as_str().unwrap_or("").is_empty());
        assert!(sensor_v2.get("error").is_none());

        let bench_v2: Value = client
            .post(format!("{base}/api/tracebox/v2/bench/atomic"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bench_v2["fp_pct"].as_f64(), Some(0.0));
        assert!(bench_v2["detection_pct"].as_f64().unwrap_or(0.0) > 0.0);

        let zip_v2 = client
            .post(format!("{base}/api/tracebox/v2/forensics/export"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert!(zip_v2.starts_with(b"PK\x03\x04"));

        let edr_tel: Value = client
            .get(format!("{base}/api/tracebox/v2/edr-telemetry"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(edr_tel["entries"].as_array().map(|a| a.len() >= 57).unwrap_or(false));

        let missing_api = client
            .get(format!("{base}/api/tracebox/nonexistent-srv-endpoint"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_api.status(), StatusCode::NOT_FOUND);

        srv.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn audit_entries_sanitize_investigate_and_raw_entries_preserving_hash_chain() {
        let root = std::env::temp_dir().join(format!(
            "tracebox_audit_r5_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::create_dir_all(&root);
        let http = reqwest::Client::new();
        let engine = TraceboxEngine::new(root.clone(), http).expect("engine init");
        let mullvad = MullvadController::new(&root);

        let local_ip_opt = crate::engine::process::detect_primary_local_ipv4()
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && ip.octets() != [10, 0, 0, 10]);

        // Also seed a raw audit entry directly in SQLite (simulating other endpoints/legacy rows)
        let raw_ip_token = local_ip_opt
            .map(|ip| format!("host_{ip}"))
            .unwrap_or_else(|| "host_10.0.0.10".to_string());
        engine.store.append_audit(
            "watch_dir_added",
            r"operator_C:\Users\Alice\vault",
            &raw_ip_token,
            &format!(r"Added C:\Users\Alice\beacon_{raw_ip_token}_out.log"),
            json!({
                "path": r"C:\Users\Alice\Downloads",
                "nested": [format!("x{raw_ip_token}y")],
            }),
        );

        let state = Arc::new(AppState {
            engine,
            mullvad,
            started_at: Instant::now(),
            window_visible: Arc::new(AtomicBool::new(false)),
            tray_active: Arc::new(AtomicBool::new(true)),
            ui_dispatch: Arc::new(|_| {}),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral bind");
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let inv_subj = local_ip_opt
            .map(|ip| format!("host_{ip}"))
            .unwrap_or_else(|| "host_10.0.0.10".to_string());
        let inv_detail = local_ip_opt
            .map(|ip| format!("beacon_{ip}_out.log x{ip}y"))
            .unwrap_or_else(|| "beacon_10.0.0.10_out.log".to_string());
        let inv_res = client
            .post(format!("{base}/api/tracebox/live/investigate"))
            .json(&json!({
                "subject_type": r"detection_C:\Users\Alice\tag",
                "subject_id": inv_subj,
                "context": {
                    "detail": inv_detail,
                    "path": r"C:\Users\Alice\Desktop\payload.exe"
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(inv_res.status(), StatusCode::OK);
        let inv_txt = inv_res.text().await.unwrap();
        assert!(!inv_txt.contains("Alice"));
        if let Some(ip) = local_ip_opt {
            assert!(!inv_txt.contains(&ip.to_string()));
        }

        let entries_res = client
            .get(format!("{base}/api/tracebox/audit/entries?limit=20"))
            .send()
            .await
            .unwrap();
        assert_eq!(entries_res.status(), StatusCode::OK);
        let entries_txt = entries_res.text().await.unwrap();
        assert!(
            !entries_txt.contains("Alice"),
            "expected audit entries HTTP DTO to redact user path, got: {entries_txt}"
        );
        assert!(entries_txt.contains("%USERPROFILE%"));
        if let Some(ip) = local_ip_opt {
            let ip_s = ip.to_string();
            assert!(
                !entries_txt.contains(&ip_s),
                "expected audit entries HTTP DTO to redact local IP {ip_s}, got: {entries_txt}"
            );
            assert!(entries_txt.contains("10.0.0.10"));
        }

        let verify_val: Value = client
            .get(format!("{base}/api/tracebox/audit/verify"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(verify_val["valid"].as_bool(), Some(true));
        assert!(verify_val["count"].as_u64().unwrap_or(0) >= 2);

        srv.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ws_live_survives_broadcast_lag_and_delivers_subsequent_messages() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = std::env::temp_dir().join(format!(
            "tracebox_ws_lag_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::create_dir_all(&root);
        let http = reqwest::Client::new();
        let engine = TraceboxEngine::new(root.clone(), http).expect("engine init");
        let mullvad = MullvadController::new(&root);

        let state = Arc::new(AppState {
            engine: Arc::clone(&engine),
            mullvad,
            started_at: Instant::now(),
            window_visible: Arc::new(AtomicBool::new(false)),
            tray_active: Arc::new(AtomicBool::new(true)),
            ui_dispatch: Arc::new(|_| {}),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral bind");
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("tcp connect");
        let handshake = format!(
            "GET /ws/live HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .await
            .expect("write ws handshake");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                stream.read(&mut tmp),
            )
            .await
            .expect("handshake read timeout")
            .expect("handshake read");
            assert!(n > 0, "unexpected EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf);
        assert!(
            header_str.contains("101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {header_str}"
        );

        // Allow `handle_ws_client` to subscribe before bursting past channel capacity (256).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        for i in 0..300usize {
            engine.broadcast("burst_event", json!({ "seq": i }));
        }
        engine.broadcast("lag_probe", json!({ "survived": true }));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut received = Vec::new();
        let mut saw_lag_probe = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    received.extend_from_slice(&tmp[..n]);
                    if String::from_utf8_lossy(&received).contains("lag_probe") {
                        saw_lag_probe = true;
                        break;
                    }
                }
                Ok(Err(e)) => panic!("WS stream read error: {e}"),
                Err(_) => continue,
            }
        }
        assert!(
            saw_lag_probe,
            "expected WS subscriber to survive RecvError::Lagged and receive lag_probe"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn t5_maybe_json_rejects_malformed_and_preserves_empty_default() {
        use axum::extract::FromRequest;
        let req_empty = axum::http::Request::builder()
            .method("POST")
            .body(Body::empty())
            .unwrap();
        let ok_empty = MaybeJson::<Profile99ArmBody>::from_request(req_empty, &())
            .await
            .expect("empty body should default cleanly");
        assert!(ok_empty.0.browser.is_none());

        let req_bad = axum::http::Request::builder()
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from("{bad"))
            .unwrap();
        let err_bad = MaybeJson::<Profile99ArmBody>::from_request(req_bad, &()).await;
        assert!(err_bad.is_err(), "malformed JSON must be rejected");
        if let Err(resp) = err_bad {
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }

        let req_type = axum::http::Request::builder()
            .method("POST")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"browser":123}"#))
            .unwrap();
        let err_type = MaybeJson::<Profile99ArmBody>::from_request(req_type, &()).await;
        assert!(err_type.is_err(), "wrong field type must be rejected");
        if let Err(resp) = err_type {
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
    }
}
