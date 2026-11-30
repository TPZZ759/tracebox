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
use crate::engine::ai_soc::{compile_natural_policy, generate_forensic_dossier};
use crate::engine::types::{
    AlertingConfigUpdate, AllowlistMutationRequest, CredentialVaultConfigUpdate,
};
use crate::engine::TraceboxEngine;
use crate::mullvad::{
    DnsUpdateRequest, LocationRequest, MullvadController, SettingsUpdateRequest,
    SplitTunnelRequest, ThreatDefenseUpdateRequest,
};

pub const SERVER_BIND_ADDR: &str = "127.0.0.1:5178";
pub const APP_VERSION: &str = "1.0.0";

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

#[derive(Debug, Deserialize)]
struct ProcessControlBody {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NetworkQuery {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FirewallRuleBody {
    ip: String,
    #[serde(default = "default_preview")]
    action: String,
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
struct ProvenanceQuery {
    #[serde(default)]
    limit_chains: Option<usize>,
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
        // ===== Native In-Process WebSocket Live Stream =====
        .route("/ws/live", get(ws_live_handler))
        // ===== Embedded React UI Static Server + SPA Fallback =====
        .fallback(serve_embedded_ui)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub async fn run_server(
    state: Arc<AppState>,
    ready_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
) {
    let listener = match tokio::net::TcpListener::bind(SERVER_BIND_ADDR).await {
        Ok(l) => {
            info!("tracebox v1.0 100% Pure Rust server listening on http://{SERVER_BIND_ADDR}");
            let _ = ready_tx.send(Ok(()));
            l
        }
        Err(e) => {
            let msg = format!("Failed to bind {SERVER_BIND_ADDR}: {e}");
            warn!("{msg}");
            let _ = ready_tx.send(Err(msg));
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
    // In pure-Rust v5.0, the engine runs in-process: run an instant telemetry + memory/YARA-X sweep!
    let eng = Arc::clone(&state.engine);
    let _ = tokio::task::spawn_blocking(move || {
        eng.run_sensor_sample_sync(true);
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
    Json(json!({ "processes": procs, "total": total }))
}

async fn tracebox_process_suspend(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    body: Option<Json<ProcessControlBody>>,
) -> Response {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "Operator manual suspend".into());
    match state.engine.handle_process_control(pid, "suspend", &reason) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_process_resume(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    body: Option<Json<ProcessControlBody>>,
) -> Response {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "Operator manual resume".into());
    match state.engine.handle_process_control(pid, "resume", &reason) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": e }))).into_response(),
    }
}

async fn tracebox_process_kill(
    State(state): State<Arc<AppState>>,
    AxumPath(pid): AxumPath<u32>,
    body: Option<Json<ProcessControlBody>>,
) -> Response {
    let reason = body
        .and_then(|b| b.0.reason)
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
    match state.engine.handle_firewall(&body.ip, &body.action) {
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
    let dossier = generate_forensic_dossier(
        &state.engine.http_client,
        &body.subject_type,
        &body.subject_id,
        &body.context,
    )
    .await;
    state.engine.store.append_audit(
        "ai_investigate",
        "ai_soc_rust",
        &body.subject_id,
        &format!("Generated {} forensic dossier for {}:{}", dossier.mode, body.subject_type, body.subject_id),
        json!({ "mode": dossier.mode, "oaic_notifiable": dossier.oaic_ndb_assessment.likely_notifiable }),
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
    let entries = state
        .engine
        .store
        .list_audit_entries(q.limit.unwrap_or(25).clamp(1, 200));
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
    Query(q): Query<ProvenanceQuery>,
) -> impl IntoResponse {
    let lim = q.limit_chains.unwrap_or(8).clamp(1, 32);
    Json(state.engine.provenance.get_graph(lim))
}

async fn tracebox_v3_sigma_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.engine.sigma.status())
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
        while let Ok(env) = rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&env) {
                if sink.send(AxumWsMessage::Text(txt)).await.is_err() {
                    break;
                }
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
        assert_eq!(ds.app_version, "1.0.0");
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
        assert_eq!(ov["frontier_status"]["sigma_rules"].as_u64(), Some(20));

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

        srv.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
