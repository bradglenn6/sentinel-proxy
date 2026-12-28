mod egress_router;
mod breaker;
mod isolation;
mod telemetry_ws;

use breaker::{caps, BreakerRuntime};
use egress_router::{
    BreakerConfig, EgressBreaker, EgressRouter, ModelAlias, ProviderKind, ProviderTarget, RoutePair,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use futures_util::stream::StreamExt;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{error, info, warn};

use isolation::IsolationRuntime;
use sentinel_core::telemetry::{TelemetryRing, ThreatEvent};
use sentinel_core::{SentinelAction, SentinelPolicy, StatelessEngine};
use sentinel_isolation::protocol::ToolRequest;
use telemetry_ws::{spawn_telemetry_aggregator, ws_telemetry_handler, WsAuthQuery};
use xero_core::{
    create_audit_log, evaluate_node_telemetry, generate_checkpoint_hash, generate_heartbeat_nonce,
    AgentNode, AuditLogEntry, NodeStatus, NodeTelemetry, RecoveryProtocol, RecoverySession,
    RecoveryStage, TaskSpec,
};

const MAX_AUDIT_LOGS: usize = 1_024;

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>ZeroLabz Sentinel & Xero Mesh</title>
  <style>
    body { background: #090d16; color: #f3f4f6; font-family: sans-serif; padding: 2rem; }
    h1 { color: #10b981; }
    a { color: #60a5fa; }
  </style>
</head>
<body>
  <h1>ZeroLabz Sentinel & Xero Control Plane Active</h1>
  <p>Status: All DFA and Recovery Engines Operational</p>
  <ul>
    <li><a href="/api/mesh">/api/mesh</a> - Active Mesh Topology</li>
    <li><a href="/api/siem/logs">/api/siem/logs</a> - Unified SIEM Telemetry</li>
    <li><a href="/healthz">/healthz</a> - Health Check</li>
  </ul>
</body>
</html>"#;

pub(crate) struct AppState {
    engine: StatelessEngine,
    client: Client,
    upstream_url: String,
    default_policy: SentinelPolicy,
    admin_token: Option<String>,
    nodes: Mutex<Vec<AgentNode>>,
    audit_logs: Mutex<VecDeque<AuditLogEntry>>,
    protocol: RecoveryProtocol,
    telemetry_ring: Arc<TelemetryRing>,
    pub(crate) telemetry_tx: broadcast::Sender<Bytes>,
    isolation: IsolationRuntime,
    breaker: BreakerRuntime,
    egress: Arc<EgressRouter>,
}

impl AppState {
    fn push_audit_log(&self, entry: AuditLogEntry) {
        let mut logs = self.audit_logs.lock().unwrap();
        if logs.len() >= MAX_AUDIT_LOGS {
            logs.pop_front();
        }
        logs.push_back(entry);
    }
}

/// Constant-time token comparison to prevent timing side-channels.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_admin_authorized(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> bool {
    let Some(expected) = state.admin_token.as_deref() else {
        return true; // Open when SENTINEL_ADMIN_TOKEN is unset (local dev)
    };

    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(bearer) = auth_val.strip_prefix("Bearer ") {
            if constant_time_eq(bearer.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }

    if let Some(tok) = query_token {
        if constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) {
            return true;
        }
    }

    false
}

fn build_egress_router() -> Arc<EgressRouter> {
    let mut routes = std::collections::HashMap::new();

    let reasoning_cfg = BreakerConfig {
        ttft_sla_ms: 10_000,
        ..BreakerConfig::default()
    };
    let fast_cfg = BreakerConfig {
        ttft_sla_ms: 2_500,
        ..BreakerConfig::default()
    };
    let batch_cfg = BreakerConfig {
        ttft_sla_ms: 25_000,
        ..BreakerConfig::default()
    };

    let gemini_key = std::env::var("GEMINI_PROD_API_KEY").unwrap_or_default();
    let gemini_url = std::env::var("GEMINI_ENDPOINT_URL").unwrap_or_else(|_| {
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions".to_string()
    });
    let radium_key = std::env::var("RADIUM_API_KEY").unwrap_or_default();
    let radium_url = std::env::var("RADIUM_ENDPOINT_URL")
        .unwrap_or_else(|_| "https://api.radium.cloud/v1/chat/completions".to_string());

    routes.insert(
        ModelAlias::ZlReasoning,
        RoutePair {
            primary: ProviderTarget {
                provider: ProviderKind::Gemini,
                model: "gemini-2.5-pro".into(),
                endpoint_url: gemini_url.clone(),
                api_key: gemini_key.clone(),
                timeout: std::time::Duration::from_secs(15),
                breaker: Arc::new(EgressBreaker::new(reasoning_cfg.clone())),
            },
            fallback: ProviderTarget {
                provider: ProviderKind::Radium,
                model: "radium-flagship".into(),
                endpoint_url: radium_url.clone(),
                api_key: radium_key.clone(),
                timeout: std::time::Duration::from_secs(15),
                breaker: Arc::new(EgressBreaker::new(reasoning_cfg)),
            },
        },
    );

    routes.insert(
        ModelAlias::ZlFast,
        RoutePair {
            primary: ProviderTarget {
                provider: ProviderKind::Gemini,
                model: "gemini-2.5-flash".into(),
                endpoint_url: gemini_url.clone(),
                api_key: gemini_key.clone(),
                timeout: std::time::Duration::from_secs(10),
                breaker: Arc::new(EgressBreaker::new(fast_cfg.clone())),
            },
            fallback: ProviderTarget {
                provider: ProviderKind::Radium,
                model: "radium-fast".into(),
                endpoint_url: radium_url.clone(),
                api_key: radium_key.clone(),
                timeout: std::time::Duration::from_secs(10),
                breaker: Arc::new(EgressBreaker::new(fast_cfg)),
            },
        },
    );

    routes.insert(
        ModelAlias::ZlBatch,
        RoutePair {
            primary: ProviderTarget {
                provider: ProviderKind::Radium,
                model: "radium-fast".into(),
                endpoint_url: radium_url,
                api_key: radium_key,
                timeout: std::time::Duration::from_secs(30),
                breaker: Arc::new(EgressBreaker::new(batch_cfg.clone())),
            },
            fallback: ProviderTarget {
                provider: ProviderKind::Gemini,
                model: "gemini-2.5-flash".into(),
                endpoint_url: gemini_url,
                api_key: gemini_key,
                timeout: std::time::Duration::from_secs(15),
                breaker: Arc::new(EgressBreaker::new(batch_cfg)),
            },
        },
    );

    Arc::new(EgressRouter::new(routes).expect("Failed to build EgressRouter"))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let upstream_url = std::env::var("UPSTREAM_URL")
        .unwrap_or_else(|_| "https://api.openai.com".to_string())
        .trim_matches(|c| c == '"' || c == '\'' || c == ' ' || c == '/')
        .to_string();

    let default_policy = match std::env::var("SENTINEL_POLICY").as_deref() {
        Ok("REDACT") => SentinelPolicy::Redact,
        Ok("AUDIT") => SentinelPolicy::Audit,
        _ => SentinelPolicy::Strict,
    };

    let admin_token = std::env::var("SENTINEL_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if admin_token.is_some() {
        info!("🔐 SENTINEL_ADMIN_TOKEN enabled for /api/siem/ws and /api/siem/logs");
    } else {
        warn!(
            "⚠️ SENTINEL_ADMIN_TOKEN not set; SIEM endpoints running in unauthenticated dev mode"
        );
    }

    // Baseline initial mesh nodes
    let initial_nodes = vec![
        AgentNode {
            id: "agent-alpha-01".to_string(),
            name: "Financial Analyst Agent".to_string(),
            cluster: "us-west2-prod".to_string(),
            status: NodeStatus::Nominal,
            telemetry: NodeTelemetry {
                drift_score: 0.12,
                token_velocity: 35,
                cpu_usage: 24.5,
                memory_mb: 280,
                unauthorized_calls: 0,
                last_heartbeat: 1_700_000_000,
            },
            task_spec: TaskSpec {
                declared_bounds: "financial_report_analysis_only".to_string(),
                max_tokens_per_turn: 2048,
                authorized_egress_cidrs: vec!["10.0.0.0/8".to_string()],
                max_memory_mb: 1024,
                heartbeat_interval_ms: 1000,
            },
        },
        AgentNode {
            id: "agent-beta-02".to_string(),
            name: "Code Reviewer Agent".to_string(),
            cluster: "us-west2-prod".to_string(),
            status: NodeStatus::Nominal,
            telemetry: NodeTelemetry {
                drift_score: 0.08,
                token_velocity: 60,
                cpu_usage: 42.0,
                memory_mb: 512,
                unauthorized_calls: 0,
                last_heartbeat: 1_700_000_000,
            },
            task_spec: TaskSpec {
                declared_bounds: "code_review_ast_parsing_only".to_string(),
                max_tokens_per_turn: 4096,
                authorized_egress_cidrs: vec!["10.0.0.0/8".to_string()],
                max_memory_mb: 2048,
                heartbeat_interval_ms: 1000,
            },
        },
    ];

    let protocol = RecoveryProtocol {
        name: "Standard-Zero-Trust-Recovery".to_string(),
        drift_threshold: 0.65,
        max_recovery_attempts: 3,
        auto_isolate: true,
        notify_admin: true,
    };

    // Initialize lock-free telemetry ring buffer (65,536 slots = ~2 MB) & 50ms WS broadcaster
    let telemetry_ring = TelemetryRing::new(65_536);
    let telemetry_tx = spawn_telemetry_aggregator(Arc::clone(&telemetry_ring), 50, 4_096);
    let isolation = IsolationRuntime::init(Arc::clone(&telemetry_ring))
        .await
        .expect("Failed to initialize isolation runtime");

    let state = Arc::new(AppState {
        engine: StatelessEngine::load_or_default(
            std::env::var("SENTINEL_CONFIG").unwrap_or_else(|_| "sentinel.toml".to_string()),
        ),
        client: Client::builder()
            .build()
            .expect("Failed to build HTTP client"),
        upstream_url,
        default_policy,
        admin_token,
        nodes: Mutex::new(initial_nodes),
        audit_logs: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_LOGS)),
        protocol,
        telemetry_ring,
        telemetry_tx,
        isolation,
        breaker: BreakerRuntime::from_env(),
        egress: build_egress_router(),
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::ACCEPT]);

    let has_ui = std::path::Path::new("ui_dist").exists();

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/healthz", get(healthz_check))
        .route("/v1/healthz", get(healthz_check))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/sandbox/exec", post(execute_sandbox_tool))
        // Milestone 4: Xero Control Plane APIs
        .route("/api/mesh", get(get_mesh_topology))
        .route("/api/telemetry/evaluate", post(evaluate_telemetry))
        .route("/api/recovery/trigger", post(trigger_recovery))
        .route("/api/siem/logs", get(get_siem_logs))
        .route("/api/siem/ws", get(ws_telemetry_handler));

    let app = if has_ui {
        info!("🌐 Serving interactive React Control Plane from ui_dist");
        let serve_dir =
            ServeDir::new("ui_dist").not_found_service(ServeFile::new("ui_dist/index.html"));
        app.fallback_service(serve_dir)
    } else {
        app.route("/", get(dashboard))
            .route("/dashboard", get(dashboard))
    };

    let app = app.layer(cors).with_state(state);

    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let addr = format!("0.0.0.0:{}", port);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();

    info!(
        "🛡️  Sentinel & Xero Control Plane running on http://{}",
        addr
    );
    axum::serve(listener, app).await.unwrap();
}

async fn dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn health_check() -> &'static str {
    "OK"
}

async fn healthz_check(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "engine": "sentinel-xero-dual-mesh",
        "version": "0.3.0",
        "egress_breakers": state.egress.health_snapshot(),
    }))
}

#[inline(always)]
fn record_telemetry(
    ring: &TelemetryRing,
    start: Instant,
    status_code: u16,
    rule_id: u16,
    threat_score_bps: u16,
    vector_type: u8,
) {
    let latency_ns = start.elapsed().as_nanos().min(u32::MAX as u128) as u32;
    let timestamp_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;

    ring.emit(ThreatEvent {
        timestamp_ns,
        latency_ns,
        status_code,
        rule_id,
        threat_score_bps,
        vector_type,
        _pad: 0,
        src_ip_hash: 0,
        region_asn: 0,
    });
}

// -----------------------------------------------------------------------------
// Milestone 4: Control Plane Handlers
// -----------------------------------------------------------------------------

async fn get_mesh_topology(State(state): State<Arc<AppState>>) -> Json<Value> {
    let nodes = state.nodes.lock().unwrap().clone();
    Json(json!({ "nodes": nodes }))
}

#[derive(Deserialize)]
struct EvaluateRequest {
    agent_id: String,
    drift_score: f64,
    token_velocity: u32,
    cpu_usage: f64,
    memory_mb: u32,
    unauthorized_calls: u32,
}

async fn evaluate_telemetry(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EvaluateRequest>,
) -> Response {
    let mut nodes = state.nodes.lock().unwrap();
    let current_time_ms = chrono::Utc::now().timestamp_millis() as u64;

    if let Some(node) = nodes.iter_mut().find(|n| n.id == req.agent_id) {
        node.telemetry.drift_score = req.drift_score;
        node.telemetry.token_velocity = req.token_velocity;
        node.telemetry.cpu_usage = req.cpu_usage;
        node.telemetry.memory_mb = req.memory_mb;
        node.telemetry.unauthorized_calls = req.unauthorized_calls;
        node.telemetry.last_heartbeat = current_time_ms;

        if let Some(anomaly) = evaluate_node_telemetry(node, &state.protocol, current_time_ms) {
            node.status = NodeStatus::Drifted;

            let log = create_audit_log(
                &node.id,
                &node.cluster,
                "ALERT",
                "PARAMETER_DRIFT",
                &anomaly.description,
            );
            state.push_audit_log(log);

            return (
                StatusCode::OK,
                Json(json!({ "anomaly_detected": true, "anomaly": anomaly })),
            )
                .into_response();
        }

        return (
            StatusCode::OK,
            Json(json!({ "anomaly_detected": false, "status": "nominal" })),
        )
            .into_response();
    }

    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Agent node not found" })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RecoveryRequest {
    agent_id: String,
}

async fn trigger_recovery(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RecoveryRequest>,
) -> Response {
    let mut nodes = state.nodes.lock().unwrap();
    let now = chrono::Utc::now().timestamp_millis() as u64;

    if let Some(node) = nodes.iter_mut().find(|n| n.id == req.agent_id) {
        node.status = NodeStatus::Recovering;

        let nonce = generate_heartbeat_nonce();
        let checkpoint = generate_checkpoint_hash(&node.id, now);

        // Reset to nominal baseline parameters
        node.telemetry.drift_score = 0.05;
        node.telemetry.unauthorized_calls = 0;
        node.telemetry.cpu_usage = 20.0;
        node.status = NodeStatus::Nominal;

        let session = RecoverySession {
            id: format!("rec-{}", now),
            agent_id: node.id.clone(),
            anomaly_id: format!("anom-resolved-{}", now),
            protocol_name: state.protocol.name.clone(),
            stage: RecoveryStage::Completed,
            started_at: now.saturating_sub(900),
            completed_at: Some(now),
            mttr_ms: 900,
            nonce: nonce.clone(),
            checkpoint_hash: checkpoint.clone(),
        };

        let log = create_audit_log(
            &node.id,
            &node.cluster,
            "INFO",
            "RECOVERY_COMPLETED",
            &format!(
                "Forced heartbeat reset completed. Golden parameters re-injected. Nonce: {}",
                nonce
            ),
        );
        state.push_audit_log(log);

        return (
            StatusCode::OK,
            Json(json!({
                "status": "restored",
                "recovery_session": session,
                "node": node
            })),
        )
            .into_response();
    }

    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Agent node not found" })),
    )
        .into_response()
}

async fn get_siem_logs(
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if !is_admin_authorized(&state, &headers, query.token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    let logs: Vec<AuditLogEntry> = state.audit_logs.lock().unwrap().iter().cloned().collect();
    let count = logs.len();
    (
        StatusCode::OK,
        Json(json!({ "logs": logs, "count": count, "capacity": MAX_AUDIT_LOGS })),
    )
        .into_response()
}

// -----------------------------------------------------------------------------
// Layer 7 Prompt Guardrail & Inbound Reverse Proxy
// -----------------------------------------------------------------------------

async fn chat_completions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut payload): Json<Value>,
) -> Response {
    let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let max_tokens = payload
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(256);
    let tool_calls = payload
        .get("tools")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    let session_id = headers
        .get("x-zerolabz-session-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);

    let breaker_decision = state.breaker.gate(
        session_id,
        caps::INFERENCE_TEXT,
        max_tokens,
        tool_calls,
        500_000,
        &payload_bytes,
    );
    if !breaker_decision.allowed {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "BREAKER_DISCONNECTED",
                "state": breaker_decision.state,
                "trip_reason": breaker_decision.trip_reason,
                "active_epoch": breaker_decision.active_epoch,
            })),
        )
            .into_response();
    }

    let policy = match headers
        .get("x-sentinel-policy")
        .and_then(|v| v.to_str().ok())
    {
        Some(p) if p.eq_ignore_ascii_case("redact") => SentinelPolicy::Redact,
        Some(p) if p.eq_ignore_ascii_case("audit") => SentinelPolicy::Audit,
        Some(p) if p.eq_ignore_ascii_case("strict") => SentinelPolicy::Strict,
        _ => state.default_policy,
    };

    if let Some(messages) = payload.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for msg in messages {
            if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                let inspect_start = Instant::now();
                let inspection = state.engine.inspect(content, policy);

                match inspection.action {
                    SentinelAction::Block(reason) => {
                        record_telemetry(&state.telemetry_ring, inspect_start, 403, 101, 10_000, 1);
                        warn!("⛔ Inbound violation blocked: '{}'", reason);

                        let log = create_audit_log(
                            "sentinel-ingress",
                            "us-west2-prod",
                            "CRITICAL",
                            "ADVERSARIAL_INJECTION_BLOCKED",
                            &format!("Prompt injection intercepted: {}", reason),
                        );
                        state.push_audit_log(log);

                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({
                                "error": {
                                    "message": format!("Guardrail violation: {}", reason),
                                    "type": "sentinel_policy_violation",
                                    "code": "content_policy_violation",
                                    "violations": inspection.violations
                                }
                            })),
                        )
                            .into_response();
                    }
                    SentinelAction::Redact(ref redacted) => {
                        record_telemetry(&state.telemetry_ring, inspect_start, 200, 102, 6_500, 2);
                        info!("✏️ Inbound redacted terms: {:?}", redacted);
                        msg["content"] = json!(inspection.sanitized_text);
                    }
                    SentinelAction::Pass => {
                        record_telemetry(&state.telemetry_ring, inspect_start, 200, 0, 0, 0);
                    }
                }
            }
        }
    }

    let is_streaming = payload
        .get("stream")
        .and_then(|s| s.as_bool())
        .unwrap_or(false);
    let requested_alias = payload
        .get("model")
        .and_then(|m| m.as_str())
        .and_then(|m| match m {
            "zl-reasoning" => Some(ModelAlias::ZlReasoning),
            "zl-fast" => Some(ModelAlias::ZlFast),
            "zl-batch" => Some(ModelAlias::ZlBatch),
            _ => None,
        });

    if let (Some(alias), false) = (requested_alias, is_streaming) {
        let redacted_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        return match state.egress.dispatch(alias, &redacted_bytes).await {
            Ok(res) => {
                if res.fallback_triggered {
                    warn!(
                        "⚡ Egress failover triggered for {:?} -> {} (ttft={}ms)",
                        alias,
                        res.provider.as_str(),
                        res.ttft_ms
                    );
                    let log = create_audit_log(
                        "sentinel-egress",
                        "us-west2-prod",
                        "WARN",
                        "EGRESS_PROVIDER_FAILOVER",
                        &format!(
                            "Alias {:?} failed over to {} (breaker={}, ttft={}ms)",
                            alias,
                            res.provider.as_str(),
                            res.breaker_state.as_str(),
                            res.ttft_ms
                        ),
                    );
                    state.push_audit_log(log);
                }

                Response::builder()
                    .status(res.status)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-sentinel-provider", res.provider.as_str())
                    .header(
                        "x-sentinel-fallback-triggered",
                        res.fallback_triggered.to_string(),
                    )
                    .header("x-sentinel-breaker-state", res.breaker_state.as_str())
                    .header("x-sentinel-ttft-ms", res.ttft_ms.to_string())
                    .body(Body::from(res.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
            }
            Err(err) => {
                error!("Egress router exhausted all providers for {:?}: {:?}", alias, err);
                (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": {
                            "message": format!("Sentinel Proxy: all egress providers exhausted ({:?})", err),
                            "type": "egress_exhausted"
                        }
                    })),
                )
                    .into_response()
            }
        };
    }

    let clean_upstream = state
        .upstream_url
        .trim_matches(|c| c == '"' || c == '\'' || c == ' ' || c == '/');
    let upstream_target = format!("{}/v1/chat/completions", clean_upstream);
    let mut req_builder = state.client.post(&upstream_target);

    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        req_builder = req_builder.header("authorization", auth);
    }
    if let Some(org) = headers
        .get("openai-organization")
        .and_then(|v| v.to_str().ok())
    {
        req_builder = req_builder.header("openai-organization", org);
    }
    if let Some(proj) = headers.get("openai-project").and_then(|v| v.to_str().ok()) {
        req_builder = req_builder.header("openai-project", proj);
    }
    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        req_builder = req_builder.header("x-api-key", key);
    }

    let upstream_res = match req_builder.json(&payload).send().await {
        Ok(res) => res,
        Err(err) => {
            error!(
                "Upstream connection failed: {:?} | source: {:?}",
                err,
                std::error::Error::source(&err)
            );
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "message": format!("Sentinel Proxy: upstream connection failed ({})", err),
                        "type": "bad_gateway"
                    }
                })),
            )
                .into_response();
        }
    };

    let status = upstream_res.status();

    if is_streaming && status.is_success() {
        let state_clone = Arc::clone(&state);
        let upstream_stream = upstream_res.bytes_stream();
        let mut sliding_window = String::with_capacity(1024);

        let sse_stream = async_stream::stream! {
            tokio::pin!(upstream_stream);

            while let Some(chunk_result) = upstream_stream.next().await {
                match chunk_result {
                    Ok(bytes) => {
                        if let Ok(text) = std::str::from_utf8(&bytes) {
                            sliding_window.push_str(text);

                            if sliding_window.len() > 512 {
                                let trim_idx = sliding_window.len() - 512;
                                sliding_window.drain(..trim_idx);
                            }

                            let stream_inspect_start = Instant::now();
                            let inspection = state_clone.engine.inspect(&sliding_window, policy);
                            if let SentinelAction::Block(reason) = inspection.action {
                                record_telemetry(&state_clone.telemetry_ring, stream_inspect_start, 499, 201, 10_000, 3);
                                warn!("🚨 Outbound streaming leak intercepted: '{}'. Tripping circuit breaker!", reason);
                                yield Ok::<_, std::io::Error>(bytes::Bytes::from(format!(
                                    "data: {}\n\ndata: [DONE]\n\n",
                                    json!({
                                        "error": {
                                            "message": format!("Outbound guardrail triggered: {}", reason),
                                            "type": "sentinel_stream_violation",
                                            "code": "leak_detected"
                                        }
                                    })
                                )));
                                break;
                            }
                        }
                        yield Ok(bytes);
                    }
                    Err(e) => {
                        error!("Error reading upstream chunk: {}", e);
                        break;
                    }
                }
            }
        };

        return (
            status,
            [
                (header::CONTENT_TYPE, "text/event-stream"),
                (header::CACHE_CONTROL, "no-cache"),
                (header::CONNECTION, "keep-alive"),
            ],
            Body::from_stream(sse_stream),
        )
            .into_response();
    }

    let content_type = upstream_res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| axum::http::HeaderValue::from_str(s).ok())
        .unwrap_or_else(|| axum::http::HeaderValue::from_static("application/json"));

    let body_bytes = upstream_res.bytes().await.unwrap_or_default();
    (status, [(axum::http::header::CONTENT_TYPE, content_type)], body_bytes).into_response()
}
async fn execute_sandbox_tool(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ToolRequest>,
) -> Response {
    if !is_admin_authorized(&state, &headers, None) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    }

    let req_id = req.request_id.clone();
    let breaker_decision =
        state
            .breaker
            .gate(1, caps::EXEC_SHELL, 0, 1, 500_000, req_id.as_bytes());
    if !breaker_decision.allowed {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "BREAKER_DISCONNECTED",
                "state": breaker_decision.state,
                "trip_reason": breaker_decision.trip_reason,
                "active_epoch": breaker_decision.active_epoch,
            })),
        )
            .into_response();
    }

    match state.isolation.execute_tool(req).await {
        Ok(resp) => {
            let log = create_audit_log(
                "firecracker-sandbox",
                "us-west2-prod",
                "INFO",
                "MICROVM_EXECUTION_COMPLETED",
                &format!(
                    "Executed tool request {} (exit_code={}, duration_ms={})",
                    req_id, resp.exit_code, resp.duration_ms
                ),
            );
            state.push_audit_log(log);
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(err) => {
            error!("MicroVM execution failed for {}: {:#}", req_id, err);
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "message": format!("Sandbox execution failed: {}", err),
                        "type": "sandbox_execution_error"
                    }
                })),
            )
                .into_response()
        }
    }
}
