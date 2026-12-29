//! The `bastiond` server: HTTP scoring API, admin API and Envoy ext_authz over gRPC and HTTP.
//!
//! It lives in a library so the `bastiond` binary and the Python package (`bastion serve`) run
//! the same server. Derived from Alderson (Divergent Labs, Apache-2.0); see NOTICE.

mod envoy_grpc;
mod shared;

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use serde::Deserialize;

use bastion_core::engine::{
    percentiles, resolve_default_ort_dylib, BastionSidecar, ScoreEventRequest, DEFAULT_ALLOWLIST_MAX_PER_TENANT,
    DEFAULT_ALLOWLIST_TTL_SEC,
};
use bastion_core::envoy::{
    build_envoy_raw_http, extract_xff_actor, token_matches, wall_clock_secs, Action, Enforcement, ResponsePolicy,
};
use crate::envoy_grpc::EnvoyAuthzService;
use crate::shared::SharedDecisions;
use bastion_core::hooks::{HookConfig, HookDispatcher, HookKind, PayloadFormat};

const MAX_BATCH_EVENTS: usize = 1024;
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    sidecar: Arc<BastionSidecar>,
    trust_forwarded_headers: bool,
    enforcement: Enforcement,
    admin_mode: &'static str,
    /// Data-plane token for /v1/score* and /v1/envoy/ext_authz (header `x-bastion-api-key`).
    api_token: Option<Arc<str>>,
    shared: Option<Arc<SharedDecisions>>,
    state_file: Option<PathBuf>,
}

/// Header that carries the data-plane API token. Envoy sets it on ext_authz calls
/// (`headers_to_add` for HTTP, `initial_metadata` for gRPC); it is never scored or logged.
const API_KEY_HEADER: &str = "x-bastion-api-key";

/// Access rule for the admin endpoints (`/v1/feedback`, `/v1/hooks`, `/v1/hooks/test`), which
/// can allowlist entities and fire alerts. With a token, callers must send
/// `Authorization: Bearer <token>`; without one, only loopback peers are served.
#[derive(Clone)]
struct AdminAuth {
    token: Option<Arc<str>>,
}

impl AdminAuth {
    fn new(token: Option<String>) -> Self {
        let token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(Arc::from);
        Self { token }
    }

    fn mode(&self) -> &'static str {
        if self.token.is_some() {
            "token"
        } else {
            "loopback_only"
        }
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

async fn admin_guard(State(auth): State<AdminAuth>, req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let allowed = match &auth.token {
        Some(expected) => bearer_token(req.headers()).is_some_and(|t| token_matches(expected, t)),
        None => peer.is_some_and(|p| is_loopback(p.ip())),
    };
    let peer_str = peer.map(|p| p.to_string()).unwrap_or_else(|| "unknown".to_string());
    eprintln!(
        "audit: {} {} {} from {} (admin auth: {})",
        if allowed { "allowed" } else { "denied" },
        req.method(),
        req.uri().path(),
        peer_str,
        auth.mode()
    );
    if allowed {
        return next.run(req).await;
    }
    if auth.token.is_some() {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "admin endpoint requires a valid bearer token"})),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        resp
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "admin endpoints answer loopback peers only; set BASTION_ADMIN_TOKEN (or --admin-token) to use them remotely"
            })),
        )
            .into_response()
    }
}

/// Data-plane guard: with an API token configured, scoring and ext_authz calls must send it in
/// `x-bastion-api-key` (or, for /v1/score*, as `Authorization: Bearer`).
async fn api_guard(State(token): State<Option<Arc<str>>>, req: Request, next: Next) -> Response {
    let Some(expected) = token else {
        return next.run(req).await;
    };
    let from_header = req
        .headers()
        .get(API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let from_bearer = if req.uri().path().starts_with("/v1/score") {
        bearer_token(req.headers())
    } else {
        None
    };
    if from_header.or(from_bearer).is_some_and(|t| token_matches(&expected, t)) {
        return next.run(req).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "scoring endpoints require x-bastion-api-key"})),
    )
        .into_response()
}

/// Puts `routes` behind the admin guard.
fn admin_routes<S: Clone + Send + Sync + 'static>(routes: Router<S>, auth: AdminAuth) -> Router<S> {
    routes.route_layer(middleware::from_fn_with_state(auth, admin_guard))
}

#[derive(Parser, Debug)]
#[command(name = "bastiond", about = "Bastion Rust ONNX + Envoy ext_authz Sidecar")]
struct Cli {
    /// Path to model bundle directory (containing manifest.json, *.onnx, tokenizer.json)
    #[arg(long, default_value = "models/bastion/onnx")]
    bundle: PathBuf,
    /// Encoder precision: "default" or "int8"
    #[arg(long, default_value = "default")]
    precision: String,
    /// Intra-op CPU threads per ONNX Runtime session
    #[arg(long, default_value_t = 4)]
    threads: usize,
    /// Number of parallel ONNX Runtime worker sessions
    #[arg(long, default_value_t = 1)]
    workers: usize,
    /// HTTP bind port for REST / OCSF / Envoy HTTP ext_authz / Prometheus /metrics
    #[arg(long, default_value_t = 8080)]
    http_port: u16,
    /// gRPC bind port for Envoy v3 External Authorization
    #[arg(long, default_value_t = 50051)]
    grpc_port: u16,
    /// Skip SHA-256 verification on startup
    #[arg(long, default_value_t = false)]
    skip_sha256: bool,
    /// Run built-in latency and throughput benchmark and print JSON, then exit
    #[arg(long, default_value_t = false)]
    bench: bool,
    /// Number of iterations for --bench
    #[arg(long, default_value_t = 120)]
    bench_iters: usize,
    /// Offline batch-score a JSONL file of ScoreEventRequest events (zero sockets, multi-worker)
    #[arg(long)]
    eval_jsonl: Option<PathBuf>,
    /// Output JSONL file path for --eval-jsonl decisions
    #[arg(long)]
    eval_out: Option<PathBuf>,
    /// Route --eval-jsonl raw HTTP records through Envoy ext_authz header/body reconstruction
    #[arg(long, default_value_t = false)]
    eval_envoy: bool,
    /// Optional JSON file configuring multiple alert hooks (webhooks, jsonl sinks)
    #[arg(long)]
    hooks_config: Option<PathBuf>,
    /// Webhook URL to dispatch alert payloads to (repeatable)
    #[arg(long = "webhook-url")]
    webhook_urls: Vec<String>,
    /// HMAC-SHA256 signing secret for --webhook-url
    #[arg(long)]
    webhook_secret: Option<String>,
    /// Payload format for --webhook-url: ocsf, decision, slack, or pagerduty
    #[arg(long, default_value = "ocsf")]
    webhook_format: String,
    /// Comma-separated tiers that trigger --webhook-url / --jsonl-output
    #[arg(long, default_value = "auto_block,incident_page")]
    webhook_tiers: String,
    /// Per-entity deduplication cooldown in seconds for --webhook-url
    #[arg(long, default_value_t = 0.0)]
    webhook_cooldown_sec: f64,
    /// Append newline-delimited alert JSON to a file path, stdout, or stderr
    #[arg(long)]
    jsonl_output: Option<String>,
    /// Trust X-Forwarded-For leftmost hop and X-Tenant-Id / X-Actor-Id from upstream proxy
    #[arg(long, default_value_t = false)]
    trust_forwarded_headers: bool,
    /// Address the HTTP and gRPC listeners bind to
    #[arg(long, default_value = "0.0.0.0")]
    bind: IpAddr,
    /// Bearer token for /v1/feedback, /v1/hooks and /v1/hooks/test. Prefer the
    /// BASTION_ADMIN_TOKEN environment variable, which keeps it out of the process list.
    /// Without a token those endpoints answer loopback peers only.
    #[arg(long)]
    admin_token: Option<String>,
    /// Observe-only rollout: score and alert as usual, but never deny in ext_authz.
    /// Would-be denials are counted in bastion_shadow_would_block_total.
    #[arg(long, default_value_t = false)]
    shadow: bool,
    /// Seconds an allowlist entry created by false-positive feedback lasts (0 = until removed)
    #[arg(long, default_value_t = DEFAULT_ALLOWLIST_TTL_SEC)]
    allowlist_ttl_sec: f64,
    /// Maximum allowlist entries per tenant created by feedback (0 = feedback never allowlists)
    #[arg(long, default_value_t = DEFAULT_ALLOWLIST_MAX_PER_TENANT)]
    allowlist_max: usize,
    /// ext_authz action for the verify tier: allow, tag, throttle, challenge or deny
    #[arg(long, default_value = "allow")]
    on_verify: Action,
    /// ext_authz action for the incident_page tier
    #[arg(long, default_value = "allow")]
    on_incident_page: Action,
    /// ext_authz action for the auto_block tier
    #[arg(long, default_value = "deny")]
    on_auto_block: Action,
    /// Requests a minute a client may still make while its tier maps to `throttle`
    #[arg(long, default_value_t = 30)]
    throttle_per_min: u32,
    /// Page the `challenge` action redirects to (302, with `return_to=<original path>`)
    #[arg(long)]
    challenge_url: Option<String>,
    /// Token required in `x-bastion-api-key` on /v1/score*, /v1/envoy/ext_authz and gRPC Check.
    /// Prefer the BASTION_API_TOKEN environment variable. Unset = scoring is unauthenticated.
    #[arg(long)]
    api_token: Option<String>,
    /// Keep per-tenant state across restarts in this file: loaded at start, saved every
    /// --state-save-interval-sec and on shutdown
    #[arg(long)]
    state_file: Option<PathBuf>,
    /// Seconds between state saves (0 = only on shutdown)
    #[arg(long, default_value_t = 60)]
    state_save_interval_sec: u64,
    /// Share feedback allowlists and threshold offsets across replicas through Redis
    /// (e.g. redis://redis:6379/0). Prefer the BASTION_REDIS_URL environment variable.
    #[arg(long)]
    redis_url: Option<String>,
    /// Key prefix for shared decisions in Redis
    #[arg(long, default_value = "bastion")]
    redis_prefix: String,
    /// Seconds between refreshes of shared decisions from Redis
    #[arg(long, default_value_t = 2)]
    redis_sync_sec: u64,
}

#[derive(Deserialize)]
struct BatchRequest {
    events: Vec<ScoreEventRequest>,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Deserialize)]
struct FeedbackRequest {
    #[serde(default = "default_tenant")]
    tenant_id: String,
    #[serde(default = "default_surface", alias = "stratum")]
    surface: String,
    #[serde(default = "default_true")]
    is_false_positive: bool,
    entity_id: Option<String>,
}

fn default_tenant() -> String {
    "default".to_string()
}
fn default_surface() -> String {
    "http_waf".to_string()
}
fn default_true() -> bool {
    true
}

async fn healthz(State(st): State<AppState>) -> Json<serde_json::Value> {
    let mut health = st.sidecar.health_json();
    if let Some(obj) = health.as_object_mut() {
        obj.insert("enforcement".to_string(), serde_json::json!(st.enforcement.mode()));
        obj.insert("response_policy".to_string(), serde_json::json!(st.enforcement.policy.describe()));
        obj.insert("admin_auth".to_string(), serde_json::json!(st.admin_mode));
        obj.insert(
            "api_auth".to_string(),
            serde_json::json!(if st.api_token.is_some() { "token" } else { "none" }),
        );
        obj.insert("shared_decisions".to_string(), serde_json::json!(st.shared.is_some()));
        obj.insert("state_file".to_string(), serde_json::json!(st.state_file));
    }
    Json(health)
}

async fn metrics(State(st): State<AppState>) -> Response {
    let mut body = st.sidecar.prometheus_metrics();
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(&st.enforcement.prometheus_lines());
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

async fn score_one(
    State(st): State<AppState>,
    Json(req): Json<ScoreEventRequest>,
) -> Response {
    let want_ocsf = req.format.as_deref() == Some("ocsf");
    let sc = Arc::clone(&st.sidecar);
    match tokio::task::spawn_blocking(move || sc.score_event(&req)).await {
        Ok(Ok(dec)) => {
            if want_ocsf {
                Json(dec.to_ocsf_finding()).into_response()
            } else {
                Json(serde_json::to_value(dec).unwrap_or_else(|_| serde_json::json!({}))).into_response()
            }
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

async fn score_batch(
    State(st): State<AppState>,
    Json(req): Json<BatchRequest>,
) -> Response {
    if req.events.len() > MAX_BATCH_EVENTS {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("batch exceeds maximum of {} events", MAX_BATCH_EVENTS)
            })),
        )
            .into_response();
    }
    let want_ocsf = req.format.as_deref() == Some("ocsf");
    let sc = Arc::clone(&st.sidecar);
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<serde_json::Value>> {
        let decs = sc.score_events_batch(&req.events)?;
        let mut out = Vec::with_capacity(decs.len());
        for dec in decs {
            if want_ocsf {
                out.push(dec.to_ocsf_finding());
            } else {
                out.push(serde_json::to_value(dec)?);
            }
        }
        Ok(out)
    })
    .await;
    match res {
        Ok(Ok(decs)) => Json(serde_json::json!({"decisions": decs})).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

async fn envoy_http_authz(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let method = headers
        .get("x-original-method")
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "POST".to_string());
    let uri = headers
        .get("x-original-uri")
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/".to_string());
    let actor = headers
        .get("x-forwarded-for")
        .and_then(|v| extract_xff_actor(&String::from_utf8_lossy(v.as_bytes()), st.trust_forwarded_headers))
        .or_else(|| {
            if st.trust_forwarded_headers {
                headers
                    .get("x-actor-id")
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "envoy-client".to_string());
    let tenant = if st.trust_forwarded_headers {
        headers
            .get("x-tenant-id")
            .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string())
    } else {
        "default".to_string()
    };
    let entity_key = format!("{}|{}", tenant, actor);
    let owned_hdrs: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| k.as_str() != API_KEY_HEADER)
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let hdr_pairs: Vec<(&str, &str)> = owned_hdrs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let body_str = String::from_utf8_lossy(&body);
    let raw = build_envoy_raw_http(&method, &uri, hdr_pairs, &body_str);
    let req = ScoreEventRequest {
        raw,
        entity_id: actor,
        tenant_id: tenant,
        surface: "http_waf".to_string(),
        target_id: None,
        ts: None,
        http_status: None,
        entity_role: "external_ip".to_string(),
        asset_criticality: 0.7,
        route_expected_prose: false,
        format: None,
    };
    let sc = Arc::clone(&st.sidecar);
    match tokio::task::spawn_blocking(move || sc.score_event(&req)).await {
        Ok(Ok(dec)) => {
            let out = st.enforcement.decide(&dec.tier, &entity_key, &uri, wall_clock_secs());
            let mut resp_headers = HeaderMap::new();
            for (k, v) in &out.headers {
                if let (Ok(name), Ok(val)) = (header::HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                    resp_headers.insert(name, val);
                }
            }
            // Omit internal scores, latency and rule evidence from responses to the client.
            let mut body = serde_json::json!({
                "tier": dec.tier,
                "blocked": out.enforced,
                "action": out.action.as_str(),
            });
            if st.enforcement.shadow && out.would_stop {
                body["shadow"] = serde_json::json!(true);
                body["would_block"] = serde_json::json!(true);
            }
            let status = if out.enforced {
                StatusCode::from_u16(out.status).unwrap_or(StatusCode::FORBIDDEN)
            } else {
                StatusCode::OK
            };
            (status, resp_headers, Json(body)).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response(),
    }
}

#[derive(Deserialize, Default)]
struct TestHookRequest {
    #[serde(default)]
    hook: Option<String>,
    #[serde(default = "default_tenant")]
    tenant_id: String,
}

async fn hooks_status(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(st.sidecar.hooks_status_json())
}

async fn hooks_test(
    State(st): State<AppState>,
    body: Option<Json<TestHookRequest>>,
) -> Json<serde_json::Value> {
    let req = body.map(|b| b.0).unwrap_or_default();
    Json(st.sidecar.emit_test_hook(req.hook.as_deref(), &req.tenant_id))
}

async fn feedback(
    State(st): State<AppState>,
    Json(req): Json<FeedbackRequest>,
) -> Json<serde_json::Value> {
    let res = st.sidecar.record_feedback(
        &req.tenant_id,
        &req.surface,
        req.is_false_positive,
        req.entity_id.as_deref(),
    );
    let mut res = res;
    if let Some(shared) = st.shared.clone() {
        let (tenant, surface, fp, allow) =
            (req.tenant_id.clone(), req.surface.clone(), req.is_false_positive, res["allowlist"].clone());
        let published =
            tokio::task::spawn_blocking(move || shared.publish_feedback(&tenant, &surface, fp, &allow)).await;
        match published {
            Ok(Ok(offset)) => {
                st.sidecar.set_threshold_offset(&req.tenant_id, &req.surface, offset);
                res["threshold_offset"] = serde_json::json!(offset);
                res["shared"] = serde_json::json!("published");
            }
            Ok(Err(e)) => {
                eprintln!("bastiond: shared decisions: publishing feedback failed: {e:#}");
                res["shared"] = serde_json::json!("error");
            }
            Err(e) => {
                eprintln!("bastiond: shared decisions: publishing feedback failed: {e}");
                res["shared"] = serde_json::json!("error");
            }
        }
    }
    eprintln!(
        "audit: feedback tenant={} surface={} false_positive={} allowlist={} shared={}",
        req.tenant_id,
        req.surface,
        req.is_false_positive,
        res["allowlist"],
        res.get("shared").cloned().unwrap_or(serde_json::Value::Null)
    );
    Json(res)
}

fn reconstruct_raw_http_via_envoy(raw: &str) -> String {
    let norm = raw.replace("\r\n", "\n");
    // Preserve CRLF embedded inside the HTTP request line (e.g. URI/header splitting or mail injection
    // placed before `HTTP/1.1`) instead of splitting & silently discarding injected lines!
    let mut all_lines = norm.split('\n');
    let first_raw = all_lines.next().unwrap_or("GET / HTTP/1.1");
    let first_trim = first_raw.trim();
    let first_parts: Vec<&str> = first_trim.split_whitespace().collect();
    if first_parts.len() < 2
        || !matches!(
            first_parts[0],
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT"
        )
    {
        return raw.to_string();
    }
    let mut req_line = first_trim.to_string();
    let mut rest_lines: Vec<&str> = all_lines.collect();
    let mut hdr_start = 0usize;
    if !first_parts
        .last()
        .map(|s| s.starts_with("HTTP/"))
        .unwrap_or(false)
    {
        // Request target had embedded newline(s) before `HTTP/1.x` — re-join with `%0d%0a` until `HTTP/` line!
        for (idx, ln) in rest_lines.iter().enumerate() {
            req_line.push_str("%0d%0a");
            req_line.push_str(ln.trim());
            hdr_start = idx + 1;
            if ln
                .split_whitespace()
                .last()
                .map(|s| s.starts_with("HTTP/"))
                .unwrap_or(false)
            {
                break;
            }
            if idx >= 8 {
                break;
            }
        }
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let method = parts[0];
    let mut uri = if parts.len() >= 3
        && parts.last().map(|s| s.starts_with("HTTP/")).unwrap_or(false)
    {
        parts[1..parts.len() - 1].join(" ")
    } else {
        parts[1..].join(" ")
    };
    let ul = uri.to_ascii_lowercase();
    if ul.starts_with("http://") || ul.starts_with("https://") {
        if let Some((_, after)) = uri.split_once("://") {
            uri = match after.split_once('/') {
                Some((_, rest)) => format!("/{}", rest),
                None => "/".to_string(),
            };
        }
    }
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    let mut body_start = rest_lines.len();
    for (idx, ln) in rest_lines.iter().enumerate().skip(hdr_start) {
        if ln.is_empty() {
            body_start = idx + 1;
            break;
        }
        if let Some((k, v)) = ln.split_once(':') {
            hdrs.push((k.trim(), v.trim()));
        } else {
            hdrs.push(("X-Malformed-Line", ln.trim()));
        }
    }
    let body = if body_start < rest_lines.len() {
        rest_lines[body_start..].join("\n")
    } else {
        String::new()
    };
    let _ = &mut rest_lines;
    build_envoy_raw_http(method, &uri, hdrs, &body)
}

async fn wait_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Parses `bastiond` command-line arguments (the first item is the program name) and runs the
/// server until SIGINT or SIGTERM. `--help` and argument errors print a message and exit.
pub fn run_from_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = Cli::parse_from(args);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(cli))
}

async fn serve(cli: Cli) -> Result<()> {
    let default_dylib = resolve_default_ort_dylib();

    let mut loaded = BastionSidecar::load(
        &cli.bundle,
        &cli.precision,
        cli.threads,
        cli.workers,
        !cli.skip_sha256,
        default_dylib.as_deref(),
    )?;
    loaded.allowlist_ttl_sec = cli.allowlist_ttl_sec;
    loaded.allowlist_max_per_tenant = cli.allowlist_max;
    let sidecar = Arc::new(loaded);

    if cli.bench {
        let rep = sidecar.run_native_benchmark(cli.bench_iters)?;
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(());
    }

    if let Some(ref in_path) = cli.eval_jsonl {
        let f = File::open(in_path)?;
        let reader = BufReader::new(f);
        let mut items: Vec<(String, ScoreEventRequest)> = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let ls = line.trim();
            if ls.is_empty() {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(ls)?;
            let id = v
                .get("id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("row-{}", idx));
            let mut req: ScoreEventRequest = serde_json::from_value(v)?;
            if cli.eval_envoy && (req.surface == "http_waf" || req.surface == "auto") {
                req.raw = reconstruct_raw_http_via_envoy(&req.raw);
            }
            items.push((id, req));
        }

        let n_items = items.len();
        let n_workers = cli.workers.max(1);
        let t_start = Instant::now();
        let fp_before = sidecar
            .fastpath_skips
            .load(std::sync::atomic::Ordering::Relaxed);
        let results: Vec<(String, bastion_core::engine::ScoreDecision)> = if n_workers > 1 && n_items > 1 {
            let chunk_sz = n_items.div_ceil(n_workers);
            let mut all_out: Vec<(String, bastion_core::engine::ScoreDecision)> = Vec::with_capacity(n_items);
            std::thread::scope(|s| -> Result<()> {
                let mut handles = Vec::new();
                for chunk in items.chunks(chunk_sz) {
                    let sc = Arc::clone(&sidecar);
                    handles.push(s.spawn(move || -> Result<Vec<(String, bastion_core::engine::ScoreDecision)>> {
                        let reqs: Vec<ScoreEventRequest> = chunk.iter().map(|(_, r)| r.clone()).collect();
                        let decs = sc.score_events_batch(&reqs)?;
                        Ok(chunk
                            .iter()
                            .zip(decs)
                            .map(|((id, _), d)| (id.clone(), d))
                            .collect())
                    }));
                }
                for h in handles {
                    all_out.extend(h.join().unwrap()?);
                }
                Ok(())
            })?;
            all_out
        } else {
            let reqs: Vec<ScoreEventRequest> = items.iter().map(|(_, r)| r.clone()).collect();
            let decs = sidecar.score_events_batch(&reqs)?;
            items
                .iter()
                .zip(decs)
                .map(|((id, _), d)| (id.clone(), d))
                .collect()
        };
        let elapsed_s = t_start.elapsed().as_secs_f64().max(1e-6);
        let fp_after = sidecar
            .fastpath_skips
            .load(std::sync::atomic::Ordering::Relaxed);
        let lats: Vec<f64> = results.iter().map(|(_, d)| d.latency_ms).collect();
        let (p50, p99) = percentiles(&lats);

        if let Some(ref out_path) = cli.eval_out {
            let mut bw = BufWriter::new(File::create(out_path)?);
            for (id, dec) in &results {
                let row = serde_json::json!({
                    "id": id,
                    "tier": dec.tier,
                    "base_score": dec.base_score,
                    "entity_score": dec.entity_score,
                    "syntax_hit": dec.syntax_hit,
                    "syntax_evidence": dec.syntax_evidence,
                    "latency_ms": dec.latency_ms,
                });
                writeln!(bw, "{}", serde_json::to_string(&row)?)?;
            }
            bw.flush()?;
        }

        let summary = serde_json::json!({
            "n_events": n_items,
            "workers": n_workers,
            "threads_per_worker": cli.threads,
            "precision": cli.precision,
            "envoy_mode": cli.eval_envoy,
            "elapsed_sec": (elapsed_s * 1000.0).round() / 1000.0,
            "throughput_rps": (n_items as f64 / elapsed_s).round(),
            "p50_ms": (p50 * 1000.0).round() / 1000.0,
            "p99_ms": (p99 * 1000.0).round() / 1000.0,
            "fastpath_skips": fp_after - fp_before,
            "fastpath_pct": ((fp_after - fp_before) as f64 * 1000.0 / n_items.max(1) as f64).round() / 10.0,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    let mut hook_configs: Vec<HookConfig> = Vec::new();
    let mut queue_capacity: Option<usize> = None;
    if let Some(ref cfg_path) = cli.hooks_config {
        let loaded = HookDispatcher::load_file(cfg_path)?;
        hook_configs.extend(loaded.hooks);
        queue_capacity = loaded.queue_capacity;
    }
    let cli_tiers: Vec<String> = cli
        .webhook_tiers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let cli_fmt = PayloadFormat::parse(&cli.webhook_format)?;
    for (idx, url) in cli.webhook_urls.iter().enumerate() {
        hook_configs.push(HookConfig {
            name: format!("cli-webhook-{}", idx + 1),
            kind: HookKind::Webhook,
            url: Some(url.clone()),
            path: None,
            format: cli_fmt,
            tiers: cli_tiers.clone(),
            surfaces: Vec::new(),
            tenants: Vec::new(),
            headers: HashMap::new(),
            secret: cli.webhook_secret.clone(),
            routing_key: None,
            timeout_ms: 3000,
            max_retries: 2,
            cooldown_sec: cli.webhook_cooldown_sec,
        });
    }
    if let Some(ref jsonl_path) = cli.jsonl_output {
        hook_configs.push(HookConfig {
            name: "cli-jsonl".to_string(),
            kind: HookKind::Jsonl,
            url: None,
            path: Some(jsonl_path.clone()),
            format: cli_fmt,
            tiers: cli_tiers.clone(),
            surfaces: Vec::new(),
            tenants: Vec::new(),
            headers: HashMap::new(),
            secret: None,
            routing_key: None,
            timeout_ms: 3000,
            max_retries: 0,
            cooldown_sec: 0.0,
        });
    }
    if !hook_configs.is_empty() {
        let dispatcher = Arc::new(HookDispatcher::start(hook_configs, queue_capacity)?);
        sidecar.attach_hooks(dispatcher);
    }

    let admin_auth = AdminAuth::new(
        cli.admin_token
            .clone()
            .or_else(|| std::env::var("BASTION_ADMIN_TOKEN").ok()),
    );
    let policy = ResponsePolicy {
        verify: cli.on_verify,
        incident_page: cli.on_incident_page,
        auto_block: cli.on_auto_block,
        throttle_per_min: cli.throttle_per_min,
        challenge_url: cli.challenge_url.clone(),
    };
    policy.validate().map_err(|e| anyhow::anyhow!("response policy: {e}"))?;
    let enforcement = Enforcement::with_policy(cli.shadow, policy);
    let api_token: Option<Arc<str>> = cli
        .api_token
        .clone()
        .or_else(|| std::env::var("BASTION_API_TOKEN").ok())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .map(Arc::from);

    if let Some(path) = &cli.state_file {
        if path.exists() {
            let rep = sidecar.load_state(path)?;
            eprintln!("bastiond: loaded state from {}: {}", path.display(), rep);
        }
    }
    let shared = match cli.redis_url.clone().or_else(|| std::env::var("BASTION_REDIS_URL").ok()) {
        Some(url) if !url.trim().is_empty() => {
            let shared = SharedDecisions::connect(url.trim(), &cli.redis_prefix)?;
            if let Err(e) = shared.sync_into(&sidecar) {
                eprintln!("bastiond: shared decisions: initial Redis sync failed: {e:#}");
            }
            shared.spawn_sync_thread(Arc::clone(&sidecar), Duration::from_secs(cli.redis_sync_sec.max(1)));
            Some(shared)
        }
        _ => None,
    };

    let app_state = AppState {
        sidecar: Arc::clone(&sidecar),
        trust_forwarded_headers: cli.trust_forwarded_headers,
        enforcement: enforcement.clone(),
        admin_mode: admin_auth.mode(),
        api_token: api_token.clone(),
        shared: shared.clone(),
        state_file: cli.state_file.clone(),
    };
    let data_plane = Router::new()
        .route("/v1/score", post(score_one))
        .route("/v1/score/batch", post(score_batch))
        .route("/v1/envoy/ext_authz", post(envoy_http_authz))
        .route_layer(middleware::from_fn_with_state(api_token.clone(), api_guard));
    let admin = admin_routes(
        Router::new()
            .route("/v1/feedback", post(feedback))
            .route("/v1/hooks", get(hooks_status))
            .route("/v1/hooks/test", post(hooks_test)),
        admin_auth.clone(),
    );
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .merge(data_plane)
        .merge(admin)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(app_state);

    let http_addr = SocketAddr::new(cli.bind, cli.http_port);
    let grpc_addr = SocketAddr::new(cli.bind, cli.grpc_port);
    let grpc_svc = EnvoyAuthzService::with_options(
        Arc::clone(&sidecar),
        cli.trust_forwarded_headers,
        enforcement.clone(),
        api_token.clone(),
    );

    eprintln!(
        "bastiond ({}, workers={}, threads={}, hooks={}) | HTTP={} | Envoy ext_authz gRPC={} | enforcement={} ({}) | admin auth={} | api auth={} | state file={} | shared decisions={}",
        cli.precision,
        cli.workers,
        cli.threads,
        sidecar.hooks_status_json()["configured"],
        http_addr,
        grpc_addr,
        enforcement.mode(),
        enforcement.policy.describe(),
        admin_auth.mode(),
        if api_token.is_some() { "token" } else { "none" },
        cli.state_file.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "none".to_string()),
        if shared.is_some() { "redis" } else { "off" },
    );
    if enforcement.shadow {
        eprintln!("bastiond: shadow mode: ext_authz never denies; would-be denials are counted in bastion_shadow_would_block_total");
    }
    if admin_auth.token.is_none() && !is_loopback(cli.bind) {
        eprintln!("bastiond: no admin token set: /v1/feedback and /v1/hooks* answer loopback peers only");
    }

    let (shutdown_tx, mut shutdown_rx_http) = tokio::sync::watch::channel(false);
    let mut shutdown_rx_grpc = shutdown_tx.subscribe();
    tokio::spawn(async move {
        wait_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });
    if let (Some(path), true) = (cli.state_file.clone(), cli.state_save_interval_sec > 0) {
        let sc = Arc::clone(&sidecar);
        let every = Duration::from_secs(cli.state_save_interval_sec);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                let (sc, path) = (Arc::clone(&sc), path.clone());
                match tokio::task::spawn_blocking(move || sc.save_state(&path)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => eprintln!("bastiond: periodic state save failed: {e:#}"),
                    Err(e) => eprintln!("bastiond: periodic state save failed: {e}"),
                }
            }
        });
    }

    let http_listener = tokio::net::TcpListener::bind(http_addr).await?;
    let http_fut = axum::serve(
        http_listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx_http.changed().await;
    });
    let grpc_fut = tonic::transport::Server::builder()
        .concurrency_limit_per_connection(256)
        .timeout(Duration::from_secs(30))
        .add_service(grpc_svc)
        .serve_with_shutdown(grpc_addr, async move {
            let _ = shutdown_rx_grpc.changed().await;
        });

    let serve_res = tokio::try_join!(
        async { http_fut.await.map_err(anyhow::Error::from) },
        async { grpc_fut.await.map_err(anyhow::Error::from) },
    );
    sidecar.shutdown_hooks(Duration::from_secs(5)).await;
    if let Some(path) = &cli.state_file {
        match sidecar.save_state(path) {
            Ok(rep) => eprintln!("bastiond: saved state to {}: {}", path.display(), rep),
            Err(e) => eprintln!("bastiond: saving state on shutdown failed: {e:#}"),
        }
    }
    serve_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    fn guarded(token: Option<&str>) -> Router {
        admin_routes(
            Router::new()
                .route("/v1/feedback", post(|| async { "ok" }))
                .route("/v1/hooks", get(|| async { "ok" })),
            AdminAuth::new(token.map(str::to_string)),
        )
    }

    async fn call(app: Router, path: &str, peer: Option<&str>, auth: Option<&str>) -> Response {
        let method = if path == "/v1/hooks" { "GET" } else { "POST" };
        let mut b = axum::http::Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        if let Some(p) = peer {
            b = b.extension(ConnectInfo(p.parse::<SocketAddr>().unwrap()));
        }
        app.oneshot(b.body(Body::empty()).unwrap()).await.unwrap()
    }

    fn data_plane(token: Option<&str>) -> Router {
        Router::new()
            .route("/v1/score", post(|| async { "ok" }))
            .route("/v1/envoy/ext_authz", post(|| async { "ok" }))
            .route_layer(middleware::from_fn_with_state(token.map(Arc::<str>::from), api_guard))
    }

    async fn data_call(app: Router, path: &str, hdr: Option<(&str, &str)>) -> StatusCode {
        let mut b = axum::http::Request::builder().method("POST").uri(path);
        if let Some((k, v)) = hdr {
            b = b.header(k, v);
        }
        app.oneshot(b.body(Body::empty()).unwrap()).await.unwrap().status()
    }

    #[tokio::test]
    async fn scoring_is_open_without_api_token_and_guarded_with_one() {
        assert_eq!(data_call(data_plane(None), "/v1/score", None).await, StatusCode::OK);
        let key = Some((API_KEY_HEADER, "k3y"));
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/score", None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/score", Some((API_KEY_HEADER, "nope"))).await, StatusCode::UNAUTHORIZED);
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/score", key).await, StatusCode::OK);
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/envoy/ext_authz", key).await, StatusCode::OK);
        // Bearer works for direct scoring calls but not ext_authz, where Authorization is the client's own header.
        let bearer = Some(("authorization", "Bearer k3y"));
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/score", bearer).await, StatusCode::OK);
        assert_eq!(data_call(data_plane(Some("k3y")), "/v1/envoy/ext_authz", bearer).await, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_without_token_serves_loopback_only() {
        for peer in ["127.0.0.1:5000", "[::1]:5000", "[::ffff:127.0.0.1]:5000"] {
            let r = call(guarded(None), "/v1/feedback", Some(peer), None).await;
            assert_eq!(r.status(), StatusCode::OK, "peer {peer}");
        }
        for peer in ["172.17.0.1:5000", "10.0.0.7:5000", "[::ffff:10.0.0.7]:5000"] {
            let r = call(guarded(None), "/v1/feedback", Some(peer), None).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "peer {peer}");
        }
        // Without peer information the guard fails closed.
        let r = call(guarded(None), "/v1/hooks", None, None).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_with_token_requires_matching_bearer() {
        let remote = Some("203.0.113.9:4000");
        let r = call(guarded(Some("s3cret")), "/v1/feedback", remote, None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers().get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
        let r = call(guarded(Some("s3cret")), "/v1/feedback", remote, Some("Bearer wrong")).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // A token is required even from loopback once one is configured.
        let r = call(guarded(Some("s3cret")), "/v1/hooks", Some("127.0.0.1:1"), None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let r = call(guarded(Some("s3cret")), "/v1/feedback", remote, Some("bearer s3cret")).await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[test]
    fn blank_token_counts_as_unset() {
        assert_eq!(AdminAuth::new(Some("   ".to_string())).mode(), "loopback_only");
        assert_eq!(AdminAuth::new(None).mode(), "loopback_only");
        assert_eq!(AdminAuth::new(Some("t".to_string())).mode(), "token");
    }

    #[test]
    fn bearer_parsing_and_token_comparison() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer_token(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer_token(&h), None);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer  abc "));
        assert_eq!(bearer_token(&h), Some("abc"));
        assert!(token_matches("abc", "abc"));
        assert!(!token_matches("abc", "abd"));
        assert!(!token_matches("abc", "abcd"));
        assert!(!token_matches("abc", ""));
    }
}
