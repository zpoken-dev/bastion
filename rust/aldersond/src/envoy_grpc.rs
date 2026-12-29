//! Wire-compatible Envoy External Authorization v3 gRPC service
//! (`envoy.service.auth.v3.Authorization/Check`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use prost::Message;
use tonic::codegen::{http, Body, StdError};
use tonic::{Request, Response, Status};

use crate::engine::{AldersonSidecar, ScoreEventRequest};
use crate::sql_guard::head_tail_utf8;

#[derive(Clone, PartialEq, Message)]
pub struct SocketAddress {
    #[prost(string, tag = "2")]
    pub address: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Address {
    #[prost(message, optional, tag = "1")]
    pub socket_address: Option<SocketAddress>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Peer {
    #[prost(message, optional, tag = "1")]
    pub address: Option<Address>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub method: String,
    #[prost(map = "string, string", tag = "3")]
    pub headers: HashMap<String, String>,
    #[prost(string, tag = "4")]
    pub path: String,
    #[prost(string, tag = "5")]
    pub host: String,
    #[prost(string, tag = "11")]
    pub body: String,
    #[prost(bytes = "vec", tag = "12")]
    pub raw_body: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestAttr {
    #[prost(message, optional, tag = "2")]
    pub http: Option<HttpRequest>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AttributeContext {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Peer>,
    #[prost(message, optional, tag = "4")]
    pub request: Option<RequestAttr>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CheckRequest {
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<AttributeContext>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RpcStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct HeaderValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct HeaderValueOption {
    #[prost(message, optional, tag = "1")]
    pub header: Option<HeaderValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct HttpStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct DeniedHttpResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    #[prost(string, tag = "3")]
    pub body: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct OkHttpResponse {
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum HttpResponse {
    #[prost(message, tag = "2")]
    DeniedResponse(DeniedHttpResponse),
    #[prost(message, tag = "3")]
    OkResponse(OkHttpResponse),
}

#[derive(Clone, PartialEq, Message)]
pub struct CheckResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<RpcStatus>,
    #[prost(oneof = "HttpResponse", tags = "2, 3")]
    pub http_response: Option<HttpResponse>,
}

fn header_has_attack_metachar(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    val.bytes()
        .any(|b| matches!(b, b'\'' | b'"' | b'`' | b'<' | b'>' | b'|' | b'\0' | b'\r' | b'\n'))
        || val.contains("${")
        || val.contains("{{")
        || val.contains("%{")
        || val.contains("$(")
        || val.contains("../")
        || val.contains("..\\")
        || low.contains("union ")
        || low.contains("select ")
        || low.contains("jndi:")
        || low.contains("<script")
        || low.contains("javascript:")
        || low.contains("%2e%2e")
        || low.contains("%00")
        || low.contains("%0a")
        || low.contains("%0d")
}

fn is_safe_id_header(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && !val.contains("..")
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'/' | b',' | b' '))
}

/// Extract client IP from `X-Forwarded-For`:
/// - When `trust_forwarded == false`, take the rightmost non-empty hop (appended by Envoy from
///   the real downstream peer, preventing client-spoofed leftmost XFF entries).
/// - When `trust_forwarded == true`, take the leftmost non-empty hop (behind a trusted CDN/LB).
pub fn extract_xff_actor(xff: &str, trust_forwarded: bool) -> Option<String> {
    let mut hops = xff.split(',').map(str::trim).filter(|s| !s.is_empty());
    let chosen = if trust_forwarded {
        hops.next()
    } else {
        hops.next_back()
    };
    chosen.map(|s| s.to_string())
}

/// Reconstruct an HTTP/1.1 request preserving ALL security-relevant headers
/// (User-Agent, Cookie, Referer, Origin, Host, Content-Type, Transfer-Encoding,
/// Content-Length, Next-Action, X-*, custom headers, plus any boilerplate header
/// carrying attack metacharacters) in deterministic sorted order with up to 128 KB UTF-8-safe body.
pub fn build_envoy_raw_http<'a, I>(
    method: &str,
    path: &str,
    headers: I,
    body: &str,
) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    const SKIP_HEADERS: &[&str] = &[
        "accept",
        "accept-language",
        "accept-encoding",
        "accept-charset",
        "connection",
        "keep-alive",
        "pragma",
        "cache-control",
        "upgrade-insecure-requests",
        "dnt",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
    ];
    let mut collected: Vec<(String, String, String)> = Vec::new();
    for (k, v) in headers {
        let kt = k.trim();
        let kl = kt.to_ascii_lowercase();
        let vs = v.trim();
        if kl.is_empty()
            || vs.is_empty()
            || kl.starts_with(':')
            || kl.starts_with("x-envoy-")
            || matches!(kl.as_str(), "x-original-method" | "x-original-uri")
        {
            continue;
        }
        if matches!(kl.as_str(), "x-tenant-id" | "x-actor-id") && is_safe_id_header(vs) {
            continue;
        }
        if SKIP_HEADERS.contains(&kl.as_str()) && !header_has_attack_metachar(vs) {
            continue;
        }
        collected.push((kl, kt.to_string(), vs.to_string()));
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let hdr_lines: Vec<String> = collected
        .into_iter()
        .map(|(_, k, v)| format!("{}: {}", k, v))
        .collect();
    let mut out = format!("{} {} HTTP/1.1", method, path);
    if !hdr_lines.is_empty() {
        out.push('\n');
        out.push_str(&hdr_lines.join("\n"));
    }
    if !body.is_empty() {
        let safe_body = head_tail_utf8(body, 131_072);
        out.push_str("\n\n");
        out.push_str(&safe_body);
    }
    out
}

/// How `auto_block` decisions are enforced. Shared by the gRPC and HTTP ext_authz paths so
/// both behave the same in shadow mode.
#[derive(Clone, Default)]
pub struct Enforcement {
    /// Observe-only rollout: never deny, but count the checks that would have been denied.
    pub shadow: bool,
    pub shadow_would_block: Arc<AtomicU64>,
}

impl Enforcement {
    pub fn new(shadow: bool) -> Self {
        Self {
            shadow,
            shadow_would_block: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns `(deny, would_block)` for a decision tier and counts shadow-mode would-be denials.
    pub fn outcome(&self, tier: &str) -> (bool, bool) {
        let would_block = tier == "auto_block";
        if would_block && self.shadow {
            self.shadow_would_block.fetch_add(1, Ordering::Relaxed);
        }
        (would_block && !self.shadow, would_block)
    }

    pub fn mode(&self) -> &'static str {
        if self.shadow {
            "shadow"
        } else {
            "enforce"
        }
    }

    pub fn prometheus_lines(&self) -> String {
        format!(
            "# HELP alderson_shadow_mode 1 when ext_authz runs observe-only and never denies\n\
             # TYPE alderson_shadow_mode gauge\n\
             alderson_shadow_mode {}\n\
             # HELP alderson_shadow_would_block_total ext_authz checks that enforcement would have denied\n\
             # TYPE alderson_shadow_would_block_total counter\n\
             alderson_shadow_would_block_total {}\n",
            u8::from(self.shadow),
            self.shadow_would_block.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone)]
pub struct EnvoyAuthzService {
    sidecar: Arc<AldersonSidecar>,
    trust_forwarded_headers: bool,
    enforcement: Enforcement,
}

impl EnvoyAuthzService {
    #[allow(dead_code)]
    pub fn new(sidecar: Arc<AldersonSidecar>) -> Self {
        Self::with_options(sidecar, false, Enforcement::default())
    }

    pub fn with_options(
        sidecar: Arc<AldersonSidecar>,
        trust_forwarded_headers: bool,
        enforcement: Enforcement,
    ) -> Self {
        Self {
            sidecar,
            trust_forwarded_headers,
            enforcement,
        }
    }

    #[allow(clippy::result_large_err)]
    async fn handle_check(&self, req: Request<CheckRequest>) -> Result<Response<CheckResponse>, Status> {
        let cr = req.into_inner();
        let attrs = cr
            .attributes
            .ok_or_else(|| Status::invalid_argument("missing ext_authz attributes"))?;
        let src_ip = attrs
            .source
            .and_then(|s| s.address)
            .and_then(|a| a.socket_address)
            .map(|sa| sa.address)
            .filter(|s| !s.is_empty());
        let http_req = attrs
            .request
            .and_then(|r| r.http)
            .ok_or_else(|| Status::invalid_argument("missing http request attributes"))?;

        let header_get_ci = |target: &str| -> Option<&str> {
            http_req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(target))
                .map(|(_, v)| v.as_str())
        };

        let tenant_id = if self.trust_forwarded_headers {
            header_get_ci("x-tenant-id")
                .filter(|v| is_safe_id_header(v.trim()))
                .map(|v| v.trim().to_string())
                .unwrap_or_else(|| "default".to_string())
        } else {
            "default".to_string()
        };

        let actor_id = if self.trust_forwarded_headers {
            header_get_ci("x-forwarded-for")
                .and_then(|v| extract_xff_actor(v, true))
                .or_else(|| {
                    header_get_ci("x-actor-id")
                        .filter(|v| is_safe_id_header(v.trim()))
                        .map(|v| v.trim().to_string())
                })
                .or(src_ip)
                .unwrap_or_else(|| "envoy-client".to_string())
        } else {
            src_ip
                .or_else(|| {
                    header_get_ci("x-forwarded-for").and_then(|v| extract_xff_actor(v, false))
                })
                .unwrap_or_else(|| "envoy-client".to_string())
        };

        let method = if http_req.method.is_empty() {
            "GET".to_string()
        } else {
            http_req.method
        };
        let path = if http_req.path.is_empty() {
            "/".to_string()
        } else {
            http_req.path
        };
        let body_cow: std::borrow::Cow<'_, str> = if !http_req.body.is_empty() {
            std::borrow::Cow::Borrowed(http_req.body.as_str())
        } else if !http_req.raw_body.is_empty() {
            String::from_utf8_lossy(&http_req.raw_body)
        } else {
            std::borrow::Cow::Borrowed("")
        };
        let mut hdr_pairs: Vec<(&str, &str)> = http_req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if !http_req.host.is_empty()
            && !http_req
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("host"))
        {
            hdr_pairs.push(("host", http_req.host.as_str()));
        }
        let raw_log = build_envoy_raw_http(&method, &path, hdr_pairs, &body_cow);

        let score_req = ScoreEventRequest {
            raw: raw_log,
            entity_id: actor_id,
            tenant_id,
            surface: "http_waf".to_string(),
            target_id: None,
            ts: None,
            http_status: None,
            entity_role: "external_ip".to_string(),
            asset_criticality: 0.7,
            route_expected_prose: false,
            format: None,
        };

        let sidecar = Arc::clone(&self.sidecar);
        let dec = tokio::task::spawn_blocking(move || sidecar.score_event(&score_req))
            .await
            .map_err(|e| Status::internal(format!("worker join error: {}", e)))?
            .map_err(|e| Status::internal(format!("alderson score error: {}", e)))?;

        let (deny, would_block) = self.enforcement.outcome(&dec.tier);
        let resp = if deny {
            // Do NOT leak internal score, latency, or rule evidence to external callers in 403 responses.
            let denied_hdrs = vec![HeaderValueOption {
                header: Some(HeaderValue {
                    key: "x-alderson-tier".to_string(),
                    value: dec.tier.clone(),
                }),
            }];
            CheckResponse {
                status: Some(RpcStatus {
                    code: 7,
                    message: "Request blocked by security policy".to_string(),
                }),
                http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                    status: Some(HttpStatus { code: 403 }),
                    headers: denied_hdrs,
                    body: "Blocked by Alderson Security Sidecar".to_string(),
                })),
            }
        } else {
            let mut ok_hdrs = vec![
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-alderson-tier".to_string(),
                        value: dec.tier.clone(),
                    }),
                },
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-alderson-score".to_string(),
                        value: format!("{:.4}", dec.entity_score),
                    }),
                },
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-alderson-latency-ms".to_string(),
                        value: format!("{:.3}", dec.latency_ms),
                    }),
                },
            ];
            if would_block {
                // Shadow mode: let the request through but tell the upstream it would have been denied.
                ok_hdrs.push(HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-alderson-shadow-would-block".to_string(),
                        value: "true".to_string(),
                    }),
                });
            }
            CheckResponse {
                status: Some(RpcStatus {
                    code: 0,
                    message: "OK".to_string(),
                }),
                http_response: Some(HttpResponse::OkResponse(OkHttpResponse { headers: ok_hdrs })),
            }
        };
        Ok(Response::new(resp))
    }
}

struct CheckUnarySvc(EnvoyAuthzService);

impl tonic::server::UnaryService<CheckRequest> for CheckUnarySvc {
    type Response = CheckResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, request: Request<CheckRequest>) -> Self::Future {
        let svc = self.0.clone();
        Box::pin(async move { svc.handle_check(request).await })
    }
}

impl tonic::server::NamedService for EnvoyAuthzService {
    const NAME: &'static str = "envoy.service.auth.v3.Authorization";
}

impl<B> tower_service::Service<http::Request<B>> for EnvoyAuthzService
where
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::BoxBody>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let path = req.uri().path();
        if path == "/envoy.service.auth.v3.Authorization/Check" {
            let svc = self.clone();
            Box::pin(async move {
                let mut grpc = tonic::server::Grpc::new(tonic::codec::ProstCodec::default());
                Ok(grpc.unary(CheckUnarySvc(svc), req).await)
            })
        } else {
            Box::pin(async move {
                Ok(http::Response::builder()
                    .status(200)
                    .header("grpc-status", "12")
                    .header("content-type", "application/grpc")
                    .body(tonic::body::empty_body())
                    .unwrap())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforce_mode_denies_auto_block_only() {
        let e = Enforcement::new(false);
        assert_eq!(e.outcome("auto_block"), (true, true));
        assert_eq!(e.outcome("incident_page"), (false, false));
        assert_eq!(e.outcome("allow"), (false, false));
        assert_eq!(e.shadow_would_block.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn shadow_mode_never_denies_and_counts_would_blocks() {
        let e = Enforcement::new(true);
        assert_eq!(e.outcome("auto_block"), (false, true));
        assert_eq!(e.outcome("auto_block"), (false, true));
        assert_eq!(e.outcome("verify"), (false, false));
        assert_eq!(e.shadow_would_block.load(Ordering::Relaxed), 2);
        let prom = e.prometheus_lines();
        assert!(prom.contains("alderson_shadow_mode 1\n"));
        assert!(prom.contains("alderson_shadow_would_block_total 2\n"));
    }
}
