//! Wire-compatible Envoy External Authorization v3 gRPC service
//! (`envoy.service.auth.v3.Authorization/Check`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use prost::Message;
use tonic::codegen::{http, Body, StdError};
use tonic::{Request, Response, Status};

use bastion_core::engine::{BastionSidecar, ScoreEventRequest};
use bastion_core::envoy::{build_envoy_raw_http, extract_xff_actor, is_safe_id_header, Enforcement};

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

#[derive(Clone)]
pub struct EnvoyAuthzService {
    sidecar: Arc<BastionSidecar>,
    trust_forwarded_headers: bool,
    enforcement: Enforcement,
}

impl EnvoyAuthzService {
    #[allow(dead_code)]
    pub fn new(sidecar: Arc<BastionSidecar>) -> Self {
        Self::with_options(sidecar, false, Enforcement::default())
    }

    pub fn with_options(
        sidecar: Arc<BastionSidecar>,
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
            .map_err(|e| Status::internal(format!("bastion score error: {}", e)))?;

        let (deny, would_block) = self.enforcement.outcome(&dec.tier);
        let resp = if deny {
            // Do NOT leak internal score, latency, or rule evidence to external callers in 403 responses.
            let denied_hdrs = vec![HeaderValueOption {
                header: Some(HeaderValue {
                    key: "x-bastion-tier".to_string(),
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
                    body: "Blocked by Bastion Security Sidecar".to_string(),
                })),
            }
        } else {
            let mut ok_hdrs = vec![
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-bastion-tier".to_string(),
                        value: dec.tier.clone(),
                    }),
                },
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-bastion-score".to_string(),
                        value: format!("{:.4}", dec.entity_score),
                    }),
                },
                HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-bastion-latency-ms".to_string(),
                        value: format!("{:.3}", dec.latency_ms),
                    }),
                },
            ];
            if would_block {
                // Shadow mode: let the request through but tell the upstream it would have been denied.
                ok_hdrs.push(HeaderValueOption {
                    header: Some(HeaderValue {
                        key: "x-bastion-shadow-would-block".to_string(),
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
