//! Envoy request helpers shared by the daemon and the Python bindings: rebuilding a raw
//! HTTP request from ext_authz attributes, picking the client from X-Forwarded-For, and
//! the enforce/shadow decision.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::sql_guard::head_tail_utf8;

pub fn header_has_attack_metachar(val: &str) -> bool {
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

pub fn is_safe_id_header(val: &str) -> bool {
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

/// Constant-time comparison of two secrets (SHA-256 digests compared with XOR-fold).
pub fn token_matches(expected: &str, provided: &str) -> bool {
    use sha2::{Digest, Sha256};
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Seconds since the Unix epoch.
pub fn wall_clock_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// What ext_authz does for a decision tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Let the request through.
    Allow,
    /// Let it through, marked with `x-bastion-action: tag` for the upstream.
    Tag,
    /// Let the entity through at most `throttle_per_min` times a minute, then answer 429.
    Throttle,
    /// Redirect (302) to the challenge page, e.g. a CAPTCHA, with the original path as `return_to`.
    Challenge,
    /// Answer 403.
    Deny,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Tag => "tag",
            Action::Throttle => "throttle",
            Action::Challenge => "challenge",
            Action::Deny => "deny",
        }
    }

    pub const ALL: [Action; 5] = [Action::Allow, Action::Tag, Action::Throttle, Action::Challenge, Action::Deny];
}

impl std::str::FromStr for Action {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Action::Allow),
            "tag" => Ok(Action::Tag),
            "throttle" => Ok(Action::Throttle),
            "challenge" => Ok(Action::Challenge),
            "deny" | "block" => Ok(Action::Deny),
            other => Err(format!("unknown action {other:?} (allow, tag, throttle, challenge, deny)")),
        }
    }
}

/// Which action each tier gets. The default matches classic behaviour: deny `auto_block`, allow the rest.
#[derive(Clone, Debug)]
pub struct ResponsePolicy {
    pub verify: Action,
    pub incident_page: Action,
    pub auto_block: Action,
    /// Requests a minute a throttled entity may still make.
    pub throttle_per_min: u32,
    /// Where `Challenge` redirects to. Required when any tier uses `Challenge`.
    pub challenge_url: Option<String>,
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            verify: Action::Allow,
            incident_page: Action::Allow,
            auto_block: Action::Deny,
            throttle_per_min: 30,
            challenge_url: None,
        }
    }
}

impl ResponsePolicy {
    pub fn action_for(&self, tier: &str) -> Action {
        match tier {
            "auto_block" => self.auto_block,
            "incident_page" => self.incident_page,
            "verify" => self.verify,
            _ => Action::Allow,
        }
    }

    /// Checks the policy is usable; call once at startup.
    pub fn validate(&self) -> Result<(), String> {
        let uses = |a: Action| [self.verify, self.incident_page, self.auto_block].contains(&a);
        if uses(Action::Challenge) && self.challenge_url.as_deref().is_none_or(|u| u.trim().is_empty()) {
            return Err("a tier uses the challenge action, so a challenge URL is required".to_string());
        }
        if uses(Action::Throttle) && self.throttle_per_min == 0 {
            return Err("the throttle action needs a rate above 0 requests a minute".to_string());
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        format!(
            "verify={} incident_page={} auto_block={}",
            self.verify.as_str(),
            self.incident_page.as_str(),
            self.auto_block.as_str()
        )
    }
}

const MAX_THROTTLE_KEYS: usize = 100_000;

/// Per-entity token buckets for the `Throttle` action.
#[derive(Default)]
pub struct Throttle {
    buckets: std::sync::Mutex<std::collections::HashMap<String, (f64, f64)>>,
}

impl Throttle {
    /// Takes one token for `key`. Returns `Ok(())` when allowed, or `Err(retry_after_secs)`.
    pub fn take(&self, key: &str, per_min: u32, now: f64) -> Result<(), u64> {
        let cap = f64::from(per_min.max(1));
        let rate = cap / 60.0;
        let mut map = match self.buckets.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if map.len() >= MAX_THROTTLE_KEYS && !map.contains_key(key) {
            // Buckets that have refilled completely carry no information; drop them first.
            map.retain(|_, (tokens, last)| (*tokens + (now - *last) * rate) < cap);
            if map.len() >= MAX_THROTTLE_KEYS {
                map.clear();
            }
        }
        let entry = map.entry(key.to_string()).or_insert((cap, now));
        let refilled = (entry.0 + (now - entry.1).max(0.0) * rate).min(cap);
        if refilled >= 1.0 {
            *entry = (refilled - 1.0, now);
            Ok(())
        } else {
            *entry = (refilled, now);
            Err(((1.0 - refilled) / rate).ceil().max(1.0) as u64)
        }
    }
}

/// The response ext_authz should give for one decision.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    /// The configured action for the tier.
    pub action: Action,
    /// True when the request is stopped (403, 302 or 429). Always false in shadow mode.
    pub enforced: bool,
    /// True when enforcement would stop the request (shadow mode reports this without enforcing).
    pub would_stop: bool,
    /// HTTP status to answer with when `enforced`.
    pub status: u16,
    /// Headers for the client response (when enforced) or the upstream request (when allowed).
    pub headers: Vec<(String, String)>,
    pub body: &'static str,
}

/// Enforce vs observe-only (shadow) mode plus the per-tier response policy. gRPC and HTTP
/// ext_authz share one instance so both behave the same.
#[derive(Clone, Default)]
pub struct Enforcement {
    /// Observe-only rollout: never stop a request, but count the ones that would have been stopped.
    pub shadow: bool,
    pub policy: ResponsePolicy,
    throttle: Arc<Throttle>,
    /// Shadow-mode checks that enforcement would have stopped (any stopping action).
    pub shadow_would_block: Arc<AtomicU64>,
    /// Requests stopped per action, indexed like `Action::ALL`.
    stopped: Arc<[AtomicU64; 5]>,
}

impl Enforcement {
    pub fn new(shadow: bool) -> Self {
        Self::with_policy(shadow, ResponsePolicy::default())
    }

    pub fn with_policy(shadow: bool, policy: ResponsePolicy) -> Self {
        Self {
            shadow,
            policy,
            throttle: Arc::new(Throttle::default()),
            shadow_would_block: Arc::new(AtomicU64::new(0)),
            stopped: Arc::new(Default::default()),
        }
    }

    /// Decides the response for `tier`; `entity_key` identifies the client for throttling and
    /// `path` is the original request path (for the challenge redirect).
    pub fn decide(&self, tier: &str, entity_key: &str, path: &str, now: f64) -> Outcome {
        let action = self.policy.action_for(tier);
        let mut headers = vec![("x-bastion-tier".to_string(), tier.to_string())];
        let (stops, status, body, extra): (bool, u16, &'static str, Vec<(String, String)>) = match action {
            Action::Allow => (false, 200, "", Vec::new()),
            Action::Tag => (false, 200, "", vec![("x-bastion-action".to_string(), "tag".to_string())]),
            Action::Throttle => match self.throttle.take(entity_key, self.policy.throttle_per_min, now) {
                Ok(()) => (false, 200, "", vec![("x-bastion-action".to_string(), "throttle".to_string())]),
                Err(retry) => (
                    true,
                    429,
                    "Too many requests",
                    vec![
                        ("x-bastion-action".to_string(), "throttle".to_string()),
                        ("retry-after".to_string(), retry.to_string()),
                    ],
                ),
            },
            Action::Challenge => {
                let url = self.policy.challenge_url.as_deref().unwrap_or("/");
                let sep = if url.contains('?') { '&' } else { '?' };
                (
                    true,
                    302,
                    "Verification required",
                    vec![
                        ("x-bastion-action".to_string(), "challenge".to_string()),
                        ("location".to_string(), format!("{url}{sep}return_to={}", percent_encode(path))),
                    ],
                )
            }
            Action::Deny => (true, 403, "Blocked by Bastion", vec![("x-bastion-action".to_string(), "deny".to_string())]),
        };
        if self.shadow {
            if stops {
                self.shadow_would_block.fetch_add(1, Ordering::Relaxed);
                headers.push(("x-bastion-shadow-would-block".to_string(), "true".to_string()));
                headers.push(("x-bastion-shadow-action".to_string(), action.as_str().to_string()));
            }
            return Outcome { action, enforced: false, would_stop: stops, status: 200, headers, body: "" };
        }
        if stops {
            let idx = Action::ALL.iter().position(|a| *a == action).unwrap_or(4);
            self.stopped[idx].fetch_add(1, Ordering::Relaxed);
        }
        headers.extend(extra);
        Outcome { action, enforced: stops, would_stop: stops, status, headers, body }
    }

    pub fn mode(&self) -> &'static str {
        if self.shadow {
            "shadow"
        } else {
            "enforce"
        }
    }

    pub fn prometheus_lines(&self) -> String {
        let mut out = format!(
            "# HELP bastion_shadow_mode 1 when ext_authz runs observe-only and never denies\n\
             # TYPE bastion_shadow_mode gauge\n\
             bastion_shadow_mode {}\n\
             # HELP bastion_shadow_would_block_total ext_authz checks that enforcement would have denied\n\
             # TYPE bastion_shadow_would_block_total counter\n\
             bastion_shadow_would_block_total {}\n\
             # HELP bastion_ext_authz_stopped_total ext_authz requests stopped, by action\n\
             # TYPE bastion_ext_authz_stopped_total counter\n",
            u8::from(self.shadow),
            self.shadow_would_block.load(Ordering::Relaxed),
        );
        for (i, a) in Action::ALL.iter().enumerate() {
            if matches!(a, Action::Throttle | Action::Challenge | Action::Deny) {
                out.push_str(&format!(
                    "bastion_ext_authz_stopped_total{{action=\"{}\"}} {}\n",
                    a.as_str(),
                    self.stopped[i].load(Ordering::Relaxed)
                ));
            }
        }
        out
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_denies_auto_block_only() {
        let e = Enforcement::new(false);
        let o = e.decide("auto_block", "ip", "/", 0.0);
        assert!(o.enforced && o.status == 403 && o.action == Action::Deny);
        for tier in ["incident_page", "verify", "watch", "allow", "allowlisted"] {
            let o = e.decide(tier, "ip", "/", 0.0);
            assert!(!o.enforced && !o.would_stop, "{tier}");
        }
        assert_eq!(e.shadow_would_block.load(Ordering::Relaxed), 0);
        assert!(e.prometheus_lines().contains("bastion_ext_authz_stopped_total{action=\"deny\"} 1\n"));
    }

    #[test]
    fn shadow_mode_never_stops_and_counts_would_blocks() {
        let e = Enforcement::new(true);
        for _ in 0..2 {
            let o = e.decide("auto_block", "ip", "/", 0.0);
            assert!(!o.enforced && o.would_stop && o.status == 200);
            assert!(o.headers.contains(&("x-bastion-shadow-would-block".to_string(), "true".to_string())));
        }
        assert!(!e.decide("verify", "ip", "/", 0.0).would_stop);
        assert_eq!(e.shadow_would_block.load(Ordering::Relaxed), 2);
        let prom = e.prometheus_lines();
        assert!(prom.contains("bastion_shadow_mode 1\n"));
        assert!(prom.contains("bastion_shadow_would_block_total 2\n"));
    }

    #[test]
    fn throttle_lets_a_budget_through_then_answers_429_and_refills() {
        let policy = ResponsePolicy { verify: Action::Throttle, throttle_per_min: 3, ..Default::default() };
        let e = Enforcement::with_policy(false, policy);
        for _ in 0..3 {
            assert!(!e.decide("verify", "10.0.0.1", "/", 100.0).enforced);
        }
        let o = e.decide("verify", "10.0.0.1", "/", 100.0);
        assert_eq!(o.status, 429);
        assert!(o.headers.contains(&("retry-after".to_string(), "20".to_string())));
        assert!(!e.decide("verify", "10.0.0.2", "/", 100.0).enforced, "buckets are per entity");
        assert!(!e.decide("verify", "10.0.0.1", "/", 121.0).enforced, "one token back after 20 s");
    }

    #[test]
    fn challenge_redirects_with_the_original_path() {
        let policy = ResponsePolicy {
            incident_page: Action::Challenge,
            challenge_url: Some("https://example.com/verify".to_string()),
            ..Default::default()
        };
        assert!(policy.validate().is_ok());
        let e = Enforcement::with_policy(false, policy);
        let o = e.decide("incident_page", "ip", "/login?next=/a b", 0.0);
        assert_eq!(o.status, 302);
        assert!(o.headers.contains(&(
            "location".to_string(),
            "https://example.com/verify?return_to=/login%3Fnext%3D/a%20b".to_string()
        )));
        let missing = ResponsePolicy { verify: Action::Challenge, ..Default::default() };
        assert!(missing.validate().is_err());
        assert!("block".parse::<Action>() == Ok(Action::Deny) && "nope".parse::<Action>().is_err());
    }
}
