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
            "# HELP bastion_shadow_mode 1 when ext_authz runs observe-only and never denies\n\
             # TYPE bastion_shadow_mode gauge\n\
             bastion_shadow_mode {}\n\
             # HELP bastion_shadow_would_block_total ext_authz checks that enforcement would have denied\n\
             # TYPE bastion_shadow_would_block_total counter\n\
             bastion_shadow_would_block_total {}\n",
            u8::from(self.shadow),
            self.shadow_would_block.load(Ordering::Relaxed),
        )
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
        assert!(prom.contains("bastion_shadow_mode 1\n"));
        assert!(prom.contains("bastion_shadow_would_block_total 2\n"));
    }
}
