"""Non-blocking alert hooks and webhook dispatcher for the Bastion Python sidecar.

Uses the Python standard library only (zero extra dependencies):
- Webhook sink (`type="webhook"`): HTTP/HTTPS POST with OCSF, raw decision, Slack,
  or PagerDuty payloads, HMAC-SHA256 signing, custom headers, retries, and cooldowns.
- JSONL sink (`type="jsonl"`): newline-delimited JSON appended to a file, stdout, or stderr.
- Programmatic hooks via `AlertHook` or `sidecar.add_hook(callback)`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from bastion.legacy.runtime import BastionDecision

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_VALID_FORMATS = {"ocsf", "decision", "slack", "pagerduty"}
_SENSITIVE_HEADER_TOKENS = (
    "auth",
    "token",
    "key",
    "secret",
    "cookie",
    "pass",
    "pwd",
    "cred",
    "session",
    "sig",
    "bearer",
)
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "fd00:ec2::254",
        "instance-data",
    }
)


def _has_unresolved_env(value: str) -> bool:
    return bool(_ENV_VAR_RE.search(value))


def _is_blocked_metadata_host(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in _BLOCKED_METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return ip.is_link_local or str(ip) == "100.100.100.200"
    return ip.is_link_local or str(ip) == "fd00:ec2::254"


def redact_webhook_url(raw: str) -> str:
    try:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme and parsed.hostname:
            port_s = f":{parsed.port}" if parsed.port is not None else ""
            return f"{parsed.scheme}://{parsed.hostname}{port_s}/<redacted>"
    except Exception:
        pass
    return "<redacted>"


def _escape_slack_mrkdwn(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _escape_prom_label(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({msg})", headers, fp)


_WEBHOOK_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def expand_env_vars(value: str) -> str:
    """Expand ${ENV_VAR} placeholders using the current process environment."""

    def _repl(match: re.Match[str]) -> str:
        name = match.group(1)
        return os.environ.get(name, match.group(0))

    return _ENV_VAR_RE.sub(_repl, value)


def hmac_sha256_hex(secret: bytes, message: bytes) -> str:
    """Compute RFC 2104 HMAC-SHA256 hex digest."""
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _normalize_format(fmt: str) -> str:
    clean = (fmt or "ocsf").strip().lower()
    if clean == "json":
        clean = "decision"
    elif clean == "pd":
        clean = "pagerduty"
    if clean not in _VALID_FORMATS:
        raise ValueError(f"Unsupported hook format '{fmt}': expected one of {sorted(_VALID_FORMATS)}")
    return clean


@dataclass
class HookConfig:
    name: str = "hook"
    kind: str = "webhook"  # "webhook" | "jsonl"
    url: str | None = None
    path: str | None = None
    format: str = "ocsf"  # "ocsf" | "decision" | "slack" | "pagerduty"
    tiers: tuple[str, ...] = ("auto_block", "incident_page")
    surfaces: tuple[str, ...] = ()
    tenants: tuple[str, ...] = ()
    headers: dict[str, str] = field(default_factory=dict)
    secret: str | None = None
    routing_key: str | None = None
    timeout_sec: float = 3.0
    max_retries: int = 2
    cooldown_sec: float = 0.0

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> HookConfig:
        kind = str(obj.get("type") or obj.get("kind") or "webhook").strip().lower()
        if kind not in {"webhook", "jsonl"}:
            raise ValueError(f"Unsupported hook type '{kind}': expected 'webhook' or 'jsonl'")
        timeout_sec = float(obj["timeout_sec"]) if "timeout_sec" in obj else float(obj.get("timeout_ms", 3000)) / 1000.0
        tiers_raw = obj.get("tiers", ["auto_block", "incident_page"])
        surfaces_raw = obj.get("surfaces", [])
        tenants_raw = obj.get("tenants", [])
        return cls(
            name=str(obj.get("name", "hook")),
            kind=kind,
            url=str(obj["url"]) if obj.get("url") else None,
            path=str(obj["path"]) if obj.get("path") else None,
            format=_normalize_format(str(obj.get("format", "ocsf"))),
            tiers=tuple(str(x) for x in tiers_raw),
            surfaces=tuple(str(x) for x in surfaces_raw),
            tenants=tuple(str(x) for x in tenants_raw),
            headers={str(k): str(v) for k, v in dict(obj.get("headers", {})).items()},
            secret=str(obj["secret"]) if obj.get("secret") else None,
            routing_key=str(obj["routing_key"]) if obj.get("routing_key") else None,
            timeout_sec=max(0.1, timeout_sec),
            max_retries=max(0, int(obj.get("max_retries", 2))),
            cooldown_sec=max(0.0, float(obj.get("cooldown_sec", 0.0))),
        )


def matches_filters(cfg: HookConfig, decision: BastionDecision) -> bool:
    if cfg.tiers and "*" not in cfg.tiers and decision.tier not in cfg.tiers:
        return False
    if cfg.surfaces and "*" not in cfg.surfaces and decision.surface not in cfg.surfaces:
        return False
    if cfg.tenants and "*" not in cfg.tenants and decision.tenant_id not in cfg.tenants:
        return False
    return True


def format_payload(
    decision: BastionDecision,
    fmt: str,
    routing_key: str | None = None,
) -> dict[str, object]:
    norm = _normalize_format(fmt)
    if norm == "ocsf":
        return decision.to_ocsf_finding()
    if norm == "decision":
        return decision.to_dict()
    if norm == "slack":
        evidence = _escape_slack_mrkdwn(decision.syntax_evidence or "none")
        tier_s = _escape_slack_mrkdwn(decision.tier)
        surf_s = _escape_slack_mrkdwn(decision.surface)
        ent_s = _escape_slack_mrkdwn(decision.entity_id)
        ten_s = _escape_slack_mrkdwn(decision.tenant_id)
        tgt_s = _escape_slack_mrkdwn(decision.target_id)
        return {
            "text": f"[Bastion] {tier_s} on {surf_s} (entity={ent_s}, tenant={ten_s})",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"Bastion Alert: {decision.tier}"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Tenant:*\n{ten_s}"},
                        {"type": "mrkdwn", "text": f"*Entity:*\n{ent_s}"},
                        {"type": "mrkdwn", "text": f"*Surface:*\n{surf_s}"},
                        {"type": "mrkdwn", "text": f"*Target:*\n{tgt_s}"},
                        {"type": "mrkdwn", "text": f"*Score:*\n{decision.entity_score:.3f} ({decision.latency_ms:.2f} ms)"},
                        {"type": "mrkdwn", "text": f"*Evidence:*\n{evidence}"},
                    ],
                },
            ],
        }
    pd_sev = {
        "auto_block": "critical",
        "incident_page": "error",
        "verify": "warning",
    }.get(decision.tier, "info")
    payload: dict[str, object] = {
        "event_action": "trigger",
        "dedup_key": f"bastion:{decision.tenant_id}:{decision.entity_id}:{decision.surface}",
        "payload": {
            "summary": f"Bastion {decision.tier} on {decision.surface} ({decision.entity_id})",
            "source": decision.target_id,
            "severity": pd_sev,
            "component": decision.surface,
            "group": decision.tenant_id,
            "custom_details": decision.to_ocsf_finding(),
        },
    }
    if routing_key:
        payload["routing_key"] = routing_key
    return payload


class AlertHook:
    """Base class for custom in-process alert hooks."""

    name: str = "custom"
    kind: str = "custom"

    def matches(self, decision: BastionDecision) -> bool:
        return decision.tier in {"auto_block", "incident_page"}

    def handle(self, decision: BastionDecision) -> None:
        raise NotImplementedError


class CallbackHook(AlertHook):
    """Wraps a plain Python callable as a filtered alert hook."""

    def __init__(
        self,
        fn: Callable[[BastionDecision], None],
        *,
        name: str = "callback",
        tiers: tuple[str, ...] = ("auto_block", "incident_page"),
        surfaces: tuple[str, ...] = (),
        tenants: tuple[str, ...] = (),
    ) -> None:
        self._fn = fn
        self.name = name
        self.kind = "callback"
        self.tiers = tiers
        self.surfaces = surfaces
        self.tenants = tenants

    def matches(self, decision: BastionDecision) -> bool:
        if self.tiers and "*" not in self.tiers and decision.tier not in self.tiers:
            return False
        if self.surfaces and "*" not in self.surfaces and decision.surface not in self.surfaces:
            return False
        if self.tenants and "*" not in self.tenants and decision.tenant_id not in self.tenants:
            return False
        return True

    def handle(self, decision: BastionDecision) -> None:
        self._fn(decision)


@dataclass
class _HookStats:
    enqueued: int = 0
    delivered: int = 0
    failed: int = 0
    dropped: int = 0
    deduped: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "enqueued": self.enqueued,
            "delivered": self.delivered,
            "failed": self.failed,
            "dropped": self.dropped,
            "deduped": self.deduped,
        }


class _BuiltinWorkerSlot:
    def __init__(self, cfg: HookConfig, queue_capacity: int) -> None:
        self.cfg = cfg
        self.stats = _HookStats()
        self._lock = threading.Lock()
        self._cooldowns: dict[tuple[str, str, str], float] = {}
        self._q: queue.Queue[BastionDecision | None] = queue.Queue(maxsize=queue_capacity)
        self._thread = threading.Thread(
            target=self._run,
            name=f"bastion-hook-{cfg.name}",
            daemon=True,
        )
        self._thread.start()

    def try_enqueue(self, decision: BastionDecision, *, bypass_filters: bool = False) -> bool:
        if not bypass_filters and not matches_filters(self.cfg, decision):
            return False
        if not bypass_filters and self.cfg.cooldown_sec > 0.0:
            key = (decision.tenant_id, decision.entity_id, decision.tier)
            with self._lock:
                prev = self._cooldowns.get(key)
                if prev is not None:
                    dt = decision.ts - prev
                    if 0.0 <= dt < self.cfg.cooldown_sec:
                        self.stats.deduped += 1
                        return False
                if len(self._cooldowns) >= 10_000:
                    now_ts = decision.ts
                    win = self.cfg.cooldown_sec
                    self._cooldowns = {k: ts for k, ts in self._cooldowns.items() if 0.0 <= (now_ts - ts) < win}
                    if len(self._cooldowns) >= 10_000:
                        oldest = sorted(self._cooldowns.items(), key=lambda kv: kv[1])[: len(self._cooldowns) // 2]
                        for old_k, _ in oldest:
                            self._cooldowns.pop(old_k, None)
                self._cooldowns[key] = decision.ts
        try:
            self._q.put_nowait(decision)
            with self._lock:
                self.stats.enqueued += 1
            return True
        except queue.Full:
            with self._lock:
                self.stats.dropped += 1
            return False

    def flush(self, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + max(0.0, timeout)
        while self._q.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)

    def close(self, timeout: float = 2.0) -> None:
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout=timeout)

    def _run(self) -> None:
        while True:
            item = self._q.get()
            try:
                if item is None:
                    return
                ok = self._deliver_webhook(item) if self.cfg.kind == "webhook" else self._deliver_jsonl(item)
                with self._lock:
                    if ok:
                        self.stats.delivered += 1
                    else:
                        self.stats.failed += 1
            except Exception:
                with self._lock:
                    self.stats.failed += 1
            finally:
                self._q.task_done()

    def _deliver_webhook(self, decision: BastionDecision) -> bool:
        assert self.cfg.url is not None
        payload = format_payload(decision, self.cfg.format, routing_key=self.cfg.routing_key)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        ts_str = str(int(time.time()))

        headers: dict[str, str] = {}
        for k, v in self.cfg.headers.items():
            kl = k.lower()
            if kl.startswith("x-bastion-") or kl == "content-type":
                continue
            headers[k] = v
        headers.update(
            {
                "Content-Type": "application/json",
                "User-Agent": "bastion-python/0.1.0",
                "X-Bastion-Event": "alert",
                "X-Bastion-Tier": decision.tier,
                "X-Bastion-Timestamp": ts_str,
            }
        )
        if self.cfg.secret:
            signed = f"{ts_str}.".encode("ascii") + body
            headers["X-Bastion-Signature-256"] = f"sha256={hmac_sha256_hex(self.cfg.secret.encode('utf-8'), signed)}"

        attempts = self.cfg.max_retries + 1
        for attempt in range(attempts):
            req = urllib.request.Request(self.cfg.url, data=body, headers=headers, method="POST")
            retryable = False
            try:
                with _WEBHOOK_OPENER.open(req, timeout=self.cfg.timeout_sec) as resp:
                    if 200 <= resp.status < 300:
                        return True
                    retryable = resp.status == 429 or resp.status >= 500
            except urllib.error.HTTPError as exc:
                retryable = exc.code == 429 or exc.code >= 500
            except Exception:
                retryable = True

            if not retryable or attempt + 1 >= attempts:
                break
            time.sleep(0.15 * (1 << min(attempt, 4)))
        return False

    def _deliver_jsonl(self, decision: BastionDecision) -> bool:
        assert self.cfg.path is not None
        payload = format_payload(decision, self.cfg.format, routing_key=self.cfg.routing_key)
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        if self.cfg.path == "stdout":
            sys.stdout.write(line)
            sys.stdout.flush()
            return True
        if self.cfg.path == "stderr":
            sys.stderr.write(line)
            sys.stderr.flush()
            return True
        with open(self.cfg.path, "a", encoding="utf-8") as fh:
            fh.write(line)
        return True


class _CustomHookSlot:
    def __init__(self, hook: AlertHook) -> None:
        self.hook = hook
        self.stats = _HookStats()
        self._lock = threading.Lock()


class HookDispatcher:
    """Non-blocking fan-out dispatcher for built-in and custom alert hooks."""

    def __init__(
        self,
        configs: list[HookConfig] | None = None,
        *,
        queue_capacity: int = 1024,
    ) -> None:
        self._lock = threading.RLock()
        self._queue_capacity = max(16, int(queue_capacity))
        self._builtin: list[_BuiltinWorkerSlot] = []
        self._custom: list[_CustomHookSlot] = []
        for cfg in configs or []:
            self.add_config(cfg)

    @classmethod
    def from_file(cls, path: str | Path) -> HookDispatcher:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        configs = [HookConfig.from_dict(item) for item in raw.get("hooks", [])]
        cap = int(raw.get("queue_capacity", 1024))
        return cls(configs, queue_capacity=cap)

    def add_config(self, cfg: HookConfig) -> None:
        resolved = HookConfig(
            name=cfg.name if (cfg.name and cfg.name != "hook") else f"{cfg.kind}-{len(self._builtin) + 1}",
            kind=cfg.kind,
            url=expand_env_vars(cfg.url) if cfg.url else None,
            path=expand_env_vars(cfg.path) if cfg.path else None,
            format=_normalize_format(cfg.format),
            tiers=tuple(cfg.tiers),
            surfaces=tuple(cfg.surfaces),
            tenants=tuple(cfg.tenants),
            headers={k: expand_env_vars(v) for k, v in cfg.headers.items()},
            secret=expand_env_vars(cfg.secret) if cfg.secret else None,
            routing_key=expand_env_vars(cfg.routing_key) if cfg.routing_key else None,
            timeout_sec=max(0.1, float(cfg.timeout_sec)),
            max_retries=max(0, int(cfg.max_retries)),
            cooldown_sec=max(0.0, float(cfg.cooldown_sec)),
        )
        if resolved.secret and _has_unresolved_env(resolved.secret):
            raise ValueError(f"Hook '{resolved.name}' secret contains unresolved environment variable placeholder")
        if resolved.routing_key and _has_unresolved_env(resolved.routing_key):
            raise ValueError(f"Hook '{resolved.name}' routing_key contains unresolved environment variable placeholder")
        for hk, hv in resolved.headers.items():
            if _has_unresolved_env(hv):
                raise ValueError(f"Hook '{resolved.name}' header '{hk}' contains unresolved environment variable placeholder")

        allow_metadata = os.environ.get("BASTION_ALLOW_METADATA_WEBHOOKS", "").lower() in {"1", "true"}
        if resolved.kind == "webhook":
            if not resolved.url:
                raise ValueError(f"Webhook hook '{resolved.name}' requires an http:// or https:// url")
            if _has_unresolved_env(resolved.url):
                raise ValueError(f"Webhook hook '{resolved.name}' url contains unresolved environment variable placeholder")
            parsed = urllib.parse.urlparse(resolved.url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError(f"Webhook hook '{resolved.name}' requires an http:// or https:// url with a hostname")
            if not allow_metadata and _is_blocked_metadata_host(parsed.hostname):
                raise ValueError(
                    f"Webhook hook '{resolved.name}' targets blocked cloud metadata / link-local host '{parsed.hostname}'"
                )
        elif resolved.kind == "jsonl":
            if not resolved.path:
                raise ValueError(f"JSONL hook '{resolved.name}' requires a non-empty path")
            if resolved.path not in {"stdout", "stderr"}:
                Path(resolved.path).parent.mkdir(parents=True, exist_ok=True)
        else:
            raise ValueError(f"Unsupported hook kind '{resolved.kind}'")

        with self._lock:
            self._builtin.append(_BuiltinWorkerSlot(resolved, self._queue_capacity))

    def add_hook(self, hook: AlertHook | Callable[[BastionDecision], None]) -> None:
        wrapped = hook if isinstance(hook, AlertHook) else CallbackHook(hook)
        with self._lock:
            self._custom.append(_CustomHookSlot(wrapped))

    def emit(self, decision: BastionDecision) -> int:
        return self._emit_filtered(decision, only_hook=None, bypass_filters=False)

    def emit_test(self, hook_name: str | None = None, tenant_id: str = "default") -> dict[str, object]:
        from bastion.legacy.runtime import BastionDecision

        now_ts = time.time()
        synthetic = BastionDecision(
            entity_id="bastion-hook-test",
            target_id="route:/v1/hooks/test",
            ts=now_ts,
            dt_sec=0.0,
            surface="http_waf",
            stratum="http:POST:test@cold",
            template_key="POST /v1/hooks/test",
            tier="auto_block",
            event_score=4.2,
            entity_score=4.2,
            target_entity_score=0.0,
            base_score=4.2,
            tail_p=1e-4,
            evidence_factor=50.0,
            entity_risk=50.0,
            distinct_templates=1,
            target_suspicious_actors=0,
            distributed_fanin_alert=False,
            syntax_hit=True,
            syntax_evidence="hook_connectivity_test",
            active_stages=[("initial_access", 0.99)],
            baseline_distance=0.0,
            shadow_mode=False,
            latency_ms=0.0,
            tenant_id=tenant_id,
        )
        n = self._emit_filtered(synthetic, only_hook=hook_name, bypass_filters=True)
        return {"status": "dispatched", "dispatched_hooks": n, "tenant_id": tenant_id, "ts": now_ts}

    def _emit_filtered(
        self,
        decision: BastionDecision,
        *,
        only_hook: str | None,
        bypass_filters: bool,
    ) -> int:
        dispatched = 0
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)

        for slot in builtin:
            if only_hook and slot.cfg.name != only_hook:
                continue
            if slot.try_enqueue(decision, bypass_filters=bypass_filters):
                dispatched += 1

        for cslot in custom:
            if only_hook and cslot.hook.name != only_hook:
                continue
            if not bypass_filters and not cslot.hook.matches(decision):
                continue
            with cslot._lock:
                cslot.stats.enqueued += 1
            try:
                cslot.hook.handle(decision)
                with cslot._lock:
                    cslot.stats.delivered += 1
                dispatched += 1
            except Exception:
                with cslot._lock:
                    cslot.stats.failed += 1

        return dispatched

    def flush(self, timeout: float = 5.0) -> None:
        with self._lock:
            builtin = list(self._builtin)
        for slot in builtin:
            slot.flush(timeout=timeout)

    def close(self, timeout: float = 2.0) -> None:
        with self._lock:
            builtin = list(self._builtin)
        for slot in builtin:
            slot.close(timeout=timeout)

    def summary_counts(self) -> dict[str, int]:
        delivered = failed = dropped = deduped = 0
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)
        for slot in builtin:
            with slot._lock:
                delivered += slot.stats.delivered
                failed += slot.stats.failed
                dropped += slot.stats.dropped
                deduped += slot.stats.deduped
        for cslot in custom:
            with cslot._lock:
                delivered += cslot.stats.delivered
                failed += cslot.stats.failed
                dropped += cslot.stats.dropped
                deduped += cslot.stats.deduped
        return {
            "configured": len(builtin) + len(custom),
            "delivered": delivered,
            "failed": failed,
            "dropped": dropped,
            "deduped": deduped,
        }

    def status(self) -> dict[str, object]:
        hooks_out: list[dict[str, object]] = []
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)

        for slot in builtin:
            safe_headers = {
                k: ("***" if any(tok in k.lower() for tok in _SENSITIVE_HEADER_TOKENS) else v)
                for k, v in slot.cfg.headers.items()
            }
            target_display = (
                redact_webhook_url(slot.cfg.url)
                if slot.cfg.kind == "webhook" and slot.cfg.url
                else (slot.cfg.path or "")
            )
            with slot._lock:
                stats_dict = slot.stats.to_dict()
            hooks_out.append(
                {
                    "name": slot.cfg.name,
                    "type": slot.cfg.kind,
                    "target": target_display,
                    "format": slot.cfg.format,
                    "tiers": list(slot.cfg.tiers),
                    "surfaces": list(slot.cfg.surfaces),
                    "tenants": list(slot.cfg.tenants),
                    "signed": bool(slot.cfg.secret),
                    "headers": safe_headers,
                    "timeout_sec": slot.cfg.timeout_sec,
                    "timeout_ms": int(round(slot.cfg.timeout_sec * 1000.0)),
                    "max_retries": slot.cfg.max_retries,
                    "cooldown_sec": slot.cfg.cooldown_sec,
                    "stats": stats_dict,
                }
            )
        for cslot in custom:
            with cslot._lock:
                stats_dict = cslot.stats.to_dict()
            hooks_out.append({"name": cslot.hook.name, "type": cslot.hook.kind, "stats": stats_dict})

        totals = self.summary_counts()
        return {
            "configured": totals["configured"],
            "totals": {k: totals[k] for k in ("delivered", "failed", "dropped", "deduped")},
            "hooks": hooks_out,
        }

    def prometheus_lines(self) -> list[str]:
        totals = self.summary_counts()
        lines = [
            "# HELP bastion_hooks_configured Configured alert hooks",
            "# TYPE bastion_hooks_configured gauge",
            f"bastion_hooks_configured {totals['configured']}",
            "# HELP bastion_hook_deliveries_total Hook delivery outcomes",
            "# TYPE bastion_hook_deliveries_total counter",
        ]
        with self._lock:
            builtin = list(self._builtin)
            custom = list(self._custom)
        for slot in builtin:
            name = _escape_prom_label(slot.cfg.name)
            with slot._lock:
                st = slot.stats.to_dict()
            for status in ("delivered", "failed", "dropped", "deduped"):
                lines.append(f'bastion_hook_deliveries_total{{hook="{name}",status="{status}"}} {st[status]}')
        for cslot in custom:
            name = _escape_prom_label(cslot.hook.name)
            with cslot._lock:
                st = cslot.stats.to_dict()
            for status in ("delivered", "failed"):
                lines.append(f'bastion_hook_deliveries_total{{hook="{name}",status="{status}"}} {st[status]}')
        return lines
