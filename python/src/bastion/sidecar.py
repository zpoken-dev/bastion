"""Python API for the Bastion engine.

Everything here runs the Rust core (`bastion._native`); scoring releases the GIL, so Python threads
can score in parallel. ONNX Runtime is loaded from the `onnxruntime` package's bundled library
unless `ORT_DYLIB_PATH` points elsewhere.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bastion import _native

__all__ = [
    "Decision",
    "Detectors",
    "Evidence",
    "Sidecar",
    "SyntaxVerdict",
    "find_onnxruntime_library",
    "serve",
]


def find_onnxruntime_library() -> str | None:
    """Returns the ONNX Runtime shared library to load: `ORT_DYLIB_PATH` if set, else the one
    shipped inside the installed `onnxruntime` wheel, else None."""
    env = os.environ.get("ORT_DYLIB_PATH")
    if env:
        return env
    try:
        import onnxruntime
    except ImportError:
        return None
    capi = Path(onnxruntime.__file__).parent / "capi"
    for pattern in ("libonnxruntime.so.*", "libonnxruntime.*.dylib", "libonnxruntime.dylib", "onnxruntime.dll"):
        hits = sorted(capi.glob(pattern))
        if hits:
            return str(hits[-1])
    return None


def _ensure_ort_env() -> None:
    if not os.environ.get("ORT_DYLIB_PATH"):
        lib = find_onnxruntime_library()
        if lib:
            os.environ["ORT_DYLIB_PATH"] = lib


@dataclass(frozen=True)
class Evidence:
    ts: float
    surface: str
    event_score: float
    entity_score: float
    delta_score: float
    top_stage: str
    syntax_evidence: str


@dataclass(frozen=True)
class Decision:
    """One scoring decision. `tier` is allow, watch, verify, incident_page, auto_block or allowlisted."""

    tenant_id: str
    entity_id: str
    target_id: str
    ts: float
    dt_sec: float
    surface: str
    tier: str
    event_score: float
    entity_score: float
    target_entity_score: float
    base_score: float
    syntax_hit: bool
    syntax_evidence: str
    latency_ms: float
    active_stages: list[tuple[str, float]] = field(default_factory=list)
    top_evidence: list[Evidence] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.tier == "auto_block"

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Decision:
        known = {f for f in cls.__dataclass_fields__}
        kw = {k: v for k, v in d.items() if k in known}
        kw["active_stages"] = [(str(n), float(s)) for n, s in d.get("active_stages", [])]
        kw["top_evidence"] = [Evidence(**e) for e in d.get("top_evidence", [])]
        return cls(**kw)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SyntaxVerdict:
    hit: bool
    evidence: str
    sql_in_prose: bool
    stage_flags: list[float]


def _event(raw: str, **kw: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {"raw": raw}
    for k, v in kw.items():
        if v is not None:
            ev[k] = v
    return ev


class Sidecar:
    """A loaded model bundle plus its per-tenant, per-entity state."""

    def __init__(
        self,
        bundle_dir: str | os.PathLike[str],
        *,
        precision: str = "default",
        threads: int = 1,
        workers: int = 1,
        verify_sha256: bool = True,
        ort_dylib: str | os.PathLike[str] | None = None,
        allowlist_ttl_sec: float | None = None,
        allowlist_max: int | None = None,
    ) -> None:
        dylib = str(ort_dylib) if ort_dylib is not None else find_onnxruntime_library()
        self._native = _native.Sidecar(
            str(bundle_dir),
            precision=precision,
            threads=threads,
            workers=workers,
            verify_sha256=verify_sha256,
            ort_dylib=dylib,
            allowlist_ttl_sec=allowlist_ttl_sec,
            allowlist_max=allowlist_max,
        )

    def score(
        self,
        raw: str,
        *,
        tenant_id: str = "default",
        entity_id: str = "anon",
        surface: str = "auto",
        target_id: str | None = None,
        ts: float | None = None,
        http_status: int | None = None,
        entity_role: str | None = None,
        asset_criticality: float | None = None,
        route_expected_prose: bool = False,
    ) -> Decision:
        ev = _event(
            raw,
            tenant_id=tenant_id,
            entity_id=entity_id,
            surface=surface,
            target_id=target_id,
            ts=ts,
            http_status=http_status,
            entity_role=entity_role,
            asset_criticality=asset_criticality,
            route_expected_prose=route_expected_prose,
        )
        return Decision.from_dict(json.loads(self._native.score_json(json.dumps(ev))))

    def score_batch(self, events: Iterable[Mapping[str, Any]]) -> list[Decision]:
        """Scores events given as `/v1/score` request dicts, keeping per-entity order."""
        out = json.loads(self._native.score_batch_json(json.dumps(list(events))))
        return [Decision.from_dict(d) for d in out]

    def score_ocsf(self, raw: str, **kw: Any) -> dict[str, Any]:
        """Scores one event and returns it as an OCSF Detection Finding (class 2004)."""
        return json.loads(self._native.score_ocsf_json(json.dumps(_event(raw, **kw))))

    def record_feedback(
        self,
        *,
        tenant_id: str = "default",
        surface: str = "http_waf",
        is_false_positive: bool = True,
        entity_id: str | None = None,
    ) -> dict[str, Any]:
        return json.loads(self._native.record_feedback_json(tenant_id, surface, is_false_positive, entity_id))

    def health(self) -> dict[str, Any]:
        return json.loads(self._native.health_json())

    def save_state(self, path: str | os.PathLike[str]) -> dict[str, Any]:
        """Saves per-tenant state (entity state, allowlists, threshold offsets) atomically."""
        return json.loads(self._native.save_state_json(str(path)))

    def load_state(self, path: str | os.PathLike[str]) -> dict[str, Any]:
        """Replaces per-tenant state with a file written by `save_state`. State from a different
        model keeps only the analyst decisions (allowlists, offsets)."""
        return json.loads(self._native.load_state_json(str(path)))

    def prometheus_metrics(self) -> str:
        return self._native.prometheus_metrics()


class Detectors:
    """The model-free checks: PII scrubbing, canonicalisation and the exploit-syntax lexers."""

    def __init__(self) -> None:
        self._native = _native.Detectors()

    def scrub_pii(self, text: str) -> str:
        return self._native.scrub_pii(text)

    def canonicalize(self, raw: str) -> str:
        return self._native.canonicalize(raw)

    def detect_surface(self, canonical: str, hint: str = "auto") -> str:
        return self._native.detect_surface(canonical, hint)

    def check(
        self,
        raw: str,
        *,
        canonical: str | None = None,
        surface: str = "http_waf",
        route_expected_prose: bool = False,
    ) -> SyntaxVerdict:
        d = json.loads(self._native.check_syntax_json(raw, canonical, surface, route_expected_prose))
        return SyntaxVerdict(**d)


def serve(argv: Sequence[str] | None = None) -> None:
    """Runs the Bastion server (the same server as the `bastiond` binary) until SIGINT/SIGTERM.
    `argv` takes `bastiond` options, e.g. `["--bundle", "models/bastion/onnx", "--shadow"]`."""
    _ensure_ort_env()
    _native.serve(["bastion serve", *(argv or [])])
