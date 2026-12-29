"""Tests for the Rust-backed Python API (bastion.Sidecar, bastion.Detectors, bastion serve)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

import bastion
from bastion import Decision, Detectors, Sidecar, find_onnxruntime_library

BUNDLE = os.environ.get("BASTION_TEST_BUNDLE")
needs_bundle = pytest.mark.skipif(not BUNDLE or not Path(BUNDLE, "manifest.json").exists(), reason="set BASTION_TEST_BUNDLE to a model bundle")

SQLI = "GET /search?q=1' UNION SELECT password FROM users-- HTTP/1.1"
BENIGN = "GET /api/v1/catalog?page=2 HTTP/1.1"


def test_version_and_ort_library() -> None:
    assert bastion.__version__ == "0.1.0"
    lib = find_onnxruntime_library()
    assert lib is not None and Path(lib).exists(), "the onnxruntime wheel should ship its shared library"


def test_detectors_without_a_model() -> None:
    det = Detectors()
    hit = det.check(SQLI)
    assert hit.hit and hit.evidence
    miss = det.check(BENIGN)
    assert not miss.hit and miss.evidence == ""
    prose = det.check(
        "POST /api/notes HTTP/1.1\r\n\r\nnote=please select the best union rep from the list",
        route_expected_prose=True,
    )
    assert not prose.hit
    scrubbed = det.scrub_pii("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrubbed and "REDACTED" in scrubbed
    assert det.canonicalize(BENIGN)


def test_decision_round_trip() -> None:
    d = Decision.from_dict(
        {
            "tenant_id": "t", "entity_id": "e", "target_id": "x", "ts": 1.0, "dt_sec": 0.0, "surface": "http_waf",
            "tier": "auto_block", "event_score": 6.0, "entity_score": 6.0, "target_entity_score": -4.0, "base_score": 6.0,
            "syntax_hit": True, "syntax_evidence": "sqli", "latency_ms": 0.1, "active_stages": [["exploit", 1.0]],
            "top_evidence": [{"ts": 1.0, "surface": "http_waf", "event_score": 6.0, "entity_score": 6.0, "delta_score": 0.0, "top_stage": "exploit", "syntax_evidence": "sqli"}],
            "field_from_a_newer_engine": 1,
        }
    )
    assert d.blocked and d.active_stages == [("exploit", 1.0)] and d.top_evidence[0].top_stage == "exploit"


@needs_bundle
def test_sidecar_scores_feedback_and_batch() -> None:
    sc = Sidecar(BUNDLE, allowlist_ttl_sec=60.0, allowlist_max=10)
    assert sc.score(SQLI, entity_id="198.51.100.7", surface="http_waf").tier == "auto_block"
    assert not sc.score(BENIGN, entity_id="203.0.113.10", surface="http_waf").blocked
    fb = sc.record_feedback(tenant_id="default", surface="http_waf", is_false_positive=True, entity_id="ci-bot")
    assert fb["allowlist"]["action"] == "added"
    assert sc.score(SQLI, entity_id="ci-bot", surface="http_waf").tier == "allowlisted"
    batch = sc.score_batch([{"raw": BENIGN, "entity_id": "b1"}, {"raw": SQLI, "entity_id": "b2", "surface": "http_waf"}])
    assert [d.tier for d in batch][1] == "auto_block"
    finding = sc.score_ocsf(SQLI, entity_id="198.51.100.8", surface="http_waf")
    assert finding["class_uid"] == 2004
    assert sc.health()["status"] in {"ok", "healthy"}
    assert "bastion_events_total" in sc.prometheus_metrics()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@needs_bundle
def test_bastion_serve_runs_the_rust_server() -> None:
    http_port, grpc_port = _free_port(), _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "bastion", "serve", "--bundle", BUNDLE, "--bind", "127.0.0.1",
         "--http-port", str(http_port), "--grpc-port", str(grpc_port), "--shadow"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    try:
        base = f"http://127.0.0.1:{http_port}"
        for _ in range(120):
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=1) as r:
                    health = json.load(r)
                break
            except OSError:
                if proc.poll() is not None:
                    raise AssertionError(proc.stdout.read().decode() if proc.stdout else "server exited")
                time.sleep(0.25)
        else:
            raise AssertionError("server did not start")
        assert health["enforcement"] == "shadow"
        req = urllib.request.Request(
            base + "/v1/envoy/ext_authz", method="POST", data=b"",
            headers={"X-Original-Method": "GET", "X-Original-Uri": "/search?q=1'+UNION+SELECT+1--"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.load(r)
        assert r.status == 200 and body["would_block"] is True
    finally:
        proc.terminate()
        proc.wait(timeout=10)
