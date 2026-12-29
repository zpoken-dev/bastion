"""Bastion zero-PyTorch ONNX streaming security sidecar."""

from bastion.canonicalizer import canonicalize_log, scrub_pii
from bastion.features import CONTEXT_FEATURE_DIM, EventContextMeta, OnlineBaselineTracker
from bastion.hooks import AlertHook, CallbackHook, HookConfig, HookDispatcher, hmac_sha256_hex
from bastion.runtime import BastionConfig, BastionDecision, BastionEngine, BastionSidecar, create_http_server
from bastion.syntax_verifier import SyntaxVerdict, verify_http_syntax

__all__ = [
    "CONTEXT_FEATURE_DIM",
    "EventContextMeta",
    "OnlineBaselineTracker",
    "AlertHook",
    "CallbackHook",
    "HookConfig",
    "HookDispatcher",
    "BastionConfig",
    "BastionDecision",
    "BastionEngine",
    "BastionSidecar",
    "SyntaxVerdict",
    "canonicalize_log",
    "create_http_server",
    "hmac_sha256_hex",
    "scrub_pii",
    "verify_http_syntax",
]
