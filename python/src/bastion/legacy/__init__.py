"""The original pure-Python engine inherited from Alderson (deprecated).

Bastion's engine is the Rust core, exposed as `bastion.Sidecar` and `bastion serve`. This package
is kept only while its remaining Python-only features (extra log formats and the shadow-warmup
calibration) are ported to the Rust core, and will be removed after that. It needs the `legacy`
extra: `pip install "bastion[legacy]"`.
"""

from bastion.legacy.canonicalizer import canonicalize_log, scrub_pii
from bastion.legacy.features import CONTEXT_FEATURE_DIM, EventContextMeta, OnlineBaselineTracker
from bastion.legacy.hooks import AlertHook, CallbackHook, HookConfig, HookDispatcher, hmac_sha256_hex
from bastion.legacy.runtime import BastionConfig, BastionDecision, BastionEngine, BastionSidecar, create_http_server
from bastion.legacy.syntax_verifier import SyntaxVerdict, verify_http_syntax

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
