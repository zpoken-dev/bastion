"""Bastion: streaming security classifier and Envoy authorization sidecar.

The engine is the Rust core, loaded as the `bastion._native` extension, so Python and the `bastiond`
daemon make the same decisions. Derived from Alderson (Divergent Labs, Apache-2.0); see NOTICE.
"""

from bastion._native import __version__
from bastion.sidecar import (
    Decision,
    Detectors,
    Evidence,
    Sidecar,
    SyntaxVerdict,
    find_onnxruntime_library,
    serve,
)

__all__ = [
    "Decision",
    "Detectors",
    "Evidence",
    "Sidecar",
    "SyntaxVerdict",
    "__version__",
    "find_onnxruntime_library",
    "serve",
]
