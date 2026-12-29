"""Download verified Bastion ONNX model bundles from Hugging Face Hub."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from huggingface_hub import snapshot_download


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_bundle_manifest(bundle_dir: Path) -> None:
    """Verify SHA-256 digests listed in `manifest.json` for all bundle artifacts."""
    manifest_p = bundle_dir / "manifest.json"
    if not manifest_p.exists():
        raise FileNotFoundError(f"Downloaded bundle is missing manifest.json: {manifest_p}")
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    digests = manifest.get("sha256")
    if not isinstance(digests, dict) or not digests:
        raise ValueError(f"Bundle manifest {manifest_p} is missing sha256 digests")
    root = bundle_dir.resolve()
    for fname, expected in digests.items():
        if not isinstance(expected, str) or len(expected.strip()) != 64:
            raise ValueError(f"Invalid sha256 entry for {fname} in {manifest_p}")
        fpath = (bundle_dir / str(fname)).resolve()
        try:
            fpath.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"Manifest artifact escapes bundle directory: {fname}") from exc
        if not fpath.exists():
            raise FileNotFoundError(f"Manifest artifact missing after download: {fpath}")
        got = _sha256_file(fpath)
        if got.lower() != expected.strip().lower():
            raise ValueError(f"SHA-256 mismatch for {fpath}: expected {expected} got {got}")


def download_bundle(
    repo_id: str = "divergentlabs/alderson",
    out_dir: str | Path = "models/bastion",
    *,
    revision: str | None = None,
    verify_sha256: bool = True,
) -> Path:
    """Download and verify the `onnx/` model bundle from Hugging Face Hub into `out_dir`."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    snapshot_download(
        repo_id=repo_id,
        revision=revision,
        allow_patterns=["onnx/*"],
        local_dir=str(target),
    )
    bundle_dir = target / "onnx"
    if verify_sha256:
        verify_bundle_manifest(bundle_dir)
    return bundle_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="Download Bastion ONNX bundle from Hugging Face Hub")
    parser.add_argument("--repo", default="divergentlabs/alderson", help="Hugging Face model repository ID")
    parser.add_argument("--revision", default=None, help="Optional git revision / commit SHA / tag to pin")
    parser.add_argument("--out", default="models/bastion", help="Local target directory")
    parser.add_argument("--skip-sha256", action="store_true", help="Skip SHA-256 manifest verification")
    args = parser.parse_args()
    bundle = download_bundle(
        repo_id=args.repo,
        out_dir=args.out,
        revision=args.revision,
        verify_sha256=not args.skip_sha256,
    )
    print(f"Downloaded and verified Bastion ONNX bundle -> {bundle}")


if __name__ == "__main__":
    main()
