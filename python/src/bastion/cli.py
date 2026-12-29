"""`bastion` command line: `serve`, `pull`, `check`."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence

USAGE = """usage: bastion <command> [options]

commands:
  serve    run the Bastion server (same options as bastiond; see `bastion serve --help`)
  pull     download a model bundle from Hugging Face (see `bastion pull --help`)
  check    run the exploit-syntax lexers on events given as arguments or stdin lines
  version  print the version
"""


def _check(args: Sequence[str]) -> int:
    from bastion.sidecar import Detectors

    det = Detectors()
    lines = list(args) if args else [ln.rstrip("\n") for ln in sys.stdin]
    hits = 0
    for raw in lines:
        if not raw:
            continue
        v = det.check(raw)
        hits += int(v.hit)
        print(json.dumps({"raw": raw[:200], "hit": v.hit, "evidence": v.evidence}))
    return 1 if hits else 0


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "serve":
        from bastion.sidecar import serve

        serve(rest)
        return 0
    if cmd == "pull":
        from bastion import hub

        sys.argv = ["bastion pull", *rest]
        hub.main()
        return 0
    if cmd == "check":
        return _check(rest)
    if cmd == "version":
        from bastion import __version__

        print(__version__)
        return 0
    print(f"bastion: unknown command {cmd!r}\n\n{USAGE}", end="", file=sys.stderr)
    return 2


def serve_main() -> None:
    """Entry point for the `bastion-serve` alias."""
    from bastion.sidecar import serve

    serve(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
