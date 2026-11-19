"""CLI entry point: python -m qnxprobe <dir> [--json]"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .scan import dumps, format_text, scan_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="qnxprobe",
        description="Static real-time hazard scanner for QNX/embedded C projects.",
    )
    p.add_argument("path", help="file or directory to scan (.c/.h/.cc/.cpp/.hpp)")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    p.add_argument("--fail-on", choices=["error", "warning", "never"], default="never",
                   help="exit non-zero when a finding at this level or above exists (default: never)")
    p.add_argument("--version", action="version", version=f"qnxprobe {__version__}")
    args = p.parse_args(argv)

    try:
        report = scan_path(args.path, as_json=args.json)
    except FileNotFoundError as exc:
        print(f"qnxprobe: no such file or directory: {exc}", file=sys.stderr)
        return 2

    print(dumps(report) if args.json else format_text(report))

    sev = report["summary"]["by_severity"]
    if args.fail_on == "error" and sev.get("error"):
        return 1
    if args.fail_on == "warning" and (sev.get("error") or sev.get("warning")):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
