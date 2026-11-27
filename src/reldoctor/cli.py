"""reldoctor CLI: audit built release artifacts before upload."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .doctor import diagnose_dist_dir


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="reldoctor",
        description="Audit wheel + sdist the way PyPI and pip will see them.",
        epilog="examples:\n"
        "  python -m build && reldoctor dist/     audit what you just built\n"
        "  reldoctor dist/ --strict               warnings fail too (release mode)\n"
        "  reldoctor dist/ --pypi                 also check pypi.org for this version\n\n"
        "exit: 0 clean, 1 findings, 2 usage error",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "dist_dir",
        nargs="?",
        default="dist",
        help="directory containing built .whl / .tar.gz files (default: dist)",
    )
    ap.add_argument("--strict", action="store_true", help="warnings also fail")
    ap.add_argument(
        "--pypi",
        action="store_true",
        help="also ask pypi.org whether this version is already published (network; off by default)",
    )
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"reldoctor {__version__}")
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # odd names must not crash on legacy consoles
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    try:
        findings = diagnose_dist_dir(args.dist_dir, pypi=args.pypi)
    except (FileNotFoundError, NotADirectoryError):
        print(
            f"reldoctor: no such directory: {args.dist_dir}\n"
            "  Build first with:  python -m build   (then run: reldoctor dist)",
            file=sys.stderr,
        )
        return 2

    errors = [f for f in findings if f.severity == "error"]
    warns = [f for f in findings if f.severity == "warn"]

    if args.json:
        print(
            json.dumps(
                {
                    "errors": len(errors),
                    "warnings": len(warns),
                    "findings": [f.as_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"{f.severity.upper():5} {f.code:24} {f.message}")
        verdict = "FAIL" if errors or (args.strict and warns) else "PASS"
        print(f"\n{len(errors)} error(s), {len(warns)} warning(s) — {verdict}")

    if errors:
        return 1
    return 1 if args.strict and warns else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
