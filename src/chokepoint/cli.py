"""Command line: `chokepoint scan PATH` for local use and CI."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .config import Config
from .diff import split_git_diff
from .findings import Severity
from .report import render
from .scanner import Scanner

FORMATS = {"text": render.text, "json": render.as_json, "sarif": render.sarif}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="chokepoint", description="Scan for leaked secrets, risky dependencies and unsafe model files."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a directory")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--format", choices=[*FORMATS, "markdown"], default="text")
    scan.add_argument("--output", "-o", help="write the report to this file")
    scan.add_argument("--diff", metavar="BASE", help="only scan lines added since this git ref")
    scan.add_argument("--osv", action="store_true", help="look up pinned dependencies in OSV.dev")
    scan.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 at or above this severity")
    args = parser.parse_args(argv)

    root = Path(args.path)
    cfg_file = root / ".chokepoint.toml"
    config = Config.from_toml(cfg_file.read_text()) if cfg_file.exists() else Config()
    if args.osv:
        config.osv = True
    if args.fail_on:
        config.fail_on = Severity.parse(args.fail_on)

    changed = None
    if args.diff:

        def git(*a: str) -> str:
            return subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True, check=True).stdout

        names = [n for n in git("diff", "--name-only", "--diff-filter=d", f"{args.diff}...HEAD").splitlines() if n]
        lines = split_git_diff(git("diff", "-U0", "--no-color", f"{args.diff}...HEAD"))
        # Binary files (model weights) have no hunks: scan them whole.
        changed = {n: (lines.get(n) or None) for n in names}

    result = Scanner(config).scan_path(str(root), changed)
    if args.format == "markdown":
        report = render.markdown(result, fail_on=config.fail_on)
    else:
        report = FORMATS[args.format](result)
    if args.output:
        Path(args.output).write_text(report)
    else:
        print(report)
    worst = result.max_severity()
    return 1 if worst is not None and worst >= config.fail_on else 0


if __name__ == "__main__":
    sys.exit(main())
