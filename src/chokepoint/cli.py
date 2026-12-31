"""Command line: `chokepoint scan PATH` for local use and CI.

Exit codes: 0 when nothing reaches the --fail-on severity, 1 when something
does, 2 for a usage or runtime error (bad path, bad config, git failure).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .config import Config
from .detectors import models
from .diff import parse_numstat_z, split_git_diff
from .findings import Severity
from .report import render
from .scanner import Scanner, ScanResult

FORMATS = {"text": render.text, "json": render.as_json, "sarif": render.sarif}
ALL_FORMATS = [*FORMATS, "markdown"]
CONFIG_NAME = ".chokepoint.toml"

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


class CLIError(Exception):
    """A problem the user can fix; printed without a traceback, exit code 2."""


def _git(root: Path, *args: str) -> str:
    cmd = ["git", "-C", str(root), "-c", "core.quotePath=false", *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False)
    except FileNotFoundError:
        raise CLIError("--diff needs git, and git was not found on PATH") from None
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise CLIError(f"git {args[0]} failed: {detail[-1] if detail else 'exit ' + str(proc.returncode)}")
    return proc.stdout.decode("utf-8", "surrogateescape")


def resolve_base(root: Path, ref: str) -> str:
    """Turn a user-supplied base ref into a commit id, refusing anything that looks like an option."""
    if not ref or ref.startswith("-") or any(c in ref for c in "\0\n\r"):
        raise CLIError(f"invalid --diff base {ref!r}: a git ref cannot start with '-'")
    try:
        return _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").strip()
    except CLIError:
        raise CLIError(
            f"--diff base {ref!r} is not a commit in {root}. "
            "Is this a git repository, and is the base fetched (actions/checkout needs fetch-depth: 0)?"
        ) from None


def changed_files(root: Path, base: str) -> dict[str, set[int] | None]:
    """Files this branch adds or changes since `base`, mapped to the lines it added.

    None means "scan the whole file": binary files and model files, where a
    line diff means nothing. Paths are relative to `root`.
    """
    common = ["diff", "--relative", "--no-color", "--no-ext-diff", "--no-textconv", "-M", "--diff-filter=d"]
    span = f"{base}...HEAD"
    binary = parse_numstat_z(_git(root, *common, "--numstat", "-z", span, "--"))
    patch = _git(root, *common, "-U0", "--src-prefix=a/", "--dst-prefix=b/", span, "--")
    lines = split_git_diff(patch)
    out: dict[str, set[int] | None] = {}
    for path, is_binary in binary.items():
        if is_binary or path.lower().endswith(models.MODEL_EXTENSIONS):
            out[path] = None
        else:
            # A text file with no added lines (pure rename, deletions only)
            # keeps an empty set: model sniffing still sees it, text checks do not.
            out[path] = lines.get(path, set())
    return out


def load_config(root: Path, config_path: str | None, base: str | None, notes: list[str]) -> Config:
    """Read the config. In --diff mode it comes from the base commit, not the branch under review.

    Otherwise a pull request could add `ignore_paths = ["*"]` and wave itself through.
    """
    if config_path:
        try:
            raw = Path(config_path).read_text(encoding="utf-8")
        except OSError as exc:
            raise CLIError(f"cannot read --config {config_path}: {exc.strerror}") from None
        source = config_path
    elif base:
        try:
            raw = _git(root, "show", f"{base}:./{CONFIG_NAME}")
        except CLIError:
            raw = ""
        source = f"{CONFIG_NAME} at the --diff base"
        try:
            head_raw = (root / CONFIG_NAME).read_text(encoding="utf-8")
        except OSError:
            head_raw = ""
        if head_raw.strip() != raw.strip():
            notes.append(f"{CONFIG_NAME} differs on this branch; the base version was used for this scan")
    else:
        cfg_file = root / CONFIG_NAME if root.is_dir() else root.parent / CONFIG_NAME
        if not cfg_file.is_file():
            return Config()
        raw = cfg_file.read_text(encoding="utf-8")
        source = str(cfg_file)
    if not raw.strip():
        return Config()
    try:
        return Config.from_toml(raw)
    except Exception as exc:  # tomllib.TOMLDecodeError, bad severity, wrong types
        raise CLIError(f"invalid config in {source}: {exc}") from None


def apply_baseline(result: ScanResult, baseline_path: str) -> None:
    """Drop findings whose fingerprint is in a previous `--format json` report."""
    try:
        doc = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        known = {f["fingerprint"] for f in doc["findings"] if isinstance(f, dict) and "fingerprint" in f}
    except OSError as exc:
        raise CLIError(f"cannot read --baseline {baseline_path}: {exc.strerror}") from None
    except (ValueError, KeyError, TypeError):
        raise CLIError(f"--baseline {baseline_path} is not a Chokepoint JSON report") from None
    before = len(result.findings)
    result.findings = [f for f in result.findings if f.fingerprint not in known]
    if before != len(result.findings):
        result.errors.append(f"baseline: {before - len(result.findings)} known finding(s) suppressed")


def render_report(fmt: str, result: ScanResult, config: Config) -> str:
    if fmt == "markdown":
        return render.markdown(result, fail_on=config.fail_on, include_notes=True)
    return FORMATS[fmt](result)


def _parse_report_spec(spec: str) -> tuple[str, str]:
    fmt, sep, path = spec.partition(":")
    if not sep or fmt not in ALL_FORMATS or not path:
        raise argparse.ArgumentTypeError(f"expected FORMAT:PATH with FORMAT one of {', '.join(ALL_FORMATS)}")
    return fmt, path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chokepoint",
        description="Scan for leaked secrets, risky dependencies and unsafe model files.",
        epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or runtime error.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a directory or file")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--format", choices=ALL_FORMATS, default="text")
    scan.add_argument("--output", "-o", help="write the report to this file")
    scan.add_argument(
        "--report",
        action="append",
        default=[],
        type=_parse_report_spec,
        metavar="FORMAT:PATH",
        help="also write a report in another format (repeatable), from the same scan",
    )
    scan.add_argument("--diff", metavar="BASE", help="only scan lines added since this git ref")
    scan.add_argument("--config", metavar="FILE", help=f"config file (default: {CONFIG_NAME}; the base commit's with --diff)")
    scan.add_argument("--baseline", metavar="FILE", help="suppress findings listed in an earlier --format json report")
    scan.add_argument("--osv", action="store_true", help="look up pinned dependencies in OSV.dev")
    scan.add_argument("--fail-on", choices=[s.label for s in Severity], help="exit 1 at or above this severity")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except CLIError as exc:
        print(f"chokepoint: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _run(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.exists():
        raise CLIError(f"{root} does not exist")
    if args.diff and not root.is_dir():
        raise CLIError("--diff needs a directory inside a git repository")

    notes: list[str] = []
    base = resolve_base(root, args.diff) if args.diff else None
    config = load_config(root, args.config, base, notes)
    if args.osv:
        config.osv = True
    if args.fail_on:
        config.fail_on = Severity.parse(args.fail_on)

    changed = changed_files(root, base) if base else None
    result = Scanner(config).scan_path(str(root), changed)
    result.errors = notes + result.errors
    if args.baseline:
        apply_baseline(result, args.baseline)

    outputs = [(args.format, args.output), *args.report]
    for fmt, dest in outputs:
        report = render_report(fmt, result, config)
        if dest:
            try:
                Path(dest).write_text(report + "\n", encoding="utf-8")
            except OSError as exc:
                raise CLIError(f"cannot write {dest}: {exc.strerror}") from None
        else:
            print(report)
    worst = result.max_severity()
    return EXIT_FINDINGS if worst is not None and worst >= config.fail_on else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
