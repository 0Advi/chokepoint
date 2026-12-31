"""Routes each file to the detectors that apply and collects the findings."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from .config import Config
from .detectors import deps, models, secrets
from .detectors.osv import OSVClient
from .findings import Finding, Severity, sort_findings

TEXT_LIMIT = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox"}


@dataclass
class FileInput:
    path: str
    data: bytes
    # None means "scan the whole file"; a set limits text checks to these lines.
    changed_lines: set[int] | None = None


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    bytes_scanned: int
    seconds: float
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out


def _is_text(data: bytes) -> bool:
    return b"\x00" not in data[:8192]


class Scanner:
    def __init__(self, config: Config | None = None, osv_client: OSVClient | None = None):
        self.config = config or Config()
        self.osv_client = osv_client if osv_client is not None else (OSVClient() if self.config.osv else None)

    def scan_file(self, item: FileInput) -> list[Finding]:
        path, data = item.path, item.data
        out: list[Finding] = []
        if models.is_candidate(path, data):
            out += models.scan(path, data)
        elif _is_text(data) and len(data) <= TEXT_LIMIT:
            text = data.decode("utf-8", errors="replace")
            out += secrets.scan_text(path, text, item.changed_lines)
            out += deps.scan(path, text, item.changed_lines, use_osv=self.config.osv, osv_client=self.osv_client)
        return [f for f in out if f.rule_id not in self.config.disabled_rules]

    def scan(self, items: list[FileInput]) -> ScanResult:
        start = time.perf_counter()
        findings: list[Finding] = []
        skipped: list[str] = []
        total = 0
        scanned = 0
        for item in items:
            if self.config.ignored(item.path):
                skipped.append(item.path)
                continue
            total += len(item.data)
            scanned += 1
            findings += self.scan_file(item)
        unique = list({f.fingerprint + str(f.line): f for f in findings}.values())
        errors = list(self.osv_client.errors) if self.osv_client else []
        return ScanResult(sort_findings(unique), scanned, total, time.perf_counter() - start, skipped, errors)

    def scan_path(self, root: str, changed: dict[str, set[int] | None] | None = None) -> ScanResult:
        items = []
        skipped = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fname in filenames:
                full = os.path.join(dirpath, fname)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                if changed is not None and rel not in changed:
                    continue
                try:
                    if os.path.islink(full) or os.path.getsize(full) > self.config.max_file_bytes:
                        skipped.append(rel)
                        continue
                    with open(full, "rb") as fh:
                        data = fh.read()
                except OSError:
                    skipped.append(rel)
                    continue
                items.append(FileInput(rel, data, changed.get(rel) if changed is not None else None))
        result = self.scan(items)
        result.skipped += skipped
        return result
