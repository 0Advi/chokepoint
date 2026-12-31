"""Routes each file to the detectors that apply and collects the findings."""

from __future__ import annotations

import fnmatch
import os
import stat
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from .config import DEFAULT_IGNORES, Config
from .detectors import deps, models, secrets
from .detectors.osv import OSVClient
from .findings import Finding, Severity, dedupe, sort_findings

TEXT_LIMIT = 2 * 1024 * 1024
# Lockfiles of big projects run to tens of megabytes, and their contents are
# exactly what the dependency checks need, so they get a higher limit.
LOCKFILE_LIMIT = 32 * 1024 * 1024
LOCKFILE_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "poetry.lock", "uv.lock", "yarn.lock", "pnpm-lock.yaml"}
# Enough bytes to decide whether a file is a model candidate: the sniffing in
# detectors/models.py looks at no more than the first 64 KiB.
HEAD_BYTES = 64 * 1024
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


UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


def _is_text(data: bytes) -> bool:
    # UTF-16 text is full of NUL bytes; without this check a key saved by an
    # editor in UTF-16 would be skipped as binary.
    return data.startswith(UTF16_BOMS) or b"\x00" not in data[:8192]


def _decode(data: bytes) -> str:
    if data.startswith(UTF16_BOMS):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def text_limit(path: str) -> int:
    return LOCKFILE_LIMIT if path.rsplit("/", 1)[-1] in LOCKFILE_NAMES else TEXT_LIMIT


def _clip_text(path: str, data: bytes) -> tuple[bytes, bool]:
    """Cut an oversize text file at the last newline before its limit.

    Skipping it outright would let anyone hide a key by padding the file, so
    the start is scanned and the cut is reported.
    """
    limit = text_limit(path)
    if len(data) <= limit:
        return data, False
    cut = data.rfind(b"\n", 0, limit)
    return data[: cut + 1 if cut > 0 else limit], True


class Scanner:
    def __init__(self, config: Config | None = None, osv_client: OSVClient | None = None):
        self.config = config or Config()
        self.osv_client = osv_client if osv_client is not None else (OSVClient() if self.config.osv else None)

    def scan_file(self, item: FileInput) -> list[Finding]:
        path, data = item.path, item.data
        out: list[Finding] = []
        if models.is_candidate(path, data):
            out += models.scan(path, data)
        elif _is_text(data):
            data, _ = _clip_text(path, data)
            text = _decode(data)
            out += secrets.scan_text(path, text, item.changed_lines)
            out += deps.scan(path, text, item.changed_lines, use_osv=self.config.osv, osv_client=self.osv_client)
        return [f for f in out if f.rule_id not in self.config.disabled_rules]

    def scan(self, items: Iterable[FileInput]) -> ScanResult:
        """Scan files one at a time. `items` may be a generator, so only one file is held in memory."""
        start = time.perf_counter()
        findings: list[Finding] = []
        skipped: list[str] = []
        notes: list[str] = []
        total = 0
        scanned = 0
        for item in items:
            if self.config.ignored(item.path):
                skipped.append(item.path)
                continue
            if _too_large_for_text(item.path, item.data):
                limit_mb = text_limit(item.path) // (1024 * 1024)
                notes.append(f"{item.path}: only the first {limit_mb} MB were scanned")
            total += len(item.data)
            scanned += 1
            findings += self.scan_file(item)
        errors = notes + (list(self.osv_client.errors) if self.osv_client else [])
        return ScanResult(sort_findings(dedupe(findings)), scanned, total, time.perf_counter() - start, skipped, errors)

    def scan_path(self, root: str, changed: dict[str, set[int] | None] | None = None) -> ScanResult:
        """Scan a directory tree (or one file) on disk.

        Files are read lazily and one at a time. Symlinks, FIFOs, devices and
        sockets are skipped, and a file that is neither a model candidate nor
        small enough for the text checks is never read past its first 64 KiB.
        """
        skipped: list[str] = []
        result = self.scan(self._iter_inputs(root, changed, skipped))
        result.skipped += skipped
        return result

    # -- filesystem walking -------------------------------------------------

    def _dir_ignored(self, rel_dir: str) -> bool:
        # A pattern that ends in "*" and matches "dir/" matches everything below it.
        patterns = (*DEFAULT_IGNORES, *self.config.ignore_paths)
        return any(p.endswith("*") and fnmatch.fnmatch(rel_dir + "/", p) for p in patterns)

    def _walk(self, root: str, skipped: list[str]) -> Iterator[tuple[str, str]]:
        if os.path.isfile(root):
            yield root, os.path.basename(root)
            return

        def on_error(exc: OSError) -> None:
            skipped.append(os.path.relpath(exc.filename or root, root).replace(os.sep, "/"))

        for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            prefix = "" if rel_dir == "." else rel_dir + "/"
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not self._dir_ignored(prefix + d))
            for fname in sorted(filenames):
                yield os.path.join(dirpath, fname), prefix + fname

    def _iter_inputs(self, root: str, changed: dict[str, set[int] | None] | None, skipped: list[str]) -> Iterator[FileInput]:
        for full, rel in self._walk(root, skipped):
            if changed is not None and rel not in changed:
                continue
            if self.config.ignored(rel):
                skipped.append(rel)
                continue
            data = self._read(full, rel)
            if data is None:
                skipped.append(rel)
                continue
            yield FileInput(rel, data, changed.get(rel) if changed is not None else None)

    def _read(self, full: str, rel: str) -> bytes | None:
        """Read a regular file without following symlinks; None if it should be skipped.

        Skipped: symlinks, anything that is not a regular file and files over
        ``max_file_bytes``. Text files are read up to their text limit.
        """
        if os.path.islink(full):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(full, flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
        except OSError:
            os.close(fd)
            return None
        # O_NONBLOCK lets a FIFO open without hanging; fstat then rejects it.
        if not stat.S_ISREG(st.st_mode) or st.st_size > self.config.max_file_bytes:
            os.close(fd)
            return None
        limit = self.config.max_file_bytes
        try:
            with os.fdopen(fd, "rb") as fh:
                head = fh.read(HEAD_BYTES)
                if models.is_candidate(rel, head):
                    rest = fh.read(limit - len(head) + 1)
                    data = head + rest
                    return None if len(data) > limit else data
                if not _is_text(head):
                    return head  # binary and not a model: nothing else to read
                # Read one byte past the limit so the scan can report the cut.
                rest = fh.read(max(text_limit(rel) - len(head) + 1, 0))
                return head + rest
        except OSError:
            return None


def _too_large_for_text(path: str, data: bytes) -> bool:
    return len(data) > text_limit(path) and _is_text(data) and not models.is_candidate(path, data)
