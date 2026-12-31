"""Dependency checks for Python and npm manifests.

What it looks for, in order of how often it matters in a pull request:

* known-malicious releases (bundled sample offline, OSV ``MAL-*`` and CVE
  advisories online)
* typosquats: names one edit away from a popular package, or that collapse
  to the same string once look-alike characters are folded (``0``/``o``,
  ``l``/``1``/``I``, ``rn``/``m``) and separators removed
* install hooks in package.json that download and run code
* sources that bypass the registry: plain-http URLs, VCS refs that are not
  pinned to a commit, extra package indexes (the dependency-confusion setup)
* unpinned versions, at low severity
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources

from ..findings import Category, Finding, Severity
from . import osv

PY_MANIFESTS = ("requirements.txt", "requirements.in", "pyproject.toml")
REQ_FILE_RE = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt)$")
SHA_RE = re.compile(r"@[0-9a-f]{40}\b")
HOOKS = ("preinstall", "install", "postinstall", "prepare")
HOOK_DANGER_RE = re.compile(
    r"(curl|wget|Invoke-WebRequest|iwr |powershell|\bbash\b|\bsh\b|node\s+-e|python\s+-c|base64|eval|\|\s*sh)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    spec: str
    line: int | None
    source: str | None = None  # URL or VCS ref if not from the registry

    @property
    def pinned_version(self) -> str | None:
        if self.ecosystem == "PyPI":
            m = re.fullmatch(r"\s*===?\s*([A-Za-z0-9_.!+\-]+)\s*", self.spec)
        else:
            m = re.fullmatch(r"\s*=?v?(\d+\.\d+\.\d+[A-Za-z0-9.\-+]*)\s*", self.spec)
        return m.group(1) if m else None


def normalize(name: str, ecosystem: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if ecosystem == "PyPI" else name


def fold(name: str) -> str:
    """Collapse look-alike characters and separators: 'requ3sts' -> 'requests'."""
    n = name.lower()
    n = n.replace("rn", "m").replace("vv", "w")
    n = n.translate(str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "4": "a", "7": "t"}))
    return re.sub(r"[-_.]", "", n)


def osa_distance(a: str, b: str, limit: int = 2) -> int:
    """Optimal string alignment distance (Damerau-Levenshtein with adjacent swaps)."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@cache
def popular(ecosystem: str) -> frozenset[str]:
    fname = "top_pypi.txt" if ecosystem == "PyPI" else "top_npm.txt"
    text = resources.files("chokepoint.data").joinpath(fname).read_text()
    return frozenset(normalize(line, ecosystem) for line in text.splitlines() if line.strip() and not line.startswith("#"))


@cache
def _folded_index(ecosystem: str) -> dict[str, str]:
    return {fold(p): p for p in popular(ecosystem)}


@cache
def known_bad() -> dict:
    return json.loads(resources.files("chokepoint.data").joinpath("known_bad.json").read_text())


def typosquat_target(name: str, ecosystem: str) -> str | None:
    norm = normalize(name, ecosystem)
    top = popular(ecosystem)
    if norm in top:
        return None
    folded = fold(norm)
    target = _folded_index(ecosystem).get(folded)
    if target and target != norm:
        return target
    if len(norm) < 5:
        return None  # short names collide by chance too often
    scoped = norm.startswith("@")
    for candidate in top:
        # Compare scoped names only with scoped names: '@types/react' is not a
        # squat of 'react', but '@angulr/core' is one of '@angular/core'.
        if candidate.startswith("@") != scoped or len(candidate) < 5:
            continue
        if osa_distance(norm, candidate, 1) <= 1:
            return candidate
    return None


# --- parsers -------------------------------------------------------------

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _line_of(text: str, needle: str) -> int | None:
    for i, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return i
    return None


def parse_requirements(text: str) -> tuple[list[Dependency], list[tuple[int, str]]]:
    deps, indexes = [], []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("--extra-index-url", "--index-url", "-i ")):
            indexes.append((lineno, line))
            continue
        if line.startswith(("-r", "-c", "--")):
            continue
        if line.startswith("-e "):
            line = line[3:].strip()
        if "://" in line or line.startswith("git+"):
            m = re.search(r"#egg=([A-Za-z0-9._\-]+)", line) or re.match(r"([A-Za-z0-9._\-]+)\s*@\s*", line)
            name = m.group(1) if m else line.rsplit("/", 1)[-1].split("@")[0].removesuffix(".git")
            url = line.split("@", 1)[1].strip() if re.match(r"[A-Za-z0-9._\-]+\s*@", line) else line
            deps.append(Dependency("PyPI", name, "", lineno, source=url))
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            spec = m.group(3).split(";", 1)[0].strip()
            deps.append(Dependency("PyPI", m.group(1), spec, lineno))
    return deps, indexes


def parse_pyproject(text: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    specs: list[str] = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        specs += group
    for group in data.get("dependency-groups", {}).values():
        specs += [s for s in group if isinstance(s, str)]
    deps = []
    for spec in specs:
        reqs, _ = parse_requirements(spec)
        for d in reqs:
            deps.append(Dependency(d.ecosystem, d.name, d.spec, _line_of(text, d.name), d.source))
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        for name, value in table.items():
            if name == "python":
                continue
            source = None
            spec = value if isinstance(value, str) else ""
            if isinstance(value, dict):
                spec = value.get("version", "")
                if "git" in value:
                    source = f"git+{value['git']}" + (f"@{value['rev']}" if "rev" in value else "")
                elif "url" in value:
                    source = value["url"]
            if spec and spec[0].isdigit():
                spec = "==" + spec
            deps.append(Dependency("PyPI", name, spec, _line_of(text, name), source))
    return deps


def parse_package_json(text: str) -> tuple[list[Dependency], dict[str, str]]:
    try:
        data = json.loads(text)
    except ValueError:
        return [], {}
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            source = spec if re.match(r"^(git\+|git:|github:|https?:|file:)", spec) or "/" in spec and "@" not in spec else None
            deps.append(Dependency("npm", name, spec, _line_of(text, f'"{name}"'), source))
    scripts = {k: v for k, v in (data.get("scripts") or {}).items() if k in HOOKS and isinstance(v, str)}
    return deps, scripts


# --- checks --------------------------------------------------------------


def scan(
    path: str, text: str, changed_lines: set[int] | None = None, use_osv: bool = False, osv_client: "osv.OSVClient | None" = None
) -> list[Finding]:
    deps: list[Dependency] = []
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]

    def in_diff(line: int | None) -> bool:
        return changed_lines is None or line is None or line in changed_lines

    if REQ_FILE_RE.search(path):
        deps, indexes = parse_requirements(text)
        for lineno, line in indexes:
            if in_diff(lineno):
                findings.append(
                    Finding(
                        "dep.extra-index",
                        Category.DEPENDENCY,
                        Severity.MEDIUM,
                        path,
                        "Extra package index configured; pip picks the highest version across all indexes, "
                        "which is how dependency-confusion attacks land",
                        line=lineno,
                        evidence=line[:120],
                        remediation="Use a single index that proxies PyPI, or pin hashes with --require-hashes.",
                    )
                )
    elif base == "pyproject.toml":
        deps = parse_pyproject(text)
    elif base == "package.json":
        deps, scripts = parse_package_json(text)
        for hook, command in scripts.items():
            line = _line_of(text, f'"{hook}"')
            if in_diff(line) and HOOK_DANGER_RE.search(command):
                findings.append(
                    Finding(
                        "dep.install-script",
                        Category.DEPENDENCY,
                        Severity.HIGH,
                        path,
                        f"'{hook}' script downloads or evaluates code at install time",
                        line=line,
                        evidence=command[:160],
                        remediation="Install hooks run on every developer laptop and CI runner. "
                        "Move this into an explicit build step.",
                    )
                )
    else:
        return []

    deps = [d for d in deps if in_diff(d.line)]
    bad = known_bad()
    for dep in deps:
        eco_key = "pypi" if dep.ecosystem == "PyPI" else "npm"
        norm = normalize(dep.name, dep.ecosystem)
        entry = bad.get(eco_key, {}).get(norm)
        version = dep.pinned_version
        if entry and ("*" in entry["versions"] or version in entry["versions"]):
            findings.append(
                Finding(
                    "dep.known-malicious",
                    Category.DEPENDENCY,
                    Severity.CRITICAL,
                    path,
                    f"{dep.name}{'@' + version if version else ''} is a known malicious or compromised release: {entry['note']}",
                    line=dep.line,
                    remediation="Remove it, rotate any credentials on machines that installed it, and check for persistence.",
                )
            )
            continue
        target = typosquat_target(dep.name, dep.ecosystem)
        if target:
            findings.append(
                Finding(
                    "dep.typosquat",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"'{dep.name}' looks like a typosquat of the popular package '{target}'",
                    line=dep.line,
                    remediation="Fix the name if it is a typo. Otherwise confirm the publisher before installing.",
                )
            )
        if dep.source:
            if dep.source.startswith("http://") or "git+http://" in dep.source or dep.source.startswith("git://"):
                findings.append(
                    Finding(
                        "dep.insecure-source",
                        Category.DEPENDENCY,
                        Severity.HIGH,
                        path,
                        f"{dep.name} is fetched over an unencrypted connection: {dep.source[:100]}",
                        line=dep.line,
                        remediation="Use https so the download cannot be swapped in transit.",
                    )
                )
            elif "git" in dep.source and not SHA_RE.search(dep.source) and "#" not in dep.source[-41:]:
                findings.append(
                    Finding(
                        "dep.unpinned-vcs",
                        Category.DEPENDENCY,
                        Severity.MEDIUM,
                        path,
                        f"{dep.name} comes from a git ref that is not a commit hash, so its contents can change under you",
                        line=dep.line,
                        evidence=dep.source[:100],
                        remediation="Pin to a full 40-character commit SHA.",
                    )
                )
        elif version is None and base != "pyproject.toml":
            # Libraries declare ranges in pyproject.toml on purpose; pinning belongs
            # in requirements files and lockfiles, so only those are checked.
            floating = dep.spec in ("", "*", "x", "latest")
            if dep.ecosystem == "npm" and not floating:
                continue  # ^ and ~ ranges are normal npm practice; the lockfile pins them
            findings.append(
                Finding(
                    "dep.unpinned",
                    Category.DEPENDENCY,
                    Severity.LOW,
                    path,
                    f"{dep.name} is not pinned to an exact version ({dep.spec or 'any version'})",
                    line=dep.line,
                    remediation="Pin exact versions, or commit a lockfile with hashes.",
                )
            )

    if use_osv:
        client = osv_client or osv.OSVClient()
        pinned = [d for d in deps if d.pinned_version and not d.source]
        for dep, vulns in zip(pinned, client.query([(d.ecosystem, d.name, d.pinned_version) for d in pinned]), strict=True):
            for vuln_id in vulns:
                malicious = vuln_id.startswith("MAL-")
                findings.append(
                    Finding(
                        "dep.osv-malicious" if malicious else "dep.osv-vulnerability",
                        Category.DEPENDENCY,
                        Severity.CRITICAL if malicious else Severity.HIGH,
                        path,
                        f"{dep.name}=={dep.pinned_version} is affected by {vuln_id}",
                        line=dep.line,
                        evidence=f"https://osv.dev/vulnerability/{vuln_id}",
                        remediation="Upgrade to a fixed version listed in the advisory.",
                        fingerprint_seed=f"{dep.name}|{dep.pinned_version}|{vuln_id}",
                    )
                )
    return findings
