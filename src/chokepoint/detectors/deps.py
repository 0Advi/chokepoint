"""Dependency checks for Python and npm manifests and lockfiles.

What it looks for, in order of how often it matters in a pull request:

* known-malicious releases (bundled sample offline, OSV ``MAL-*`` and CVE
  advisories online), including transitive ones pinned in lockfiles
* typosquats: names one edit away from a popular package, or that collapse
  to the same string once look-alike characters are folded (``0``/``o``,
  ``l``/``1``/``I``, ``rn``/``m``) and separators removed; npm aliases
  (``"x": "npm:real@1"``) are checked under the name that is really installed
* install hooks in package.json that download and run code
* sources that bypass the registry: plain-http URLs and indexes, VCS refs that
  are not pinned to a commit, extra package indexes (the dependency-confusion
  setup), hosts exempted from TLS verification, credentials in index URLs
* unpinned versions, at low severity

Files: ``requirements*.txt`` / ``*.in`` / ``constraints*.txt`` (and anything
under ``requirements/``), ``pyproject.toml`` (PEP 621, PEP 735, Poetry, uv,
PDM), ``package.json``, ``package-lock.json`` / ``npm-shrinkwrap.json``,
``poetry.lock`` and ``uv.lock``.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, replace
from functools import cache
from importlib import resources

from ..findings import Category, Finding, Severity
from . import osv

PY_MANIFESTS = ("requirements.txt", "requirements.in", "pyproject.toml")
REQ_FILE_RE = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|requirements/[^/]+\.(txt|in))$", re.IGNORECASE)
NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")
PY_LOCKFILES = ("poetry.lock", "uv.lock")
SHA_RE = re.compile(r"[@#][0-9a-f]{40}(?![0-9a-f])", re.IGNORECASE)
# npm runs these on `npm install` (prepare and its pre/post also run for git
# dependencies and local installs; prepublish still runs on install in npm 6).
HOOKS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
HOOK_DANGER_RE = re.compile(
    r"(curl|wget|Invoke-WebRequest|Invoke-Expression|\biwr\b|\biex\b|powershell|certutil|bitsadmin|mshta"
    r"|\bbash\b|\bsh\b|\bnode\s+(-e|--eval|-p|--print)\b|python3?\s+-c|base64|\beval\b|\|\s*sh"
    r"|/dev/tcp/|\bncat\b|\bnc\s+-)",
    re.IGNORECASE,
)
URL_CREDENTIALS_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^/@\s:]*)(?::([^/@\s]*))?@")
ENV_REF_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")
COMMENT_RE = re.compile(r"(^|\s+)#.*$")
ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".zip")


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    spec: str
    line: int | None
    source: str | None = None  # URL or VCS ref if not from the registry
    end_line: int | None = None  # last physical line of a continued requirement
    hashed: bool = False  # pip --hash given
    alias: str | None = None  # npm alias key ("x" in "x": "npm:real@1")

    @property
    def pinned_version(self) -> str | None:
        if self.ecosystem == "PyPI":
            m = re.fullmatch(r"\s*\(?\s*===?\s*([A-Za-z0-9_.!+\-]+)\s*\)?\s*", self.spec)
        else:
            m = re.fullmatch(r"\s*=?\s*v?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-+]*)?)\s*", self.spec)
        if not m or m.group(1).endswith("*"):
            return None
        return m.group(1)

    def lines(self) -> range:
        if self.line is None:
            return range(0)
        return range(self.line, (self.end_line or self.line) + 1)


@dataclass(frozen=True)
class SourceSetting:
    """A registry-level setting: an index, a find-links location, a TLS exemption."""

    kind: str  # "index" | "extra-index" | "find-links" | "trusted-host" | "unsafe-strategy"
    value: str
    line: int | None
    origin: str = "pip"


def _lines(text: str) -> list[str]:
    """Split on "\\n" only, as git does, so line numbers agree with diff hunks.

    str.splitlines() also breaks on form feeds and U+2028, which would shift
    every later line number and drop findings in diff mode.
    """
    return [line.removesuffix("\r") for line in text.split("\n")]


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
def _name_list(ecosystem: str) -> tuple[frozenset[str], frozenset[str]]:
    """(popular, known-legitimate) names. Lines starting with '!' in the data
    file are real projects that sit one edit from a popular name: never
    flagged themselves, and never used as a typosquat target."""
    fname = "top_pypi.txt" if ecosystem == "PyPI" else "top_npm.txt"
    text = resources.files("chokepoint.data").joinpath(fname).read_text()
    top, legit = set(), set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("!"):
            legit.add(normalize(line[1:], ecosystem))
        else:
            top.add(normalize(line, ecosystem))
    return frozenset(top), frozenset(legit)


def popular(ecosystem: str) -> frozenset[str]:
    return _name_list(ecosystem)[0]


@cache
def _sorted_popular(ecosystem: str) -> tuple[str, ...]:
    # Sorted so that the reported target does not depend on set iteration order.
    return tuple(sorted(popular(ecosystem)))


@cache
def _folded_index(ecosystem: str) -> dict[str, str]:
    index: dict[str, str] = {}
    for p in _sorted_popular(ecosystem):
        index.setdefault(fold(p), p)
    return index


@cache
def known_bad() -> dict:
    return json.loads(resources.files("chokepoint.data").joinpath("known_bad.json").read_text())


def typosquat_target(name: str, ecosystem: str) -> str | None:
    norm = normalize(name, ecosystem)
    top, legit = _name_list(ecosystem)
    if norm in top or norm in legit:
        return None
    folded = fold(norm)
    target = _folded_index(ecosystem).get(folded)
    if target and target != norm:
        return target
    if len(norm) < 5:
        return None  # short names collide by chance too often
    scoped = norm.startswith("@")
    for candidate in _sorted_popular(ecosystem):
        # Compare scoped names only with scoped names: '@types/react' is not a
        # squat of 'react', but '@angulr/core' is one of '@angular/core'.
        if candidate.startswith("@") != scoped or len(candidate) < 5:
            continue
        if osa_distance(norm, candidate, 1) <= 1:
            return candidate
    return None


def redact_url(text: str) -> str:
    """Hide the userinfo part of any URL in text: https://u:p@host -> https://***@host."""
    return URL_CREDENTIALS_RE.sub(lambda m: f"{m.group(1)}***@", text)


def url_has_credentials(text: str) -> bool:
    """True when a URL embeds a literal secret (an env-var reference does not count)."""
    for m in URL_CREDENTIALS_RE.finditer(text):
        scheme, user, password = m.group(1).lower(), m.group(2) or "", m.group(3)
        if password is None:
            # 'git@github.com' over ssh is a login name; a long bare user part
            # over https is the 'https://<token>@host' pattern.
            secret = user if len(user) >= 20 and "ssh" not in scheme else ""
        else:
            secret = password
        if secret and not ENV_REF_RE.match(secret):
            return True
    return False


# --- line location -------------------------------------------------------


class _Locator:
    """Finds the line that defines something, without reusing a line twice.

    A plain substring search points 'torch' at the 'torchvision' line, or at
    the project's own name; matching whole tokens and consuming each line once
    keeps findings, and diff filtering, on the right line.
    """

    def __init__(self, text: str):
        self.lines = _lines(text)
        self.used: set[tuple[str, str, int]] = set()

    def find(self, pattern: re.Pattern[str], start: int = 0, tag: str = "") -> int | None:
        # A line is consumed per pattern, so a repeated name moves on to its
        # next occurrence while several names can share one inline array.
        for idx in range(start, len(self.lines)):
            key = (tag, pattern.pattern, idx)
            if key not in self.used and pattern.search(self.lines[idx]):
                self.used.add(key)
                return idx + 1
        return None

    def header(self, pattern: re.Pattern[str]) -> int:
        """0-based index just after the first line matching pattern (0 if none)."""
        for idx, line in enumerate(self.lines):
            if pattern.search(line):
                return idx + 1
        return 0


def _quoted(value: str) -> re.Pattern[str]:
    return re.compile(r"""(["'])""" + re.escape(value) + r"\1")


def _json_key(key: str) -> re.Pattern[str]:
    return re.compile(r'"' + re.escape(key) + r'"\s*:')


def _toml_key(key: str) -> re.Pattern[str]:
    return re.compile(r"""(^|[{,\s])(["']?)""" + re.escape(key) + r"""\2\s*=""", re.IGNORECASE)


def _toml_table(path: str) -> re.Pattern[str]:
    parts = [r"""["']?""" + re.escape(p) + r"""["']?""" for p in path.split(".")]
    return re.compile(r"^\s*\[\s*" + r"\s*\.\s*".join(parts) + r"\s*\]")


# --- requirements files --------------------------------------------------

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(.*)$")
DIRECT_REF_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*@\s*(\S+)")
NAME_THEN_SPEC_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]*\s*(\[|[<>=!~;(]|$)")
OPTION_RE = re.compile(r"^(--[a-z][a-z\-]*|-[a-zA-Z])(?:=|\s+|(?=\S))?(.*)$")
OPTION_KINDS = {
    "-i": "index",
    "--index-url": "index",
    "--extra-index-url": "extra-index",
    "-f": "find-links",
    "--find-links": "find-links",
    "--trusted-host": "trusted-host",
}


def _logical_lines(text: str) -> list[tuple[int, int, str]]:
    """Join backslash continuations the way pip does: (first line, last line, text)."""
    out: list[tuple[int, int, str]] = []
    buf: list[str] = []
    start = 0
    lineno = 0
    for lineno, raw in enumerate(_lines(text), start=1):
        if not buf:
            start = lineno
        if raw.endswith("\\") and not COMMENT_RE.match(raw.strip()):
            buf.append(raw[:-1])
            continue
        buf.append(raw)
        out.append((start, lineno, "".join(buf)))
        buf = []
    if buf:
        out.append((start, lineno, "".join(buf)))
    return out


def _is_local_path(token: str) -> bool:
    if token.lower().startswith("file:"):
        return True
    if "://" in token:
        return False
    if token.startswith((".", "/", "~")) or token.lower().endswith(ARCHIVE_SUFFIXES):
        return True
    if NAME_THEN_SPEC_RE.match(token):
        return False  # 'pkg>=1;platform_machine=="a/b"' is a requirement, not a path
    return "/" in token or "\\" in token


def _name_from_url(url: str) -> str:
    m = re.search(r"[#&]egg=([A-Za-z0-9._\-]+)", url)
    if m:
        return m.group(1)
    tail = url.split("#", 1)[0].split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    tail = tail.split("@", 1)[0].removesuffix(".git")
    for suffix in ARCHIVE_SUFFIXES:
        if tail.lower().endswith(suffix):
            tail = re.split(r"-\d", tail[: -len(suffix)], maxsplit=1)[0]
            break
    return tail


def _parse_requirement(req: str, start: int, end: int, hashed: bool) -> Dependency | None:
    """One PEP 508 requirement, or a pip URL / path line, as a Dependency."""
    req = req.strip()
    m = DIRECT_REF_RE.match(req)
    if m:  # name[extras] @ url ; marker
        url = m.group(3).rstrip(";")
        if _is_local_path(url):
            return None
        return Dependency("PyPI", m.group(1), "", start, source=url, end_line=end, hashed=hashed)
    first = req.split()[0] if req.split() else ""
    if _is_local_path(first):
        return None  # a local directory or archive: nothing is fetched from a registry
    if "://" in first or first.startswith(("git+", "hg+", "svn+", "bzr+")):
        return Dependency("PyPI", _name_from_url(first), "", start, source=first, end_line=end, hashed=hashed)
    m = REQ_LINE_RE.match(req)
    if not m:
        return None
    spec = m.group(3).split(";", 1)[0].strip()
    if spec.startswith("(") and spec.endswith(")"):
        spec = spec[1:-1].strip()
    return Dependency("PyPI", m.group(1), spec, start, end_line=end, hashed=hashed)


def parse_requirements(text: str) -> tuple[list[Dependency], list[SourceSetting]]:
    deps: list[Dependency] = []
    settings: list[SourceSetting] = []
    for start, end, raw in _logical_lines(text):
        line = COMMENT_RE.sub("", raw).strip()
        if not line:
            continue
        if line.startswith("-"):
            m = OPTION_RE.match(line)
            if not m:
                continue
            option, value = m.group(1), m.group(2).strip()
            if option in OPTION_KINDS:
                value = value.split()[0] if value.split() else ""
                if value:
                    settings.append(SourceSetting(OPTION_KINDS[option], value, start))
                continue
            if option in ("-e", "--editable"):
                line = value
            else:
                continue  # -r / -c files are scanned on their own; other options do not name packages
        # Per-requirement options (--hash, --config-settings, ...) start at the
        # first token beginning with '-', exactly as pip splits them.
        tokens = line.split()
        cut = next((i for i, t in enumerate(tokens) if t.startswith("-")), len(tokens))
        hashed = any(t.startswith("--hash") for t in tokens[cut:])
        req = " ".join(tokens[:cut])
        if not req:
            continue
        dep = _parse_requirement(req, start, end, hashed)
        if dep:
            deps.append(dep)
    return deps, settings


# --- pyproject.toml ------------------------------------------------------


def _as_list(value) -> list:  # noqa: ANN001
    if isinstance(value, list):
        return value
    return [value] if value is not None else []


def _as_dict(value) -> dict:  # noqa: ANN001
    return value if isinstance(value, dict) else {}


def parse_pyproject(text: str) -> tuple[list[Dependency], list[SourceSetting]]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return [], []
    loc = _Locator(text)
    project = _as_dict(data.get("project"))
    specs: list[str] = [s for s in _as_list(project.get("dependencies")) if isinstance(s, str)]
    for group in _as_dict(project.get("optional-dependencies")).values():
        specs += [s for s in _as_list(group) if isinstance(s, str)]
    for group in _as_dict(data.get("dependency-groups")).values():
        specs += [s for s in _as_list(group) if isinstance(s, str)]
    deps: list[Dependency] = []
    for spec in specs:
        line = loc.find(_quoted(spec), tag="spec")
        reqs, _ = parse_requirements(spec)
        deps += [replace(d, line=line, end_line=None) for d in reqs]

    tool = _as_dict(data.get("tool"))
    settings: list[SourceSetting] = []
    deps += _poetry(_as_dict(tool.get("poetry")), loc, settings)
    deps = _uv(_as_dict(tool.get("uv")), loc, deps, settings)
    _pdm(_as_dict(tool.get("pdm")), loc, settings)
    return deps, settings


def _setting_line(loc: _Locator, value: str) -> int | None:
    return loc.find(_quoted(value), tag="setting")


def _poetry(poetry: dict, loc: _Locator, settings: list[SourceSetting]) -> list[Dependency]:
    if not isinstance(poetry, dict):
        return []
    tables = [
        ("tool.poetry.dependencies", poetry.get("dependencies")),
        ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies")),
    ]
    for gname, group in _as_dict(poetry.get("group")).items():
        if isinstance(group, dict):
            tables.append((f"tool.poetry.group.{gname}.dependencies", group.get("dependencies")))
    deps = []
    for header, table in tables:
        if not isinstance(table, dict):
            continue
        start = loc.header(_toml_table(header))
        for name, value in table.items():
            if name.lower() == "python":
                continue
            line = loc.find(_toml_key(name), start=start, tag="poetry")
            for item in _as_list(value):  # a list holds per-marker alternatives
                source, spec = None, item if isinstance(item, str) else ""
                if isinstance(item, dict):
                    spec = str(item.get("version", ""))
                    if "path" in item:
                        continue
                    if "git" in item:
                        ref = item.get("rev") or item.get("tag") or item.get("branch")
                        pinned = "rev" in item and ref
                        source = f"git+{item['git']}" + (f"@{ref}" if pinned else "")
                    elif "url" in item:
                        source = str(item["url"])
                if spec and spec[0].isdigit():
                    spec = "==" + spec
                deps.append(Dependency("PyPI", name, spec, line, source))
    for src in _as_list(poetry.get("source")):
        if not isinstance(src, dict) or not isinstance(src.get("url"), str):
            continue
        priority = str(src.get("priority", "")).lower()
        # Supplemental (and legacy secondary) sources are consulted after PyPI,
        # so a public package with the same name wins: dependency confusion.
        extra = priority in ("supplemental", "secondary") or src.get("secondary") is True
        settings.append(SourceSetting("extra-index" if extra else "index", src["url"], _setting_line(loc, src["url"]), "Poetry"))
    return deps


def _uv(uv: dict, loc: _Locator, deps: list[Dependency], settings: list[SourceSetting]) -> list[Dependency]:
    if not isinstance(uv, dict):
        return deps
    # (role, url): "default" replaces PyPI, "extra" is searched as well,
    # "explicit" is only used by packages that name it in [tool.uv.sources].
    urls: list[tuple[str, str]] = []
    if isinstance(uv.get("index-url"), str):
        urls.append(("default", uv["index-url"]))
    urls += [("extra", u) for u in _as_list(uv.get("extra-index-url")) if isinstance(u, str)]
    urls += [("extra", u) for u in _as_list(uv.get("find-links")) if isinstance(u, str) and "://" in u]
    for index in _as_list(uv.get("index")):
        if isinstance(index, dict) and isinstance(index.get("url"), str):
            role = "default" if index.get("default") is True else "explicit" if index.get("explicit") is True else "extra"
            urls.append((role, index["url"]))
    for _role, url in urls:
        settings.append(SourceSetting("index", url, _setting_line(loc, url), "uv"))
    # uv's default 'first-index' strategy stops at the first index that has the
    # name, which defuses dependency confusion; the 'unsafe-*' strategies merge
    # versions across indexes again.
    strategy = str(uv.get("index-strategy", "first-index"))
    if strategy.startswith("unsafe") and any(role == "extra" for role, _ in urls):
        settings.append(SourceSetting("unsafe-strategy", strategy, loc.find(_toml_key("index-strategy"), tag="setting"), "uv"))
    for host in _as_list(uv.get("allow-insecure-host")):
        if isinstance(host, str):
            settings.append(SourceSetting("trusted-host", host, _setting_line(loc, host), "uv"))

    sources = _as_dict(uv.get("sources"))
    if sources:
        start = loc.header(_toml_table("tool.uv.sources"))
        for name, value in sources.items():
            for item in _as_list(value):
                if not isinstance(item, dict):
                    continue
                if "git" in item:
                    pinned = "rev" in item and item["rev"]
                    source = f"git+{item['git']}" + (f"@{item['rev']}" if pinned else "")
                elif "url" in item:
                    source = str(item["url"])
                else:
                    continue  # path / workspace / index sources
                norm = normalize(name, "PyPI")
                matched = [d for d in deps if normalize(d.name, "PyPI") == norm and not d.source]
                if matched:
                    deps = [replace(d, source=source) if d in matched else d for d in deps]
                else:
                    line = loc.find(_toml_key(name), start=start, tag="uv")
                    deps.append(Dependency("PyPI", name, "", line, source))
    return deps


def _pdm(pdm: dict, loc: _Locator, settings: list[SourceSetting]) -> None:
    if not isinstance(pdm, dict):
        return
    for src in _as_list(pdm.get("source")):
        if not isinstance(src, dict) or not isinstance(src.get("url"), str):
            continue
        url = src["url"]
        line = _setting_line(loc, url)
        kind = "find-links" if src.get("type") == "find_links" else "extra-index"
        if str(src.get("name", "")).lower() == "pypi":
            kind = "index"
        settings.append(SourceSetting(kind, url, line, "PDM"))
        if src.get("verify_ssl") is False:
            settings.append(SourceSetting("trusted-host", url, line, "PDM"))


# --- package.json --------------------------------------------------------

NPM_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
NPM_VCS_PREFIXES = ("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:")
NPM_LOCAL_PREFIXES = ("file:", "link:", "workspace:", "portal:", "patch:", "exec:")
GITHUB_SHORTHAND_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*/[A-Za-z0-9_.\-]+(#.*)?$")
NPM_ALIAS_RE = re.compile(r"^npm:((?:@[^/@\s]+/)?[^/@\s]+)(?:@(.*))?$")


def _npm_dep(name: str, spec: str, line: int | None) -> Dependency | None:
    spec = spec.strip()
    m = NPM_ALIAS_RE.match(spec)
    if m:  # "alias": "npm:real-package@range" installs real-package
        return Dependency("npm", m.group(1), (m.group(2) or "").strip(), line, alias=name)
    if spec.startswith(NPM_LOCAL_PREFIXES):
        return None
    low = spec.lower()
    if low.startswith(NPM_VCS_PREFIXES) or "://" in low:
        return Dependency("npm", name, spec, line, source=spec)
    if GITHUB_SHORTHAND_RE.match(spec):
        return Dependency("npm", name, spec, line, source=f"github:{spec}")
    return Dependency("npm", name, spec, line)


def _selector_name(selector: str) -> str:
    """'**/a/@scope/pkg@^1' or 'parent>pkg@<2' -> the package the override targets."""
    selector = selector.rsplit(">", 1)[-1]
    parts = selector.split("/")
    name = "/".join(parts[-2:]) if len(parts) >= 2 and parts[-2].startswith("@") else parts[-1]
    at = name.find("@", 1)
    return name[:at] if at > 0 else name


def _overrides(table, loc: _Locator, start: int, out: list[Dependency]) -> None:  # noqa: ANN001
    if not isinstance(table, dict):
        return
    for key, value in table.items():
        if key == ".":
            continue
        name = _selector_name(key)
        line = loc.find(_json_key(key), start=start, tag="override")
        spec = value.get(".") if isinstance(value, dict) else value
        if isinstance(spec, str) and name and not spec.startswith("$"):
            dep = _npm_dep(name, spec, line)
            if dep:
                out.append(dep)
        if isinstance(value, dict):
            _overrides(value, loc, (line or start + 1) - 1, out)


def parse_package_json(text: str) -> tuple[list[Dependency], dict[str, tuple[str, int | None]]]:
    try:
        data = json.loads(text)
    except ValueError:
        return [], {}
    if not isinstance(data, dict):
        return [], {}
    loc = _Locator(text)
    deps: list[Dependency] = []
    for section in NPM_DEP_SECTIONS:
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        start = loc.header(_json_key(section))
        for name, spec in table.items():
            if not isinstance(spec, str):
                continue
            dep = _npm_dep(name, spec, loc.find(_json_key(name), start=start, tag=section))
            if dep:
                deps.append(dep)
    _overrides(data.get("overrides"), loc, loc.header(_json_key("overrides")), deps)
    _overrides(data.get("resolutions"), loc, loc.header(_json_key("resolutions")), deps)
    pnpm = data.get("pnpm")
    if isinstance(pnpm, dict):
        pstart = loc.header(_json_key("pnpm"))
        ostart = next((i + 1 for i in range(pstart, len(loc.lines)) if _json_key("overrides").search(loc.lines[i])), pstart)
        _overrides(pnpm.get("overrides"), loc, ostart, deps)
    scripts: dict[str, tuple[str, int | None]] = {}
    raw_scripts = data.get("scripts")
    if isinstance(raw_scripts, dict):
        start = loc.header(_json_key("scripts"))
        for hook in HOOKS:
            command = raw_scripts.get(hook)
            if isinstance(command, str):
                scripts[hook] = (command, loc.find(_json_key(hook), start=start, tag="scripts"))
    return deps, scripts


# --- lockfiles -----------------------------------------------------------

LOCK_KEY_RE = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:\s*\{')
VERSION_KEY_RE = re.compile(r'"version"\s*:')


@dataclass(frozen=True)
class Locked:
    ecosystem: str
    name: str
    version: str
    line: int | None
    resolved: str | None = None
    registry: bool = True  # False for git, url, path and workspace entries


def parse_npm_lock(text: str) -> list[Locked]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    # One pass over the text: lockfiles run to tens of thousands of lines, so
    # each entry must not rescan the file to find its line.
    lines = _lines(text)
    key_lines: dict[str, list[int]] = {}
    for idx, line in enumerate(lines):
        m = LOCK_KEY_RE.match(line)
        if m:
            key_lines.setdefault(m.group(1), []).append(idx)
    out: list[Locked] = []
    seen: set[tuple[str, str]] = set()

    def version_line(key: str) -> int | None:
        idxs = key_lines.get(key)
        if not idxs:
            return None
        first = idxs.pop(0)
        for idx in range(first, min(first + 200, len(lines))):
            if VERSION_KEY_RE.search(lines[idx]):
                return idx + 1
        return first + 1

    def add(name: str, info: dict, key: str) -> None:
        version = info.get("version")
        line = version_line(key)
        if not isinstance(version, str) or info.get("link") or (name, version) in seen:
            return
        seen.add((name, version))
        resolved = info.get("resolved") if isinstance(info.get("resolved"), str) else None
        registry = re.fullmatch(r"\d+\.\d+\.\d+[A-Za-z0-9.\-+]*", version) is not None
        out.append(Locked("npm", name, version, line, resolved, registry))

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2 and 3
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or "node_modules/" not in path:
                continue
            name = info.get("name") if isinstance(info.get("name"), str) else path.rsplit("node_modules/", 1)[-1]
            add(name, info, path)
        return out

    def walk(table) -> None:  # noqa: ANN001 - lockfileVersion 1, nested in file order
        if not isinstance(table, dict):
            return
        for name, info in table.items():
            if isinstance(info, dict):
                add(name, info, name)
                walk(info.get("dependencies"))

    walk(data.get("dependencies"))
    return out


TOML_STR_RE = r"""\s*=\s*"([^"]*)\""""


def parse_py_lock(text: str) -> list[Locked]:
    """poetry.lock and uv.lock, read line by line so every entry keeps its line."""
    out: list[Locked] = []
    block: dict | None = None  # None outside [[package]] tables

    def flush() -> None:
        if block and block.get("name") and block.get("version"):
            out.append(
                Locked(
                    "PyPI",
                    block["name"],
                    block["version"],
                    block.get("line"),
                    block.get("http"),
                    registry=block.get("registry", True),
                )
            )

    in_source = False
    for lineno, raw in enumerate(_lines(text), start=1):
        line = raw.strip()
        if line.startswith("["):
            if line == "[[package]]":
                flush()
                block = {}
            elif not line.startswith("[package.") and not line.startswith("[[package."):
                flush()
                block = None  # [metadata], [manifest] and friends
            in_source = line == "[package.source]"
            continue
        if block is None:
            continue
        if "name" not in block and (m := re.match(r"name" + TOML_STR_RE, line)) and not in_source:
            block["name"] = m.group(1)
        elif "version" not in block and (m := re.match(r"version" + TOML_STR_RE, line)) and not in_source:
            block["version"], block["line"] = m.group(1), lineno
        elif m := re.match(r"source\s*=\s*\{\s*(\w+)\s*=", line):  # uv.lock
            block["registry"] = m.group(1) == "registry"
        elif in_source and (m := re.match(r"type" + TOML_STR_RE, line)):  # poetry.lock
            block["registry"] = m.group(1) == "legacy"
        if "http" not in block and re.search(r"""["']http://""", line):
            block["http"] = re.search(r"""http://[^"'\s]+""", line).group(0)
            block["http_line"] = lineno
    flush()
    return out


# --- findings ------------------------------------------------------------


def _setting_findings(path: str, settings: list[SourceSetting], in_diff) -> list[Finding]:  # noqa: ANN001
    findings = []
    for s in settings:
        if not in_diff(range(s.line, s.line + 1) if s.line else range(0)):
            continue
        shown = redact_url(s.value)[:120]
        if s.kind != "trusted-host" and url_has_credentials(s.value):
            findings.append(
                Finding(
                    "dep.index-credentials",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"{s.origin} package index URL embeds a credential",
                    line=s.line,
                    evidence=shown,
                    remediation="Revoke the token, then pass it through an environment variable "
                    "(${PIP_INDEX_TOKEN}) or a keyring instead of the committed file.",
                    fingerprint_seed=f"index-credentials|{shown}",
                )
            )
        if s.kind in ("index", "extra-index", "find-links") and s.value.lower().startswith("http://"):
            findings.append(
                Finding(
                    "dep.insecure-source",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"{s.origin} package index is fetched over plain http, so any package from it can be swapped in transit",
                    line=s.line,
                    evidence=shown,
                    remediation="Use an https index URL.",
                    fingerprint_seed=f"index-http|{shown}",
                )
            )
        if s.kind in ("extra-index", "unsafe-strategy") or (s.kind == "find-links" and "://" in s.value):
            message = (
                f"uv index-strategy '{s.value}' resolves each name across every index, "
                "which is how dependency-confusion attacks land"
                if s.kind == "unsafe-strategy"
                else f"Extra package index configured ({s.origin}); the installer can take a same-named public "
                "package over the private one, which is how dependency-confusion attacks land"
            )
            findings.append(
                Finding(
                    "dep.extra-index",
                    Category.DEPENDENCY,
                    Severity.MEDIUM,
                    path,
                    message,
                    line=s.line,
                    evidence=shown,
                    remediation="Use a single index that proxies PyPI, pin hashes with --require-hashes, "
                    "or (uv) keep the default first-index strategy.",
                )
            )
        if s.kind == "trusted-host":
            findings.append(
                Finding(
                    "dep.trusted-host",
                    Category.DEPENDENCY,
                    Severity.MEDIUM,
                    path,
                    f"TLS certificate checks are turned off for {shown} ({s.origin}), "
                    "so packages from it can be swapped by anyone on the network path",
                    line=s.line,
                    evidence=shown,
                    remediation="Install the proxy's CA certificate (PIP_CERT / SSL_CERT_FILE) instead of trusting the host.",
                )
            )
    return findings


def _known_bad_entry(ecosystem: str, name: str, version: str | None) -> dict | None:
    eco_key = "pypi" if ecosystem == "PyPI" else "npm"
    entry = known_bad().get(eco_key, {}).get(normalize(name, ecosystem))
    if entry and ("*" in entry["versions"] or (version is not None and version in entry["versions"])):
        return entry
    return None


def _malicious(path: str, label: str, line: int | None, entry: dict) -> Finding:
    return Finding(
        "dep.known-malicious",
        Category.DEPENDENCY,
        Severity.CRITICAL,
        path,
        f"{label} is a known malicious or compromised release: {entry['note']}",
        line=line,
        remediation="Remove it, rotate any credentials on machines that installed it, and check for persistence.",
    )


def _osv_findings(path: str, items: list[tuple[str, str, str, int | None]], client: osv.OSVClient) -> list[Finding]:
    findings = []
    results = client.query([(eco, name, version) for eco, name, version, _ in items])
    for (_eco, name, version, line), vulns in zip(items, results, strict=True):
        for vuln_id in vulns:
            malicious = vuln_id.startswith("MAL-")
            findings.append(
                Finding(
                    "dep.osv-malicious" if malicious else "dep.osv-vulnerability",
                    Category.DEPENDENCY,
                    Severity.CRITICAL if malicious else Severity.HIGH,
                    path,
                    f"{name}=={version} is affected by {vuln_id}",
                    line=line,
                    evidence=f"https://osv.dev/vulnerability/{vuln_id}",
                    remediation="Upgrade to a fixed version listed in the advisory.",
                    fingerprint_seed=f"{name}|{version}|{vuln_id}",
                )
            )
    return findings


def _is_vcs(source: str) -> bool:
    low = source.lower()
    return low.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:", "hg+", "svn+", "bzr+")) or (
        "://" in low and low.split("#", 1)[0].split("?", 1)[0].endswith(".git")
    )


def _is_insecure(source: str) -> bool:
    low = source.lower()
    return low.startswith(("http://", "git://")) or bool(re.match(r"^(git|hg|svn|bzr)\+(http|git|svn)://", low))


def _scan_lockfile(path: str, text: str, ecosystem: str, in_diff, use_osv: bool, client) -> list[Finding]:  # noqa: ANN001
    entries = parse_npm_lock(text) if ecosystem == "npm" else parse_py_lock(text)
    findings: list[Finding] = []
    for e in entries:
        if not in_diff(range(e.line, e.line + 1) if e.line else range(0)):
            continue
        entry = _known_bad_entry(e.ecosystem, e.name, e.version)
        if entry:
            findings.append(_malicious(path, f"{e.name}@{e.version} (locked)", e.line, entry))
        if e.resolved and e.resolved.lower().startswith("http://"):
            findings.append(
                Finding(
                    "dep.insecure-source",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"{e.name}@{e.version} is downloaded over an unencrypted connection",
                    line=e.line,
                    evidence=redact_url(e.resolved)[:100],
                    remediation="Regenerate the lockfile against an https registry.",
                )
            )
        if e.resolved and url_has_credentials(e.resolved):
            findings.append(
                Finding(
                    "dep.index-credentials",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"Lockfile URL for {e.name} embeds a credential",
                    line=e.line,
                    evidence=redact_url(e.resolved)[:100],
                    remediation="Revoke the token and regenerate the lockfile without credentials in the registry URL.",
                    fingerprint_seed=f"lock-credentials|{e.name}|{e.version}",
                )
            )
    if use_osv:
        live = [e for e in entries if e.registry and in_diff(range(e.line, e.line + 1) if e.line else range(0))]
        findings += _osv_findings(path, [(e.ecosystem, e.name, e.version, e.line) for e in live], client)
    return findings


def scan(
    path: str, text: str, changed_lines: set[int] | None = None, use_osv: bool = False, osv_client: "osv.OSVClient | None" = None
) -> list[Finding]:
    deps: list[Dependency] = []
    settings: list[SourceSetting] = []
    findings: list[Finding] = []
    base = path.rsplit("/", 1)[-1]
    base_lower = base.lower()
    check_unpinned = True

    def in_diff(lines: range) -> bool:
        return changed_lines is None or len(lines) == 0 or any(n in changed_lines for n in lines)

    if base_lower in NPM_LOCKFILES or base_lower in PY_LOCKFILES:
        ecosystem = "npm" if base_lower in NPM_LOCKFILES else "PyPI"
        client = (osv_client or osv.OSVClient()) if use_osv else None
        return _scan_lockfile(path, text, ecosystem, in_diff, use_osv, client)
    if REQ_FILE_RE.search(path):
        deps, settings = parse_requirements(text)
        # A .in file is pip-compile input: ranges there are the point.
        check_unpinned = not base_lower.endswith(".in")
    elif base == "pyproject.toml":
        deps, settings = parse_pyproject(text)
        # Libraries declare ranges in pyproject.toml on purpose; pinning belongs
        # in requirements files and lockfiles, so only those are checked.
        check_unpinned = False
    elif base == "package.json":
        deps, scripts = parse_package_json(text)
        for hook, (command, line) in scripts.items():
            if in_diff(range(line, line + 1) if line else range(0)) and HOOK_DANGER_RE.search(command):
                findings.append(
                    Finding(
                        "dep.install-script",
                        Category.DEPENDENCY,
                        Severity.HIGH,
                        path,
                        f"'{hook}' script downloads or evaluates code at install time",
                        line=line,
                        evidence=redact_url(command)[:160],
                        remediation="Install hooks run on every developer laptop and CI runner. "
                        "Move this into an explicit build step.",
                    )
                )
    else:
        return []

    findings += _setting_findings(path, settings, in_diff)
    deps = [d for d in deps if in_diff(d.lines())]
    for dep in deps:
        version = dep.pinned_version
        shown = f"'{dep.name}' (installed as '{dep.alias}')" if dep.alias else f"'{dep.name}'"
        entry = _known_bad_entry(dep.ecosystem, dep.name, version)
        if entry:
            label = f"{dep.name}{'@' + version if version else ''}"
            if dep.alias:
                label += f" (installed as '{dep.alias}')"
            findings.append(_malicious(path, label, dep.line, entry))
            continue
        target = typosquat_target(dep.name, dep.ecosystem)
        if target:
            findings.append(
                Finding(
                    "dep.typosquat",
                    Category.DEPENDENCY,
                    Severity.HIGH,
                    path,
                    f"{shown} looks like a typosquat of the popular package '{target}'",
                    line=dep.line,
                    remediation="Fix the name if it is a typo. Otherwise confirm the publisher before installing.",
                )
            )
        if dep.source:
            if _is_insecure(dep.source):
                findings.append(
                    Finding(
                        "dep.insecure-source",
                        Category.DEPENDENCY,
                        Severity.HIGH,
                        path,
                        f"{dep.name} is fetched over an unencrypted connection: {redact_url(dep.source)[:100]}",
                        line=dep.line,
                        remediation="Use https so the download cannot be swapped in transit.",
                    )
                )
            elif _is_vcs(dep.source) and not SHA_RE.search(dep.source):
                findings.append(
                    Finding(
                        "dep.unpinned-vcs",
                        Category.DEPENDENCY,
                        Severity.MEDIUM,
                        path,
                        f"{dep.name} comes from a git ref that is not a commit hash, so its contents can change under you",
                        line=dep.line,
                        evidence=redact_url(dep.source)[:100],
                        remediation="Pin to a full 40-character commit SHA.",
                    )
                )
            if url_has_credentials(dep.source):
                findings.append(
                    Finding(
                        "dep.index-credentials",
                        Category.DEPENDENCY,
                        Severity.HIGH,
                        path,
                        f"Download URL for {dep.name} embeds a credential",
                        line=dep.line,
                        evidence=redact_url(dep.source)[:100],
                        remediation="Revoke the token and pass it through an environment variable instead.",
                        fingerprint_seed=f"source-credentials|{dep.name}|{redact_url(dep.source)[:100]}",
                    )
                )
        elif check_unpinned and version is None and not dep.hashed:
            floating = dep.spec in ("", "*", "x", "latest") or (
                dep.ecosystem == "npm" and re.fullmatch(r"[A-Za-z][A-Za-z0-9._\-]*", dep.spec) is not None
            )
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
        findings += _osv_findings(path, [(d.ecosystem, d.name, d.pinned_version, d.line) for d in pinned], client)
    return findings
