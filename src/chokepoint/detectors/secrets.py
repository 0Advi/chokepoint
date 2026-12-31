"""Secret detection.

Three layers, cheapest first:

1. Provider rules: anchored regexes for credential formats with a known
   prefix (GitHub, AWS, Stripe, Slack, OpenAI, Anthropic, Hugging Face, PEM keys).
2. Structural validation where the format allows it. GitHub's newer tokens
   carry a CRC32 checksum in their last six characters, so a match with a
   valid checksum is almost certainly a real token, and a match without one
   is probably a test string. That one check removes most false positives
   for the most common leak in practice.
3. A generic rule for ``secret = "..."`` style assignments, gated by Shannon
   entropy and a placeholder filter so it does not fire on ``password = "changeme"``.

Every match is redacted before it leaves this module.
"""

from __future__ import annotations

import bisect
import hashlib
import math
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from ..findings import Category, Finding, Severity

IGNORE_MARKER = "chokepoint:ignore"
BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# Files whose high-entropy strings are integrity hashes, not secrets.
GENERIC_SKIP_SUFFIXES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "go.sum",
    ".min.js",
    ".map",
    ".svg",
)

PLACEHOLDER_RE = re.compile(
    r"(example|xxxx|your[_-]|changeme|change_me|dummy|placeholder|sample|redacted|"
    r"insert|replace|fake|<[^>]+>|\*{3,}|\.\.\.|\{)",  # '{' covers f-strings and templates
    re.IGNORECASE,
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base62_encode(number: int) -> str:
    if number == 0:
        return "0"
    out = []
    while number:
        number, rem = divmod(number, 62)
        out.append(BASE62[rem])
    return "".join(reversed(out))


def github_checksum(body: str) -> str:
    """Six-character base62 CRC32 checksum used by ghp_/gho_/ghu_/ghs_/ghr_ tokens."""
    return base62_encode(zlib.crc32(body.encode())).rjust(6, "0")


def github_token_valid(token: str) -> bool:
    _, _, rest = token.partition("_")
    if len(rest) != 36:
        return False
    return github_checksum(rest[:30]) == rest[30:]


def redact(secret: str, keep: int = 4) -> str:
    keep = min(keep, max(len(secret) // 4, 1))
    return f"{secret[:keep]}{'*' * 8} ({len(secret)} chars)"


def looks_like_placeholder(value: str) -> bool:
    if PLACEHOLDER_RE.search(value):
        return True
    if len(set(value)) <= 3:
        return True
    return False


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    remediation: str
    group: int = 0
    # Optional check that upgrades or downgrades confidence. Returns
    # (keep, severity, note).
    validator: Callable[[str], tuple[bool, Severity, str]] | None = None
    # Cheap substring prefilter: the regex runs only if one of these occurs in the file.
    keywords: tuple[str, ...] = ()


def _github_validator(token: str) -> tuple[bool, Severity, str]:
    if github_token_valid(token):
        return True, Severity.CRITICAL, "checksum verified"
    return True, Severity.MEDIUM, "checksum does not match, likely a test value"


def _placeholder_validator(severity: Severity) -> Callable[[str], tuple[bool, Severity, str]]:
    def check(value: str) -> tuple[bool, Severity, str]:
        if looks_like_placeholder(value):
            return False, severity, "placeholder"
        return True, severity, ""

    return check


ROTATE = "Revoke this credential at the provider now, then remove it from git history; deleting the line is not enough."

RULES: list[Rule] = [
    Rule(
        "secret.github-token",
        "GitHub token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b"),
        Severity.HIGH,
        ROTATE,
        1,
        _github_validator,
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    Rule(
        "secret.github-fine-grained-pat",
        "GitHub fine-grained token",
        re.compile(r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        Severity.CRITICAL,
        ROTATE,
        1,
        keywords=("github_pat_",),
    ),
    Rule(
        "secret.aws-access-key-id",
        "AWS access key ID",
        re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})(?![A-Z0-9])"),
        Severity.HIGH,
        ROTATE,
        1,
        _placeholder_validator(Severity.HIGH),
        keywords=("AKIA", "ASIA", "ABIA", "ACCA"),
    ),
    Rule(
        "secret.aws-secret-access-key",
        "AWS secret access key",
        re.compile(r"(?i)aws.{0,24}secret.{0,24}?['\"=:\s]\s*['\"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
        Severity.CRITICAL,
        ROTATE,
        1,
        _placeholder_validator(Severity.CRITICAL),
        keywords=("aws", "AWS", "Aws"),
    ),
    Rule(
        "secret.private-key",
        "Private key block",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
        Severity.CRITICAL,
        ROTATE,
        1,
        keywords=("PRIVATE KEY",),
    ),
    Rule(
        "secret.slack-token",
        "Slack token",
        re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,72})\b"),
        Severity.HIGH,
        ROTATE,
        1,
        _placeholder_validator(Severity.HIGH),
        keywords=("xox",),
    ),
    Rule(
        "secret.slack-webhook",
        "Slack incoming webhook",
        re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24})"),
        Severity.HIGH,
        ROTATE,
        1,
        keywords=("hooks.slack.com",),
    ),
    Rule(
        "secret.stripe-live-key",
        "Stripe live secret key",
        re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\b"),
        Severity.CRITICAL,
        ROTATE,
        1,
        keywords=("_live_",),
    ),
    Rule(
        "secret.google-api-key",
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
        Severity.HIGH,
        ROTATE,
        1,
        keywords=("AIza",),
    ),
    Rule(
        "secret.openai-api-key",
        "OpenAI API key",
        re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})"),
        Severity.CRITICAL,
        ROTATE,
        1,
        keywords=("T3BlbkFJ",),
    ),
    Rule(
        "secret.anthropic-api-key",
        "Anthropic API key",
        re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,120})"),
        Severity.CRITICAL,
        ROTATE,
        1,
        keywords=("sk-ant-",),
    ),
    Rule(
        "secret.huggingface-token",
        "Hugging Face token",
        re.compile(r"\b(hf_[A-Za-z]{34})\b"),
        Severity.HIGH,
        ROTATE,
        1,
        _placeholder_validator(Severity.HIGH),
        keywords=("hf_",),
    ),
    Rule(
        "secret.jwt",
        "JSON Web Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
        Severity.MEDIUM,
        "Treat the token as exposed: expire it and rotate the signing key if it is long-lived.",
        1,
        keywords=("eyJ",),
    ),
]

GENERIC_RE = re.compile(
    r"""(?ix)
    (?P<key>[a-z0-9_.\-]*(?:secret|token|passwd|password|pwd|api[_\-]?key|access[_\-]?key|
        private[_\-]?key|client[_\-]?secret|auth)[a-z0-9_.\-]*)
    [ \t]*["']?[ \t]*(?:=|:|:=|=>)[ \t]*
    (?P<q>["'])(?P<value>[^"'\s]{12,200})(?P=q)
    """
)
GENERIC_KEYWORD_RE = re.compile(r"(?i)secret|token|passw|pwd|api[_\-]?key|access[_\-]?key|private[_\-]?key|auth")
GENERIC_MIN_ENTROPY = 3.5


def _line_index(text: str) -> list[int]:
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    return starts


def scan_text(path: str, text: str, changed_lines: set[int] | None = None) -> list[Finding]:
    """Scan a whole file. Each rule runs once over the full text, and offsets are
    mapped back to line numbers, which is several times faster than looping lines."""
    findings: list[Finding] = []
    claimed: set[tuple[int, int]] = set()
    starts = _line_index(text)
    lines = text.split("\n")

    def line_ok(lineno: int) -> bool:
        if changed_lines is not None and lineno not in changed_lines:
            return False
        line = lines[lineno - 1]
        return IGNORE_MARKER not in line and len(line) <= 4000

    for rule in RULES:
        if rule.keywords and not any(k in text for k in rule.keywords):
            continue
        for match in rule.pattern.finditer(text):
            lineno = bisect.bisect_right(starts, match.start())
            if not line_ok(lineno):
                continue
            value = match.group(rule.group)
            severity, note = rule.severity, ""
            if rule.validator:
                keep, severity, note = rule.validator(value)
                if not keep:
                    continue
            claimed.add(match.span(rule.group))
            findings.append(_finding(rule.rule_id, rule.title, severity, path, lineno, value, rule.remediation, note))

    if not path.endswith(GENERIC_SKIP_SUFFIXES):
        # Find candidate lines with a cheap keyword search first; the full
        # assignment regex only runs on those lines.
        candidate_lines = sorted({bisect.bisect_right(starts, m.start()) for m in GENERIC_KEYWORD_RE.finditer(text)})
        for lineno in candidate_lines:
            if not line_ok(lineno):
                continue
            line, offset = lines[lineno - 1], starts[lineno - 1]
            for match in GENERIC_RE.finditer(line):
                start = offset + match.start("value")
                if any(s <= start < e for s, e in claimed):
                    continue
                value = match.group("value")
                if looks_like_placeholder(value) or shannon_entropy(value) < GENERIC_MIN_ENTROPY:
                    continue
                # References such as os.environ["X"] or a vault lookup are not literals.
                if re.search(r"(environ|getenv|vault|secrets\.)", line[: match.start()], re.IGNORECASE):
                    continue
                findings.append(
                    _finding(
                        "secret.generic-high-entropy",
                        f"High-entropy value assigned to '{match.group('key')}'",
                        Severity.MEDIUM,
                        path,
                        lineno,
                        value,
                        "Load this value from the environment or a secret manager instead of the source tree.",
                        f"entropy {shannon_entropy(value):.2f} bits/char",
                    )
                )
    findings.sort(key=lambda f: (f.line or 0, f.rule_id))
    return findings


def _finding(
    rule_id: str, title: str, severity: Severity, path: str, line: int, value: str, remediation: str, note: str
) -> Finding:
    message = title + (f" ({note})" if note else "")
    return Finding(
        rule_id=rule_id,
        category=Category.SECRET,
        severity=severity,
        path=path,
        line=line,
        message=message,
        evidence=redact(value),
        remediation=remediation,
        fingerprint_seed=hashlib.sha256(value.encode()).hexdigest(),
    )
