"""Secret detection.

Three layers, cheapest first:

1. Provider rules: anchored regexes for credential formats with a known
   prefix or structure (GitHub, GitLab, AWS, Stripe, Slack, OpenAI, Anthropic,
   Hugging Face, PyPI, npm, PEM keys, database connection strings and more).
2. Structural validation where the format allows it. GitHub's newer tokens
   carry a CRC32 checksum in their last six characters, so a match with a
   valid checksum is almost certainly a real token, and a match without one
   is probably a test string. Discord bot tokens start with the base64 of a
   numeric user id. Weakly structured formats are gated on the entropy of
   their random part and on a placeholder filter.
3. A generic rule for ``secret = "..."`` style assignments, gated by Shannon
   entropy, a placeholder filter and a list of key names that hold
   configuration rather than secrets (``token_url``, ``tokenizer_name``).

Engineering rules that keep this safe to run on hostile pull requests:

* Every regex is linear time. Runs of token characters are consumed with
  possessive quantifiers and may only start where the previous character is
  not a token character, so a long run cannot be re-tried at every offset.
* Provider rules apply to lines of any length, so minifying a file onto one
  line does not hide a key. Only the noisier generic rule skips very long lines.
* Every match is redacted before it leaves this module: evidence shows only the
  public, fixed prefix of a format (``ghp_``, ``AKIA``), never its random part,
  and the fingerprint is derived with PBKDF2 so a published fingerprint cannot
  be cheaply tested against a password dictionary.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import functools
import hashlib
import math
import posixpath
import re
import string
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
# The generic rule is noisy on minified bundles; provider rules have no limit.
GENERIC_MAX_LINE = 4000
# Past this many findings in one file the rest are summarised in one finding,
# so a file stuffed with fake keys cannot make the scan (and the PR comment) huge.
MAX_FINDINGS_PER_FILE = 200

PLACEHOLDER_RE = re.compile(
    r"(example|x{5,}|your[_-]|changeme|change_me|dummy|placeholder|sample|redacted|insert|replace|"
    # "fake" only as a word: four random letters spell it about once in 30 000 AWS key ids.
    r"(?:^|[_\-.])fake|fake(?:[_\-.]|$)|<[^>]+>|\*{3,}|\.\.\.|"
    # Template and interpolation syntax: ${VAR}, {{ var }}, f"{expr()}", %(name)s, $VAR.
    # A lone brace, as in a real password, is not one.
    r"\$\{|\{\{|\{[^{}]*\}|%\(\w+\)s|^\$[A-Za-z_]\w*$)",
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


def redact(secret: str, reveal: int = 0) -> str:
    """Mask a secret. ``reveal`` is the length of its public, fixed prefix (``ghp_``);
    nothing of the random part is ever shown, however short the secret is."""
    reveal = max(0, min(reveal, len(secret) // 2))
    return f"{secret[:reveal]}{'*' * 8} ({len(secret)} chars)"


@functools.lru_cache(maxsize=4096)
def secret_fingerprint(value: str) -> str:
    """Stable, line-independent identity for a secret that does not reveal it.

    A plain SHA-256 of a short password can be reversed with a dictionary in
    seconds, and fingerprints end up in SARIF files and PR comments. PBKDF2
    makes each guess ten thousand times more expensive."""
    return hashlib.pbkdf2_hmac("sha256", value.encode(), b"chokepoint/secret-fingerprint/v1", 10_000).hex()


def looks_like_placeholder(value: str) -> bool:
    for m in PLACEHOLDER_RE.finditer(value):
        word = m.group()
        # Placeholder words are written in one case ("xxxxx", "EXAMPLE", "Sample").
        # Random characters that spell "xXxxX" or "sAmPle" are part of a real key.
        # Template syntax ("{expr()}", "<token>") is a placeholder in any case.
        if not word[:1].isalpha() or word in (word.lower(), word.upper(), word.title()):
            return True
    if len(set(value)) <= 3:
        return True
    return False


# A validator sees the matched value, its random part (the value without its
# public prefix) and the match, and returns (keep, severity, note).
Validator = Callable[[str, str, "re.Match[str]"], tuple[bool, Severity, str]]

# Token characters shared by most formats. A rule may only start where the
# previous character is not one of these (see _lit), so a long run of token
# characters is tried once, not at every offset: every rule stays linear time.
_T = r"A-Za-z0-9_\-"
_START = rf"(?<![{_T}])"
_END = rf"(?![{_T}])"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    remediation: str
    group: int | str = 1
    validator: Validator | None = None
    # Cheap substring prefilter: the regex runs only if one of these occurs in the file.
    keywords: tuple[str, ...] = ()
    # Compare keywords against the lower-cased file (for case-insensitive rules).
    keywords_ignore_case: bool = False
    # Regex for the public, fixed part at the start of the value. It is shown in
    # evidence and excluded from the placeholder and entropy checks.
    prefix: str = ""
    # Drop matches whose random part looks like a placeholder (``xxxx``, ``EXAMPLE``).
    placeholder_check: bool = True
    # Drop matches whose random part has less entropy than this (bits per char).
    min_entropy: float = 0.0
    # The matched value is not itself secret (a PEM header) and is shown as is.
    public_value: bool = False


def _github_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    if github_token_valid(value):
        return True, Severity.CRITICAL, "checksum verified"
    return True, Severity.MEDIUM, "checksum does not match, likely a test value"


def _npm_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    # npm adopted GitHub's token format; a matching CRC32 only ever raises confidence.
    if github_token_valid(value):
        return True, Severity.CRITICAL, "checksum verified"
    return True, Severity.HIGH, ""


def _mixed_alnum_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    # Random tokens mix letters and digits; identifiers like r8_some_function_name do not.
    has_digit = any(c.isdigit() for c in body)
    has_alpha = any(c.isalpha() for c in body)
    return has_digit and has_alpha, Severity.HIGH, ""


def _discord_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    # The first segment is the base64 of the bot's numeric user id (a snowflake).
    head = value.split(".", 1)[0]
    try:
        decoded = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
    except (binascii.Error, ValueError):
        return False, Severity.HIGH, ""
    if decoded.isdigit() and 17 <= len(decoded) <= 20:
        return True, Severity.HIGH, "bot id decoded"
    return False, Severity.HIGH, ""


_QUOTES = "\"'`"


def _private_key_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    text = match.string
    service_account = text.find('"service_account"', max(0, match.start() - 4096), match.end() + 8192) >= 0
    kind = "GCP service account key" if service_account else ""
    if match.group("body"):
        return True, Severity.CRITICAL, kind or "key material follows"
    start, end = match.start(1), match.end(1)
    quoted_before = start > 0 and text[start - 1] in _QUOTES
    quoted_after = end < len(text) and text[end] in _QUOTES
    if (quoted_before and quoted_after) or text.startswith(("\\n", "\\r"), end):
        # A bare PEM header inside a string constant: PEM parsers and their tests.
        return True, Severity.MEDIUM, "header only, no key material"
    return True, Severity.HIGH, kind or "header without key body"


_LOCAL_HOST_RE = re.compile(
    r"(?i)^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|[a-z0-9\-]+\.(?:local|localhost|test)|"
    # A bare service name with no dots, as in docker-compose: postgres://app:pw@db/app
    r"[a-z][a-z0-9_\-]*)$"
)
_DEFAULT_PASSWORD_RE = re.compile(
    r"(?i)^(?:my|db|the|some|user|app)?[_\-]?(?:pass(?:word|wd)?|pwd|secret|root|admin|postgres|mysql|redis|guest|"
    r"test|user|default|rabbitmq|mongo|sa)\d{0,4}$"
)


_CONN_SCHEME_RE = re.compile(
    r"(?i)(?<![a-z0-9+.\-])((?:git\+)?(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|clickhouse|"
    r"cockroachdb|snowflake|oracle|https?|ftps?|sftp|smtps?|ldaps?)(?:\+[a-z0-9]+)?)\Z"
)


def _connection_string_validator(value: str, body: str, match: re.Match[str]) -> tuple[bool, Severity, str]:
    # The pattern starts at "://" so the regex engine can search for that literal;
    # the scheme in front of it is checked here.
    start = match.start()
    scheme_match = _CONN_SCHEME_RE.search(match.string, max(0, start - 40), start)
    if not scheme_match:
        return False, Severity.HIGH, ""
    scheme = scheme_match.group(1).lower()
    user, host = match.group("user"), match.group("host")
    if looks_like_placeholder(value) or value.lower() == user.lower() or _DEFAULT_PASSWORD_RE.match(value):
        return False, Severity.HIGH, ""
    if looks_like_placeholder(host) or host.lower() in {"host", "hostname", "server", "domain"}:
        return False, Severity.HIGH, ""
    if _LOCAL_HOST_RE.match(host):
        return True, Severity.MEDIUM, f"{scheme}, local development host"
    return True, Severity.HIGH, scheme


def _lit(literal: str, before: str = _T) -> str:
    """``literal`` as a regex that matches only where the preceding character is not
    in ``before``. The literal comes first so the regex engine can find it with a
    fast substring search; the boundary is a lookbehind placed after it."""
    return re.escape(literal) + rf"(?<![{before}].{{{len(literal)}}})"


ROTATE = "Revoke this credential at the provider now, then remove it from git history; deleting the line is not enough."
WEBHOOK = "Delete and recreate this webhook; anyone with the URL can post to it."

RULES: list[Rule] = [
    Rule(
        "secret.github-token",
        "GitHub token",
        re.compile(rf"({_lit('gh')}[pousr]_[A-Za-z0-9]{{36}}){_END}"),
        Severity.HIGH,
        ROTATE,
        validator=_github_validator,
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        prefix=r"gh[pousr]_",
        # The checksum is a far stronger signal than a substring heuristic.
        placeholder_check=False,
    ),
    Rule(
        "secret.github-fine-grained-pat",
        "GitHub fine-grained token",
        re.compile(rf"({_lit('github_pat_')}[A-Za-z0-9]{{22}}_[A-Za-z0-9]{{59}}){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("github_pat_",),
        prefix="github_pat_",
    ),
    Rule(
        "secret.gitlab-token",
        "GitLab token",
        re.compile(rf"({_lit('gl')}(?:pat|dt|rt|ptt)-[{_T}]{{20,300}}+){_END}"),
        Severity.HIGH,
        ROTATE,
        keywords=("glpat-", "gldt-", "glrt-", "glptt-"),
        prefix=r"gl(?:pat|dt|rt|ptt)-",
        min_entropy=3.0,
    ),
    Rule(
        "secret.aws-access-key-id",
        "AWS access key ID",
        re.compile(rf"({_lit('A', 'A-Z0-9')}(?:KIA|SIA|BIA|CCA)[A-Z2-7]{{16}})(?![A-Z0-9])"),
        Severity.HIGH,
        ROTATE,
        keywords=("AKIA", "ASIA", "ABIA", "ACCA"),
        prefix="AKIA|ASIA|ABIA|ACCA",
    ),
    Rule(
        "secret.aws-secret-access-key",
        "AWS secret access key",
        re.compile(
            r"(?i)(?:aws.{0,24}secret.{0,24}?|secretaccesskey[\"']?)[\"'=:\s]\s{0,8}[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"
        ),
        Severity.CRITICAL,
        ROTATE,
        keywords=("aws", "secretaccesskey"),
        keywords_ignore_case=True,
        # Real keys sit near 5 bits/char; a 40-char hex digest cannot exceed 4.
        min_entropy=4.2,
    ),
    Rule(
        "secret.private-key",
        "Private key block",
        re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
            r"(?P<body>(?:[ \t\r\n]|\\[rn])++(?:[A-Za-z0-9+/]{4}|Proc-Type:|Version:|Comment:))?"
        ),
        Severity.CRITICAL,
        ROTATE,
        validator=_private_key_validator,
        keywords=("PRIVATE KEY",),
        placeholder_check=False,
        public_value=True,
    ),
    Rule(
        "secret.slack-token",
        "Slack token",
        re.compile(rf"({_lit('x', _T + '.')}(?:ox[abposre](?:\.xox[bp])?|app)-[A-Za-z0-9\-]{{10,250}}+)(?![A-Za-z0-9\-])"),
        Severity.HIGH,
        ROTATE,
        keywords=("xox", "xapp-"),
        prefix=r"(?:xox[abposre](?:\.xox[bp])?|xapp)-",
    ),
    Rule(
        "secret.slack-webhook",
        "Slack incoming webhook",
        re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}+/B[A-Z0-9]{8,}+/[A-Za-z0-9]{24})(?![A-Za-z0-9])"),
        Severity.HIGH,
        WEBHOOK,
        keywords=("hooks.slack.com",),
        prefix=r"https://hooks\.slack\.com/services/",
    ),
    Rule(
        "secret.discord-webhook",
        "Discord webhook",
        re.compile(rf"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{{17,20}}/[{_T}]{{60,80}}+){_END}"),
        Severity.HIGH,
        WEBHOOK,
        keywords=("/api/webhooks/",),
        prefix=r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/",
    ),
    Rule(
        "secret.discord-bot-token",
        "Discord bot token",
        re.compile(rf"{_START}([MNO][{_T}]{{23,27}}+\.[{_T}]{{6}}\.[{_T}]{{27,38}}+){_END}"),
        Severity.HIGH,
        ROTATE,
        validator=_discord_validator,
        # The token has no fixed prefix; code or config that holds one names Discord.
        keywords=("discord",),
        keywords_ignore_case=True,
    ),
    Rule(
        "secret.telegram-bot-token",
        "Telegram bot token",
        re.compile(rf"(?<![{_T}:])(\d{{8,10}}:AA[{_T}]{{33}}){_END}"),
        Severity.HIGH,
        ROTATE,
        keywords=(":AA",),
        prefix=r"\d+:",
    ),
    Rule(
        "secret.stripe-live-key",
        "Stripe live secret key",
        re.compile(rf"([sr](?<![{_T}][sr])k_live_[A-Za-z0-9]{{24,99}}+){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("_live_",),
        prefix=r"[sr]k_live_",
    ),
    Rule(
        "secret.sendgrid-api-key",
        "SendGrid API key",
        re.compile(rf"({_lit('SG.')}[{_T}]{{22}}\.[{_T}]{{43}}){_END}"),
        Severity.HIGH,
        ROTATE,
        keywords=("SG.",),
        prefix=r"SG\.",
    ),
    Rule(
        "secret.twilio-api-key",
        "Twilio API key SID",
        re.compile(rf"({_lit('SK', 'A-Za-z0-9')}[0-9a-f]{{32}})(?![A-Za-z0-9])"),
        Severity.HIGH,
        ROTATE,
        validator=_mixed_alnum_validator,
        # "SK" plus 32 hex digits is too generic to flag in a file that never mentions Twilio.
        keywords=("twilio",),
        keywords_ignore_case=True,
        prefix="SK",
        min_entropy=2.5,
    ),
    Rule(
        "secret.google-api-key",
        "Google API key",
        re.compile(rf"({_lit('AIza')}[{_T}]{{35}}){_END}"),
        Severity.HIGH,
        ROTATE,
        keywords=("AIza",),
        prefix="AIza",
    ),
    Rule(
        "secret.openai-api-key",
        "OpenAI API key",
        re.compile(rf"({_lit('sk-')}(?:proj-|svcacct-|admin-)?[{_T}]{{20,200}}T3BlbkFJ[{_T}]{{20,200}}+){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("T3BlbkFJ",),
        prefix=r"sk-(?:proj-|svcacct-|admin-)?",
    ),
    Rule(
        "secret.anthropic-api-key",
        "Anthropic API key",
        re.compile(rf"({_lit('sk-ant-')}(?:api|admin|oat|ort)\d{{2}}-[{_T}]{{80,120}}+){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("sk-ant-",),
        prefix=r"sk-ant-[a-z]+\d{2}-",
    ),
    Rule(
        "secret.groq-api-key",
        "Groq API key",
        re.compile(rf"({_lit('gsk_')}[A-Za-z0-9]{{52}}){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("gsk_",),
        prefix="gsk_",
        min_entropy=3.5,
    ),
    Rule(
        "secret.replicate-api-token",
        "Replicate API token",
        re.compile(rf"({_lit('r8_')}[A-Za-z0-9]{{37}}){_END}"),
        Severity.HIGH,
        ROTATE,
        validator=_mixed_alnum_validator,
        keywords=("r8_",),
        prefix="r8_",
        min_entropy=3.5,
    ),
    Rule(
        "secret.huggingface-token",
        "Hugging Face token",
        re.compile(rf"((?:{_lit('hf_')}|{_lit('api_org_')})[A-Za-z]{{34}}){_END}"),
        Severity.HIGH,
        ROTATE,
        keywords=("hf_", "api_org_"),
        prefix="hf_|api_org_",
    ),
    Rule(
        "secret.wandb-api-key",
        "Weights & Biases API key",
        re.compile(r"(?i)(?<![a-z0-9])wandb[\w.\-]{0,30}+(?:\(\s{0,4}key\s{0,4}=)?[\s\"'=:,]{1,8}+([0-9a-f]{40})(?![0-9a-z])"),
        Severity.HIGH,
        ROTATE,
        keywords=("wandb",),
        keywords_ignore_case=True,
        min_entropy=2.5,
    ),
    Rule(
        "secret.databricks-token",
        "Databricks personal access token",
        re.compile(rf"({_lit('dapi', 'A-Za-z0-9')}[0-9a-f]{{32}}(?:-\d)?)(?![A-Za-z0-9])"),
        Severity.HIGH,
        ROTATE,
        keywords=("dapi",),
        prefix="dapi",
        min_entropy=2.5,
    ),
    Rule(
        "secret.pypi-token",
        "PyPI upload token",
        # The base64 of the macaroon's location field: "pypi.org" or "test.pypi.org".
        re.compile(rf"({_lit('pypi-')}(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[{_T}]{{50,1000}}+){_END}"),
        Severity.CRITICAL,
        ROTATE,
        keywords=("pypi-AgE",),
        prefix=r"pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)",
    ),
    Rule(
        "secret.npm-token",
        "npm access token",
        re.compile(rf"({_lit('npm_')}[A-Za-z0-9]{{36}}){_END}"),
        Severity.HIGH,
        ROTATE,
        validator=_npm_validator,
        keywords=("npm_",),
        prefix="npm_",
        min_entropy=3.0,
    ),
    Rule(
        "secret.jwt",
        "JSON Web Token",
        re.compile(rf"({_lit('eyJ')}[{_T}]{{10,}}+\.eyJ[{_T}]{{10,}}+\.[{_T}]{{10,}}+)"),
        Severity.MEDIUM,
        "Treat the token as exposed: expire it and rotate the signing key if it is long-lived.",
        keywords=("eyJ",),
        prefix="eyJ",
    ),
    # Last, so a provider token used as the password (https://oauth2:glpat-...@host)
    # is reported once, by its provider rule.
    Rule(
        "secret.connection-string-password",
        "Password in connection string",
        re.compile(r"://(?P<user>[^:/?#@\s'\"<>`]{1,128}+):(?P<pw>[^@/?#\s'\"<>`]{1,256}+)@(?P<host>[^/?#:@\s'\"<>`,;]{1,255}+)"),
        Severity.HIGH,
        "Rotate this password, then load the connection string from the environment or a secret manager.",
        group="pw",
        validator=_connection_string_validator,
        keywords=("://",),
        placeholder_check=False,
    ),
]
_PREFIXES = {rule.rule_id: re.compile(rule.prefix) for rule in RULES if rule.prefix}

GENERIC_RE = re.compile(
    r"""(?x)
    (?<![A-Za-z0-9_.\-])
    (?P<key>[A-Za-z0-9_.\-]{1,80}+)        # possessive: a key is never re-split
    [ \t]*+["']?[ \t]*+(?::=|=>|=|:)[ \t]*+
    (?:
        (?P<q>["'])(?P<value>[^"'\s]{12,200}+)(?P=q)
      | (?P<bare>[A-Za-z0-9_\-+/=.~]{16,200}+)(?=[ \t]*+(?:\#|\r?$))
    )
    """
)
_GENERIC_KEYWORDS = r"secret|token|passw|pwd|api[_\-]?key|access[_\-]?key|private[_\-]?key|auth"
GENERIC_KEYWORD_RE = re.compile("(?i)" + _GENERIC_KEYWORDS)
# The same search without IGNORECASE, run on an ASCII-lowered copy: about ten times faster.
_GENERIC_KEYWORD_LOWER_RE = re.compile(_GENERIC_KEYWORDS)
# Lowers ASCII only, so offsets in the copy are offsets in the original.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
# Keys that contain a keyword but name configuration, not a secret.
GENERIC_KEY_IGNORE_RE = re.compile(
    r"author|tokeniz|"
    r"(?:^|[_.\-])(?:url|uri|endpoint|path|file|filename|dir|name|type|method|mode|provider|header|scheme|domain|host|"
    r"label|prefix|field|length|len|count|size|limit|timeout|ttl|expiry|expires|format|version|algorithm|policy)$"
)
GENERIC_ENV_LOOKUP_RE = re.compile(r"(?i)environ|getenv|vault|secrets\.")
GENERIC_MIN_ENTROPY = 3.5
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_EMAIL_RE = re.compile(r"^[^@]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_SECRET_PATH_RE = re.compile(r"[a-z0-9_.\-]+(?:/[a-z0-9_.\-]+)+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# Formats where unquoted values are normal: API_KEY=abc in .env, api_key: abc in YAML.
_BARE_VALUE_SUFFIXES = (".env", ".yaml", ".yml", ".properties", ".ini", ".cfg", ".conf", ".pypirc", "dockerfile")


def _bare_values_allowed(path: str) -> bool:
    name = posixpath.basename(path).lower()
    return name.endswith(_BARE_VALUE_SUFFIXES) or name.startswith(".env")


def _generic_key_is_config(key: str) -> bool:
    normal = _CAMEL_RE.sub("_", key).lower()
    return bool(GENERIC_KEY_IGNORE_RE.search(normal)) or not GENERIC_KEYWORD_RE.search(key)


def _generic_value_ok(value: str, bare: bool) -> bool:
    if looks_like_placeholder(value) or shannon_entropy(value) < GENERIC_MIN_ENTROPY:
        return False
    # Credentials inside URLs are the connection-string rule's job.
    if _URL_RE.match(value) or _EMAIL_RE.match(value):
        return False
    # Secret-manager paths such as prod/payments/stripe-key: lowercase words and slashes.
    if _SECRET_PATH_RE.fullmatch(value):
        return False
    if bare and not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
        return False
    return True


def _line_index(text: str) -> list[int]:
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    return starts


@dataclass
class _Hit:
    rule_id: str
    title: str
    severity: Severity
    line: int
    value: str
    remediation: str
    note: str
    reveal: int
    public: bool = False


def scan_text(path: str, text: str, changed_lines: set[int] | None = None) -> list[Finding]:
    """Scan a whole file. Each rule runs once over the full text, and offsets are
    mapped back to line numbers, which is several times faster than looping lines."""
    hits: list[_Hit] = []
    # Offsets of values already reported, kept sorted and disjoint so an overlap
    # test is a binary search (a quadratic scan here was a denial of service).
    claimed_starts: list[int] = []
    claimed_ends: list[int] = []
    starts = _line_index(text)
    lines = text.split("\n")
    lower: str | None = None
    line_cache: dict[int, bool] = {}

    def line_ok(lineno: int) -> bool:
        ok = line_cache.get(lineno)
        if ok is None:
            ok = (changed_lines is None or lineno in changed_lines) and IGNORE_MARKER not in lines[lineno - 1]
            line_cache[lineno] = ok
        return ok

    def overlaps(start: int, end: int) -> bool:
        i = bisect.bisect_right(claimed_ends, start)
        return i < len(claimed_ends) and claimed_starts[i] < end

    for rule in RULES:
        if rule.keywords:
            if rule.keywords_ignore_case:
                lower = text.translate(_ASCII_LOWER) if lower is None else lower
                if not any(k in lower for k in rule.keywords):
                    continue
            elif not any(k in text for k in rule.keywords):
                continue
        prefix = _PREFIXES.get(rule.rule_id)
        new_spans: list[tuple[int, int]] = []
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.group)
            # Report the line the secret itself is on, not where the context began.
            lineno = bisect.bisect_right(starts, start)
            if not line_ok(lineno) or overlaps(start, end):
                continue
            value = match.group(rule.group)
            head = prefix.match(value) if prefix else None
            reveal = head.end() if head else 0
            body = value[reveal:]
            if rule.placeholder_check and looks_like_placeholder(body):
                continue
            if rule.min_entropy and shannon_entropy(body) < rule.min_entropy:
                continue
            severity, note = rule.severity, ""
            if rule.validator:
                keep, severity, note = rule.validator(value, body, match)
                if not keep:
                    continue
            new_spans.append((start, end))
            hits.append(
                _Hit(rule.rule_id, rule.title, severity, lineno, value, rule.remediation, note, reveal, rule.public_value)
            )
        if new_spans:
            merged = sorted([*zip(claimed_starts, claimed_ends, strict=True), *new_spans])
            claimed_starts = [s for s, _ in merged]
            claimed_ends = [e for _, e in merged]

    if not path.endswith(GENERIC_SKIP_SUFFIXES):
        bare_ok = _bare_values_allowed(path)
        # Find candidate lines with a cheap keyword search first; the full
        # assignment regex only runs on those lines.
        lower = text.translate(_ASCII_LOWER) if lower is None else lower
        candidate_lines = sorted({bisect.bisect_right(starts, m.start()) for m in _GENERIC_KEYWORD_LOWER_RE.finditer(lower)})
        for lineno in candidate_lines:
            line = lines[lineno - 1]
            if len(line) > GENERIC_MAX_LINE or not line_ok(lineno):
                continue
            offset = starts[lineno - 1]
            for match in GENERIC_RE.finditer(line):
                bare = match.group("bare") is not None
                if bare and not bare_ok:
                    continue
                group = "bare" if bare else "value"
                key, value = match.group("key"), match.group(group)
                if _generic_key_is_config(key):
                    continue
                if overlaps(offset + match.start(group), offset + match.end(group)):
                    continue
                if not _generic_value_ok(value, bare):
                    continue
                # References such as os.environ["X"] or a vault lookup are not literals.
                if GENERIC_ENV_LOOKUP_RE.search(line, 0, match.start()):
                    continue
                hits.append(
                    _Hit(
                        "secret.generic-high-entropy",
                        f"High-entropy value assigned to '{key}'",
                        Severity.MEDIUM,
                        lineno,
                        value,
                        "Load this value from the environment or a secret manager instead of the source tree.",
                        f"entropy {shannon_entropy(value):.2f} bits/char",
                        0,
                    )
                )

    # When truncating, keep the most severe findings, then list them in file order.
    hits.sort(key=lambda h: (-h.severity, h.line, h.rule_id))
    kept, rest = hits[:MAX_FINDINGS_PER_FILE], hits[MAX_FINDINGS_PER_FILE:]
    kept.sort(key=lambda h: (h.line, h.rule_id))
    findings = [_finding(path, h) for h in kept]
    if rest:
        findings.append(
            Finding(
                rule_id="secret.too-many-findings",
                category=Category.SECRET,
                severity=max(h.severity for h in rest),
                path=path,
                line=min(h.line for h in rest),
                message=f"{len(rest)} more possible secret(s) in this file were not listed individually",
                remediation="Review the whole file; a file this full of credentials is usually a dump or a fixture.",
                fingerprint_seed=f"too-many:{len(rest)}",
            )
        )
    return findings


def _finding(path: str, hit: _Hit) -> Finding:
    message = hit.title + (f" ({hit.note})" if hit.note else "")
    return Finding(
        rule_id=hit.rule_id,
        category=Category.SECRET,
        severity=hit.severity,
        path=path,
        line=hit.line,
        message=message,
        evidence=hit.value if hit.public else redact(hit.value, hit.reveal),
        remediation=hit.remediation,
        fingerprint_seed=secret_fingerprint(hit.value),
    )
