"""Hardening tests for the secret detector: linear-time regexes, evasion through
long lines, line numbers, redaction, new provider rules and false positives.

Every credential-shaped value is generated at run time; none is written here.
"""

import base64
import hashlib
import string
import time

import pytest

from chokepoint.detectors import secrets
from chokepoint.findings import Severity
from tests import fixtures as fx

HEX = "0123456789abcdef"
URLSAFE = fx.ALNUM + "_-"


def distinct(n):
    """Random value with no repeated character, so generic-rule tests never depend on
    whether the shared generator happened to produce a low-entropy string."""
    return "".join(fx.rng.sample(fx.ALNUM, n))


def scan(text, path="app/settings.py", **kw):
    return secrets.scan_text(path, text, **kw)


def ids(findings):
    return [f.rule_id for f in findings]


def only(findings, rule_id):
    found = [f for f in findings if f.rule_id == rule_id]
    assert found, f"{rule_id} not in {ids(findings)}"
    return found[0]


# --- generators (prefixes split so no literal in this file looks like a key) ---


def gitlab_pat():
    return "gl" + "pat-" + fx.rand(20, URLSAFE)


def npm_token(valid=True):
    body = fx.rand(30)
    return "npm" + "_" + body + (secrets.github_checksum(body) if valid else fx.rand(6))


def pypi_token():
    return "pypi-" + "AgEIcHlwaS5vcmc" + fx.rand(120, URLSAFE)


def replicate_token():
    return "r8" + "_" + fx.rand(30, string.ascii_letters) + fx.rand(7, string.digits)


def groq_key(n=52):
    return "gsk" + "_" + fx.rand(n)


def databricks_token():
    return "da" + "pi" + fx.rand(32, HEX)


def twilio_key():
    return "S" + "K" + fx.rand(32, HEX)


def sendgrid_key():
    return "SG" + "." + fx.rand(22, URLSAFE) + "." + fx.rand(43, URLSAFE)


def discord_bot_token(user_id="412345678901234567"):
    head = base64.urlsafe_b64encode(user_id.encode()).decode().rstrip("=")
    return head + "." + fx.rand(6, URLSAFE) + "." + fx.rand(27, URLSAFE)


def discord_webhook():
    return "https://discord.com/api/" + "webhooks/" + fx.rand(18, string.digits) + "/" + fx.rand(68, URLSAFE)


def telegram_token(marker="AA"):
    return fx.rand(9, string.digits) + ":" + marker + fx.rand(33, URLSAFE)


def anthropic_oauth():
    return "sk-" + "ant-" + "oat01-" + fx.rand(95, URLSAFE)


def hf_org_token():
    return "api" + "_org_" + fx.rand(34, string.ascii_letters)


def slack_app_token():
    return (
        "xa"
        + "pp-1-"
        + "A0"
        + fx.rand(9, string.ascii_uppercase + string.digits)
        + "-"
        + fx.rand(13, string.digits)
        + "-"
        + fx.rand(64, HEX)
    )


# --- linear time on hostile input ----------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        # One 4000-character line of "token" took over 90 seconds in the generic rule.
        "token" * 800,
        "x_token" * 600 + " =",
        "T3BlbkFJ\n" + "sk-" * 60_000,
        "eyJ-" * 50_000,
        "eyJ" + "a" * 200_000,
        "xoxb-" * 40_000,
        "sk-ant-api03-" * 15_000,
        # 20 000 matches of one rule on one line made the overlap check quadratic.
        ("-----BEGIN " + "PRIVATE KEY-----") * 20_000,
        "postgres://" + "a:" * 100_000,
        "api_key: " + "a" * 200_000,
    ],
    ids=lambda t: repr(t[:20]),
)
def test_hostile_input_is_linear_time(text):
    start = time.perf_counter()
    scan(text, path="hostile.env")
    assert time.perf_counter() - start < 3.0


# --- long lines, line numbers, encodings ------------------------------------------


def test_provider_rule_fires_on_a_very_long_line():
    # Minifying onto one line used to skip the line entirely.
    token = fx.github_token()
    found = scan("var a=" + "x" * 20_000 + f';var t="{token}";')
    assert only(found, "secret.github-token").severity is Severity.CRITICAL


def test_ignore_marker_still_applies_to_long_lines():
    assert scan("x" * 20_000 + f' T="{fx.github_token()}" // chokepoint:ignore') == []


def test_line_is_that_of_the_secret_not_of_its_context():
    found = scan(f'aws_secret_access_key =\n    "{fx.aws_secret()}"\n')
    assert only(found, "secret.aws-secret-access-key").line == 2


def test_changed_lines_use_the_line_of_the_secret():
    text = f'aws_secret_access_key =\n    "{fx.aws_secret()}"\n'
    assert scan(text, changed_lines={1}) == []
    assert ids(scan(text, changed_lines={2})) == ["secret.aws-secret-access-key"]


def test_crlf_files():
    text = f'DEBUG=1\r\nAPI_KEY={distinct(24)}\r\nT = "{fx.github_token()}"\r\n'
    found = scan(text, path=".env")
    assert [(f.rule_id, f.line) for f in found] == [("secret.generic-high-entropy", 2), ("secret.github-token", 3)]


def test_unicode_before_a_secret_keeps_offsets_and_lines():
    # "İ".lower() is two code points; lowering must not shift offsets.
    text = "İ" * 50 + "\n" + "é" * 10 + f'api_key = "{distinct(24)}"\n' + "ü" + fx.github_token() + "\n"
    found = scan(text)
    assert [(f.rule_id, f.line) for f in found] == [("secret.generic-high-entropy", 2), ("secret.github-token", 3)]


# --- redaction and fingerprints ---------------------------------------------------

PROVIDERS = [
    (fx.github_token, "secret.github-token", 4),
    (fx.aws_key_id, "secret.aws-access-key-id", 4),
    (fx.stripe_live, "secret.stripe-live-key", 8),
    (fx.slack_bot, "secret.slack-token", 5),
    (fx.google_key, "secret.google-api-key", 4),
    (fx.openai_key, "secret.openai-api-key", 8),
    (fx.anthropic_key, "secret.anthropic-api-key", 13),
    (fx.hf_token, "secret.huggingface-token", 3),
    (gitlab_pat, "secret.gitlab-token", 6),
    (npm_token, "secret.npm-token", 4),
    (pypi_token, "secret.pypi-token", 20),
    (replicate_token, "secret.replicate-api-token", 3),
    (groq_key, "secret.groq-api-key", 4),
    (databricks_token, "secret.databricks-token", 4),
    (sendgrid_key, "secret.sendgrid-api-key", 3),
    (telegram_token, "secret.telegram-bot-token", 10),
    (anthropic_oauth, "secret.anthropic-api-key", 13),
    (hf_org_token, "secret.huggingface-token", 8),
    (slack_app_token, "secret.slack-token", 5),
    (discord_webhook, "secret.discord-webhook", 33),
]


@pytest.mark.parametrize("make,rule,public", PROVIDERS, ids=[p[1] + str(i) for i, p in enumerate(PROVIDERS)])
def test_provider_rules_fire_and_reveal_only_the_public_prefix(make, rule, public):
    value = make()
    finding = only(scan(f'CREDENTIAL = "{value}"\n'), rule)
    assert finding.severity >= Severity.HIGH
    random_part = value[public:]
    for text in (finding.evidence, finding.message, str(finding.to_dict())):
        assert random_part[:6] not in text and value not in text
    assert finding.evidence.startswith(value[:public] + "********")


def test_short_generic_secret_reveals_no_characters():
    value = distinct(12)  # distinct characters: enough entropy to report
    finding = only(scan(f'password = "{value}"'), "secret.generic-high-entropy")
    assert finding.evidence == "******** (12 chars)"
    assert not any(value[i : i + 3] in finding.message for i in range(len(value) - 2))


def test_fingerprint_is_not_a_plain_hash_of_the_secret():
    value = distinct(14)
    finding = only(scan(f'password = "{value}"'), "secret.generic-high-entropy")
    plain = hashlib.sha256(value.encode()).hexdigest()
    assert finding.fingerprint_seed != plain and value not in finding.fingerprint_seed
    again = only(scan(f'\n\npassword = "{value}"'), "secret.generic-high-entropy")
    assert again.fingerprint == finding.fingerprint


# --- new provider rules: negatives --------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'T = "' + "gl" + "pat-" + "x" * 20 + '"',  # placeholder
        'T = "' + "gl" + "pat-" + "ab" * 10 + '"',  # low entropy
        "npm" + "_config_cache_directory_for_the_tests = 1",
        'T = "' + "pypi-" + "AgEIcHlwaS5vcmc" + fx.rand(10) + '"',  # too short to be a macaroon
        "def " + "r8" + "_" + "a" * 37 + "(): pass",
        'T = "' + "r8" + "_" + fx.rand(37, string.ascii_letters) + '"',  # no digits: an identifier
        'T = "' + groq_key(51) + '"',
        'commit_sha = "' + fx.rand(40, HEX) + '"',
        'T = "' + "da" + "pi" + "0" * 32 + '"',
        'T = "' + "SG" + "." + fx.rand(10) + '"',
        'T = "' + telegram_token("BB") + '"',
        'T = "' + "M" + fx.rand(23) + "." + fx.rand(6) + "." + fx.rand(27) + '"  # discord',
    ],
)
def test_new_rules_negatives(line):
    assert [f for f in scan(line) if f.severity >= Severity.HIGH] == []


def test_npm_checksum_raises_confidence():
    assert only(scan(f'T = "{npm_token(valid=True)}"'), "secret.npm-token").severity is Severity.CRITICAL
    weak = only(scan(f'T = "{npm_token(valid=False)}"'), "secret.npm-token")
    assert weak.severity is Severity.HIGH


def test_wandb_key_needs_wandb_context():
    key = fx.rand(40, HEX)
    assert ids(scan(f'WANDB_API_KEY = "{key}"')) == ["secret.wandb-api-key"]
    assert ids(scan(f'wandb.login(key="{key}")')) == ["secret.wandb-api-key"]
    assert scan(f'checkpoint_sha = "{key}"') == []


def test_twilio_key_needs_twilio_context():
    key = twilio_key()
    assert ids(scan(f'from twilio.rest import Client\nKEY_SID = "{key}"')) == ["secret.twilio-api-key"]
    assert scan(f'KEY_SID = "{key}"') == []


def test_discord_bot_token_is_validated_by_its_user_id():
    token = discord_bot_token()
    assert "secret.discord-bot-token" in ids(scan(f'DISCORD_TOKEN = "{token}"'))
    # Same shape, but the first segment is not the base64 of a numeric id.
    fake = "M" + fx.rand(23, string.ascii_letters) + token[24:]
    assert "secret.discord-bot-token" not in ids(scan(f'DISCORD_TOKEN = "{fake}"'))


# --- connection strings ---------------------------------------------------------------


def test_connection_string_password_remote_host():
    pw = fx.rand(16)
    line = f'DATABASE_URL = "postgresql+psycopg2://app_user:{pw}@db.prod.internal:5432/app"'
    finding = only(scan(line), "secret.connection-string-password")
    assert finding.severity is Severity.HIGH and "postgresql+psycopg2" in finding.message
    for text in (finding.evidence, finding.message):
        assert pw[:4] not in text and "app_user" not in text


@pytest.mark.parametrize("scheme", ["mongodb+srv", "redis", "amqps", "mysql", "git+https"])
def test_connection_string_schemes(scheme):
    found = scan(f'URL = "{scheme}://svc:{fx.rand(16)}@cluster0.corp.io/x"')
    assert ids(found) == ["secret.connection-string-password"]


def test_connection_string_local_host_is_not_blocking():
    finding = only(scan(f'URL = "postgres://app:{fx.rand(16)}@localhost:5432/app"'), "secret.connection-string-password")
    assert finding.severity is Severity.MEDIUM


@pytest.mark.parametrize(
    "url",
    [
        "postgres://postgres:postgres@db.corp.io/app",  # user == password
        "postgres://app:password@db.corp.io/app",
        "mysql://root:root@db.corp.io/app",
        "postgres://app:${DB_PASSWORD}@db.corp.io/app",
        "postgres://app:<password>@db.corp.io/app",
        "https://user:Zx81kLmQ2vPq@example.com/path",
        "unknown://svc:Zx81kLmQ2vPq@db.corp.io/app",
    ],
)
def test_connection_string_negatives(url):
    assert scan(f'URL = "{url}"') == []


def test_provider_token_as_url_password_is_reported_once():
    found = scan(f'git clone "https://oauth2:{gitlab_pat()}@gitlab.com/group/repo.git"')
    assert ids(found) == ["secret.gitlab-token"]


# --- private keys -----------------------------------------------------------------------


def test_private_key_header_as_parser_constant_does_not_block():
    finding = only(scan(f'if line.startswith("{fx.pem_header()}"):'), "secret.private-key")
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence == fx.pem_header()  # the header is not secret


def test_private_key_bare_header_and_with_body():
    assert only(scan(fx.pem_header(), "k.pem"), "secret.private-key").severity is Severity.HIGH
    body = fx.rand(64, fx.ALNUM + "+/")
    assert only(scan(f"{fx.pem_header()}\n{body}\n", "k.pem"), "secret.private-key").severity is Severity.CRITICAL


def test_gcp_service_account_json():
    header = "-----BEGIN " + "PRIVATE KEY-----"
    doc = '{"type": "service_account", "private_key": "' + header + "\\n" + fx.rand(64, fx.ALNUM + "+/") + '\\n"}'
    finding = only(scan(doc, "sa.json"), "secret.private-key")
    assert finding.severity is Severity.CRITICAL and "GCP service account" in finding.message


# --- placeholders and generic false positives ---------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'STRIPE = "' + "sk_" + "live_" + "x" * 24 + '"',
        'KEY = "' + "AIza" + "X" * 35 + '"',
        'tokenizer_name = "sentence-transformers/all-MiniLM-L6-v2"',
        'author_email = "dev.team42@acme-corp.io"',
        'auth_url = "https://accounts.google.com/o/oauth2/v2/auth"',
        'tokenUrl: "https://oauth2.googleapis.com/token"',
        'secret_name = "prod/payments/stripe-api-key-v2"',
        'secret = f"{prefix}{fx.github_token()}"',
        'TOKEN = f"{fx.github_token(valid=False)}"',
        'token: "${{ secrets.DEPLOY_TOKEN }}"',
    ],
)
def test_false_positives(line):
    assert scan(line) == []


def test_lone_brace_does_not_hide_a_password():
    # The old filter dropped any value containing "{".
    value = distinct(16)
    value = value[:8] + "{" + value[8:]
    assert ids(scan(f'password = "{value}"')) == ["secret.generic-high-entropy"]


@pytest.mark.parametrize("path", [".env", "config/.env.production", "deploy/values.yaml", "app.properties"])
def test_unquoted_values_in_config_files(path):
    sep = ": " if path.endswith(".yaml") else "="
    found = scan(f"API_KEY{sep}{distinct(24)}  # prod\n", path)
    assert ids(found) == ["secret.generic-high-entropy"]


def test_unquoted_values_ignored_in_code_and_without_digits():
    assert scan(f"API_KEY={fx.rand(24)}\n", "script.py") == []
    assert scan("api_key: some_identifier_value_here\n", "values.yaml") == []


def test_aws_secret_keyword_is_case_insensitive_and_json_form():
    assert "secret.aws-secret-access-key" in ids(scan(f'AwS_SeCrEt_AcCeSs_KeY = "{fx.aws_secret()}"'))
    assert "secret.aws-secret-access-key" in ids(scan(f'{{"SecretAccessKey": "{fx.aws_secret()}"}}', "creds.json"))
    # A 40-character hex digest next to the words is not an AWS secret.
    assert "secret.aws-secret-access-key" not in ids(scan(f'aws_secret_ref = "{fx.rand(40, HEX)}"'))


# --- volume -----------------------------------------------------------------------------------


def test_findings_per_file_are_capped_and_keep_the_most_severe():
    lines = [f'K{i} = "{fx.github_token(valid=False)}"' for i in range(250)]
    lines.append(f'LAST = "{fx.github_token(valid=True)}"')
    found = scan("\n".join(lines))
    assert len(found) == secrets.MAX_FINDINGS_PER_FILE + 1
    summary = only(found, "secret.too-many-findings")
    assert "51 more" in summary.message and summary.severity is Severity.MEDIUM
    assert any(f.severity is Severity.CRITICAL for f in found)


def test_placeholder_words_spelled_by_random_characters_do_not_hide_a_key():
    assert not secrets.looks_like_placeholder("q8ZrxXxXLx9Vb4Nm7Kp1")  # mixed case: random
    assert not secrets.looks_like_placeholder("Q2FAKEZ7LX9VB4NM")  # "FAKE" inside a word
    assert secrets.looks_like_placeholder("FAKEKEY12345")
    assert secrets.looks_like_placeholder("xxxxxxxxxxxx") and secrets.looks_like_placeholder("YOUR_API_KEY")
