import pytest

from chokepoint.detectors import secrets
from chokepoint.findings import Severity
from tests import fixtures as fx


def ids(findings):
    return [f.rule_id for f in findings]


@pytest.mark.parametrize(
    "make,rule",
    [
        (fx.github_token, "secret.github-token"),
        (fx.aws_key_id, "secret.aws-access-key-id"),
        (fx.stripe_live, "secret.stripe-live-key"),
        (fx.slack_bot, "secret.slack-token"),
        (fx.google_key, "secret.google-api-key"),
        (fx.openai_key, "secret.openai-api-key"),
        (fx.anthropic_key, "secret.anthropic-api-key"),
        (fx.hf_token, "secret.huggingface-token"),
    ],
)
def test_provider_rules_fire(make, rule):
    value = make()
    found = secrets.scan_text("app/settings.py", f'CREDENTIAL = "{value}"\n')
    assert rule in ids(found)


def test_private_key_block():
    found = secrets.scan_text("deploy/key.pem", fx.pem_header() + "\nMIIEow...\n")
    assert ids(found) == ["secret.private-key"]
    assert found[0].severity is Severity.CRITICAL


def test_aws_secret_access_key():
    line = f'aws_secret_access_key = "{fx.aws_secret()}"'
    assert "secret.aws-secret-access-key" in ids(secrets.scan_text("config.ini", line))


def test_github_checksum_controls_severity():
    real = secrets.scan_text("a.py", f'T = "{fx.github_token(valid=True)}"')
    fake = secrets.scan_text("a.py", f'T = "{fx.github_token(valid=False)}"')
    assert real[0].severity is Severity.CRITICAL and "checksum verified" in real[0].message
    assert fake[0].severity is Severity.MEDIUM


def test_checksum_matches_known_algorithm():
    # base62(crc32(body)) left-padded to 6 characters.
    import zlib

    body = "a" * 30
    expected = secrets.base62_encode(zlib.crc32(body.encode())).rjust(6, "0")
    assert secrets.github_checksum(body) == expected
    assert secrets.github_token_valid("ghp_" + body + expected)


def test_evidence_is_redacted():
    token = fx.github_token()
    (finding,) = secrets.scan_text("a.py", f'T = "{token}"')
    assert token not in finding.evidence and token not in finding.message
    assert finding.evidence.startswith(token[:4])


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'api_key = "your_api_key_here_123"',
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        'token = "xxxxxxxxxxxxxxxxxxxx"',
        'secret = "${{ secrets.DEPLOY_TOKEN }}"',
        'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"',
        'secret_key = os.environ["SECRET_KEY_FROM_ENV_VAR_X"]',
    ],
)
def test_placeholders_are_ignored(line):
    assert secrets.scan_text("settings.py", line) == []


def test_generic_high_entropy_assignment():
    found = secrets.scan_text("client.py", 'client_secret = "q8Zr2Lx9Vb4Nm7Kp1Ws6Yt3"')
    assert ids(found) == ["secret.generic-high-entropy"]


def test_generic_rule_skips_lockfiles():
    line = '"integrity": "sha512-8kLx2Qe0aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"'
    assert secrets.scan_text("package-lock.json", 'auth_token: "' + fx.rand(30) + '"\n' + line) == []


def test_ignore_marker():
    assert secrets.scan_text("a.py", f'T = "{fx.github_token()}"  # chokepoint:ignore') == []


def test_changed_lines_limit_scope():
    text = f'A = "{fx.github_token()}"\nB = "{fx.github_token()}"\n'
    found = secrets.scan_text("a.py", text, changed_lines={2})
    assert [f.line for f in found] == [2]


def test_no_double_report_for_provider_and_generic():
    found = secrets.scan_text("a.py", f'api_token = "{fx.github_token()}"')
    assert ids(found) == ["secret.github-token"]


def test_fingerprint_stable_and_line_independent():
    token = fx.github_token()
    a = secrets.scan_text("a.py", f'T = "{token}"')[0]
    b = secrets.scan_text("a.py", f'\n\nT = "{token}"')[0]
    assert a.fingerprint == b.fingerprint and a.line != b.line
