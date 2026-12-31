import asyncio
import hashlib
import hmac
import json
import os
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from chokepoint.github.app import DeliveryCache, create_app, verify_signature
from chokepoint.github.auth import InstallationTokens, app_jwt
from chokepoint.github.client import GitHubClient, GitHubError
from chokepoint.github.handler import ANNOTATIONS_PER_REQUEST, handle_pull_request
from chokepoint.report.render import COMMENT_MARKER
from tests import fixtures as fx
from tests.fake_github import FakeGitHub

SECRET = "webhook-secret-for-tests"


def asgi_request(app, method: str, path: str, body: bytes = b"", headers: dict | None = None):
    """Drive an ASGI app directly, so tests need no HTTP client library."""
    sent = []
    raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": raw_headers,
        "query_string": b"",
        "http_version": "1.1",
        "scheme": "http",
        "server": ("test", 80),
        "client": ("test", 1),
        "root_path": "",
    }
    messages = [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(payload) if payload.startswith(b"{") else payload.decode()


def signed(payload: dict, event: str = "pull_request", delivery: str = "d-1"):
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    return body, {
        "X-Hub-Signature-256": sig,
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery,
        "Content-Type": "application/json",
    }


@pytest.fixture
def gh():
    fake = FakeGitHub()
    fake.add("src/settings.py", f'DEBUG = True\nGITHUB_TOKEN = "{fx.github_token()}"\n'.encode())
    fake.add("models/classifier.pt", fx.torch_zip(fx.evil_pickle(2)), binary=True)
    fake.add("models/encoder.safetensors", fx.safetensors({"w": ("F32", [4, 4])}), binary=True)
    fake.add("requirements.txt", b"requests==2.32.3\nreqeusts==1.0.0\n")
    fake.add("README.md", b"# Widgets\n")
    return fake


def client_for(fake):
    return lambda _installation_id: GitHubClient("test-token", fake)


def test_signature_verification():
    body = b'{"a": 1}'
    good = "sha256=" + hmac.new(b"s", body, hashlib.sha256).hexdigest()
    assert verify_signature("s", body, good)
    assert not verify_signature("s", body + b" ", good)
    assert not verify_signature("s", body, None)
    assert not verify_signature("s", body, "sha1=abc")


def test_rejects_unsigned_webhook(gh):
    app = create_app(SECRET, client_for(gh), background=False)
    body, headers = signed(gh.pr_event())
    headers["X-Hub-Signature-256"] = "sha256=" + "0" * 64
    status, _ = asgi_request(app, "POST", "/webhook", body, headers)
    assert status == 401 and gh.calls == []


def test_full_pull_request_flow(gh):
    app = create_app(SECRET, client_for(gh), background=False)
    status, data = asgi_request(app, "POST", "/webhook", *signed(gh.pr_event()))
    assert status == 200, data

    run = gh.check_runs[1]
    assert run["head_sha"] == gh.sha and run["conclusion"] == "failure"
    output = run["updates"][0]["output"]
    paths = {a["path"] for a in output["annotations"]}
    assert {"src/settings.py", "models/classifier.pt", "requirements.txt"} <= paths
    assert "models/encoder.safetensors" not in paths

    (comment,) = gh.comments
    assert COMMENT_MARKER in comment["body"]
    assert "GitHub token" in comment["body"] and "posix.system" in comment["body"]
    token_line = next(line for line in comment["body"].splitlines() if "GitHub token" in line)
    assert "********" in token_line  # redacted


def test_second_push_edits_the_same_comment(gh):
    client = GitHubClient("t", gh)
    handle_pull_request(gh.pr_event(), client)
    outcome = handle_pull_request(gh.pr_event("synchronize"), client)
    assert outcome.comment == "updated" and len(gh.comments) == 1


def test_clean_pr_gets_green_check_and_no_comment():
    fake = FakeGitHub()
    fake.add("app.py", b"print('hello')\n")
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert outcome.conclusion == "success" and outcome.comment == "skipped" and fake.comments == []


def test_only_added_lines_are_scanned():
    fake = FakeGitHub()
    old_token = fx.github_token()
    text = f'OLD = "{old_token}"\nNEW = 1\n'
    fake.add("cfg.py", text.encode(), patch='@@ -1,1 +1,2 @@\n OLD = "..."\n+NEW = 1', status="modified")
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert outcome.result.findings == [] and outcome.conclusion == "success"


def test_repo_config_can_lower_the_bar():
    fake = FakeGitHub()
    fake.files[".chokepoint.toml"] = b'[chokepoint]\nfail_on = "critical"\ndisable_rules = ["dep.unpinned"]\n'
    fake.add("requirements.txt", b"reqeusts==1.0\nflask\n")
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert outcome.conclusion == "neutral"  # a HIGH typosquat, but fail_on is critical
    assert [f.rule_id for f in outcome.result.findings] == ["dep.typosquat"]


def test_many_annotations_are_batched():
    fake = FakeGitHub()
    lines = "\n".join(f'K{i} = "{fx.github_token()}"' for i in range(120))
    fake.add("leaks.py", lines.encode())
    handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    updates = fake.check_runs[1]["updates"]
    assert [len(u["output"]["annotations"]) for u in updates] == [ANNOTATIONS_PER_REQUEST, 50, 20]


def test_pagination_over_pr_files():
    fake = FakeGitHub()
    fake.page_size = 2
    for i in range(5):
        fake.add(f"f{i}.py", b"x = 1\n")
    files = GitHubClient("t", fake).pr_files(fake.repo, fake.number)
    assert [f["filename"] for f in files] == [f"f{i}.py" for i in range(5)]


def test_pagination_never_leaves_the_api_host():
    fake = FakeGitHub()
    calls = []

    def evil(method, url, headers, body):
        calls.append(url)
        from chokepoint.github.client import Response

        return Response(200, {"link": '<https://attacker.example/steal>; rel="next"'}, b"[]")

    GitHubClient("t", evil).pr_files(fake.repo, fake.number)
    assert all(u.startswith("https://api.github.com/") for u in calls)


def test_draft_and_other_actions_ignored(gh):
    assert handle_pull_request(gh.pr_event(draft=True), GitHubClient("t", gh)) is None
    assert handle_pull_request(gh.pr_event("closed"), GitHubClient("t", gh)) is None
    assert gh.calls == []


def test_duplicate_delivery_is_dropped(gh):
    app = create_app(SECRET, client_for(gh), background=False)
    asgi_request(app, "POST", "/webhook", *signed(gh.pr_event(), delivery="same"))
    status, data = asgi_request(app, "POST", "/webhook", *signed(gh.pr_event(), delivery="same"))
    assert status == 202 and data == {"duplicate": "same"} and len(gh.check_runs) == 1


def test_ping_and_health(gh):
    app = create_app(SECRET, client_for(gh), background=False)
    assert asgi_request(app, "POST", "/webhook", *signed({"zen": "hi"}, event="ping"))[0] == 200
    status, data = asgi_request(app, "GET", "/healthz")
    assert status == 200 and data["status"] == "ok"


def test_delivery_cache_evicts():
    cache = DeliveryCache(size=2)
    assert not cache.seen("a") and not cache.seen("b") and not cache.seen("c")
    assert not cache.seen("a")  # evicted, so treated as new


@pytest.fixture(scope="module")
def rsa_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return pem, key.public_key()


def test_app_jwt_claims(rsa_pem):
    pem, public = rsa_pem
    now = time.time()
    token = app_jwt("12345", pem, now)
    claims = jwt.decode(token, public, algorithms=["RS256"], options={"verify_exp": False})
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] <= 600
    assert claims["iat"] < now


def test_installation_tokens_are_cached(rsa_pem):
    fake = FakeGitHub()
    tokens = InstallationTokens("12345", rsa_pem[0], fake)
    first = tokens.token(42)
    second = tokens.token(42)
    assert first == second
    assert sum(1 for c in fake.calls if c[1].endswith("/access_tokens")) == 1


def test_scan_error_closes_check_run():
    fake = FakeGitHub()
    fake.add("a.py", b"x = 1\n")

    def flaky(method, url, headers, body):
        if "/contents/a.py" in url:
            from chokepoint.github.client import Response

            return Response(500, {}, b'{"message": "boom"}')
        return fake(method, url, headers, body)

    with pytest.raises(GitHubError):
        handle_pull_request(fake.pr_event(), GitHubClient("t", flaky, max_retries=0))
    assert fake.check_runs[1]["conclusion"] == "neutral"


def test_env_app_requires_settings(monkeypatch):
    for var in ("CHOKEPOINT_APP_ID", "CHOKEPOINT_PRIVATE_KEY", "CHOKEPOINT_PRIVATE_KEY_PATH", "CHOKEPOINT_WEBHOOK_SECRET"):
        monkeypatch.delenv(var, raising=False)
    import chokepoint.github.app as appmod

    with pytest.raises(RuntimeError):
        appmod.app  # noqa: B018
    assert os.environ.get("CHOKEPOINT_APP_ID") is None
