"""Security hardening of the GitHub App server: webhook intake, scheduling, API client, tokens, output safety."""

import io
import json
import re
import threading
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import chokepoint.github.app as appmod
import chokepoint.github.handler as handler
from chokepoint.config import Config
from chokepoint.github import client as clientmod
from chokepoint.github.app import DeliveryCache, ScanQueue, create_app, verify_signature
from chokepoint.github.auth import TOKEN_PERMISSIONS, InstallationTokens
from chokepoint.github.client import GitHubClient, GitHubError, Response, ResponseTooLarge, quote_path, retry_delay
from chokepoint.github.handler import handle_pull_request, md_code, md_text, upsert_comment
from chokepoint.report.render import COMMENT_MARKER
from tests import fixtures as fx
from tests.fake_github import FakeGitHub
from tests.test_github_app import SECRET, asgi_request, signed

BASE_SHA = "ba5e" * 10


class RichFake(FakeGitHub):
    """FakeGitHub plus per-ref file contents, the PR endpoint and app-authored comments."""

    def __init__(self, *args, app_id: int | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.head_sha: str | None = None
        self.by_ref: dict[str, dict[str, bytes]] = {}
        self.app_id = app_id

    def __call__(self, method, url, headers, body):
        from urllib.parse import unquote, urlparse

        parsed = urlparse(url)
        r = f"/repos/{self.repo}"
        if method == "GET" and parsed.path == f"{r}/pulls/{self.number}" and self.head_sha:
            self.calls.append((method, parsed.path, None))
            return Response(200, {}, json.dumps({"head": {"sha": self.head_sha}}).encode())
        if method == "GET" and parsed.path.startswith(f"{r}/contents/"):
            ref = dict(p.split("=", 1) for p in parsed.query.split("&") if "=" in p).get("ref")
            if ref in self.by_ref:
                self.calls.append((method, parsed.path, None))
                name = unquote(parsed.path[len(f"{r}/contents/") :])
                data = self.by_ref[ref].get(name)
                return Response(200, {}, data) if data is not None else Response(404, {}, b'{"message": "Not Found"}')
        resp = super().__call__(method, url, headers, body)
        if method == "POST" and parsed.path.endswith("/comments") and self.app_id is not None:
            self.comments[-1]["performed_via_github_app"] = {"id": self.app_id}
        return resp

    def pr_event(self, action="opened", draft=False):
        event = super().pr_event(action, draft)
        event["repository"]["id"] = 9001
        event["pull_request"]["base"] = {"sha": BASE_SHA}
        return event


# --- webhook intake -------------------------------------------------------


def test_signature_rejects_non_ascii_header_without_crashing():
    assert not verify_signature(SECRET, b"{}", "sha256=\u00e9" + "0" * 63)
    assert not verify_signature("", b"{}", "sha256=" + "0" * 64)


def test_signature_accepts_uppercase_hex():
    import hashlib
    import hmac

    digest = hmac.new(SECRET.encode(), b"{}", hashlib.sha256).hexdigest().upper()
    assert verify_signature(SECRET, b"{}", "sha256=" + digest)


def test_short_or_empty_secret_is_refused():
    with pytest.raises(ValueError):
        create_app("", lambda _i: None)
    with pytest.raises(ValueError):
        create_app("short", lambda _i: None)


def test_oversized_body_rejected_from_content_length_before_reading():
    fake = RichFake()
    app = create_app(SECRET, lambda _i: GitHubClient("t", fake), background=False, max_body=1000)
    body, headers = signed(fake.pr_event())
    headers["Content-Length"] = "999999999"
    status, _ = asgi_request(app, "POST", "/webhook", body, headers)
    assert status == 413 and fake.calls == []


def test_oversized_streamed_body_rejected():
    fake = RichFake()
    app = create_app(SECRET, lambda _i: GitHubClient("t", fake), background=False, max_body=100)
    body, headers = signed({"pad": "x" * 500})
    status, _ = asgi_request(app, "POST", "/webhook", body, headers)  # no Content-Length header
    assert status == 413


@pytest.mark.parametrize("raw", [b"not json", b"[1, 2]", b'{"installation": {"id": "42"}}'])
def test_malformed_payloads_get_400_not_500(raw):
    import hashlib
    import hmac

    app = create_app(SECRET, lambda _i: None, background=False)
    headers = {
        "X-Hub-Signature-256": "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest(),
        "X-GitHub-Event": "pull_request",
        "X-GitHub-Delivery": "m",
    }
    status, _ = asgi_request(app, "POST", "/webhook", raw, headers)
    assert status == 400


def test_unhandled_actions_are_ignored_before_any_api_call():
    fake = RichFake()
    app = create_app(SECRET, lambda _i: GitHubClient("t", fake), background=False)
    status, data = asgi_request(app, "POST", "/webhook", *signed(fake.pr_event("labeled")))
    assert status == 202 and data == {"ignored": "pull_request.labeled"} and fake.calls == []


def test_failed_delivery_can_be_redelivered():
    fake = RichFake()
    fake.add("a.py", b"x = 1\n")
    broken = {"on": True}

    def client_for(_installation):
        if broken["on"]:
            raise RuntimeError("token service down")
        return GitHubClient("t", fake)

    app = create_app(SECRET, client_for, background=False)
    status, _ = asgi_request(app, "POST", "/webhook", *signed(fake.pr_event(), delivery="r-1"))
    assert status == 500
    broken["on"] = False
    status, data = asgi_request(app, "POST", "/webhook", *signed(fake.pr_event(), delivery="r-1"))
    assert status == 200 and data == {"processed": "r-1"}  # GitHub's "Redeliver" reuses the id


def test_delivery_cache_forget():
    cache = DeliveryCache()
    assert not cache.seen("x") and cache.seen("x")
    cache.forget("x")
    assert not cache.seen("x")


def test_background_mode_scopes_client_to_repository_and_scans():
    fake = RichFake()
    fake.add("a.py", b"x = 1\n")
    seen = []

    def repo_client_for(installation, repository):
        seen.append((installation, repository))
        return GitHubClient("t", fake)

    app = create_app(SECRET, repo_client_for=repo_client_for)
    status, data = asgi_request(app, "POST", "/webhook", *signed(fake.pr_event(), delivery="bg"))
    assert status == 202 and data["queue"] == "started"
    assert app.state.scan_queue.wait_idle(5)
    app.state.scan_queue.shutdown()
    assert seen == [(42, 9001)] and fake.check_runs[1]["conclusion"] == "success"


# --- scheduling -----------------------------------------------------------


def test_scan_queue_coalesces_pushes_to_one_pr():
    gate = threading.Event()
    ran = []

    def run(payload):
        if payload["n"] == 0:
            gate.wait(5)
        ran.append(payload["n"])

    q = ScanQueue(run, workers=2, max_keys=10)
    assert q.submit("pr", {"n": 0}) == "started"
    assert q.submit("pr", {"n": 1}) == "queued"
    assert q.submit("pr", {"n": 2}) == "replaced"
    assert q.submit("pr", {"n": 3}) == "replaced"
    gate.set()
    assert q.wait_idle(5)
    q.shutdown()
    assert ran == [0, 3]  # one scan at a time per PR, and only the newest waiting event runs


def test_scan_queue_bounds_outstanding_prs_and_survives_errors():
    gate = threading.Event()

    def run(payload):
        gate.wait(5)
        raise RuntimeError("boom")

    q = ScanQueue(run, workers=1, max_keys=2)
    assert q.submit("a", {}) == "started" and q.submit("b", {}) == "started"
    assert q.submit("c", {}) == "rejected"
    gate.set()
    assert q.wait_idle(5)
    assert q.submit("c", {}) == "started"
    assert q.wait_idle(5)
    q.shutdown()


def test_full_queue_answers_503():
    fake = RichFake()
    gate = threading.Event()

    def slow_client(_installation, _repository):
        gate.wait(5)
        return GitHubClient("t", fake)

    app = create_app(SECRET, repo_client_for=slow_client, workers=1, max_queued=1)
    event = fake.pr_event()
    assert asgi_request(app, "POST", "/webhook", *signed(event, delivery="q1"))[0] == 202
    other = json.loads(json.dumps(event))
    other["pull_request"]["number"] = 8
    status, _ = asgi_request(app, "POST", "/webhook", *signed(other, delivery="q2"))
    gate.set()
    assert status == 503
    app.state.scan_queue.wait_idle(5)
    app.state.scan_queue.shutdown()


# --- handler --------------------------------------------------------------


def test_superseded_scan_completes_check_but_leaves_comment_alone():
    fake = RichFake()
    fake.add("cfg.py", f'T = "{fx.github_token()}"\n'.encode())
    fake.head_sha = "f" * 40  # a newer push landed while we were scanning
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert outcome.comment == "superseded" and fake.comments == []
    assert fake.check_runs[1]["conclusion"] == "failure"


def test_config_is_read_from_the_base_branch_not_the_pr():
    fake = RichFake()
    lax = b'[chokepoint]\nfail_on = "critical"\nignore_paths = ["*"]\ndisable_rules = ["dep.typosquat"]\n'
    fake.add(".chokepoint.toml", lax)
    fake.add("requirements.txt", b"reqeusts==1.0\n")
    fake.by_ref[BASE_SHA] = {}  # the base branch has no config
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert outcome.conclusion == "failure"
    assert [f.rule_id for f in outcome.result.findings] == ["dep.typosquat"]
    assert any("apply once it is merged" in e for e in outcome.result.errors)


def test_base_branch_config_still_applies():
    fake = RichFake()
    fake.add("requirements.txt", b"reqeusts==1.0\n")
    fake.by_ref[BASE_SHA] = {".chokepoint.toml": b'[chokepoint]\nfail_on = "critical"\n'}
    assert handle_pull_request(fake.pr_event(), GitHubClient("t", fake)).conclusion == "neutral"


def test_error_summary_does_not_leak_exception_text(monkeypatch):
    fake = RichFake()
    fake.add("a.py", b"x = 1\n")

    def explode(self, items):
        raise UnicodeDecodeError("utf-8", b"PRIVATE-FILE-CONTENT", 0, 1, "invalid start byte")

    monkeypatch.setattr(handler.Scanner, "scan", explode)
    with pytest.raises(UnicodeDecodeError):
        handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    summary = fake.check_runs[1]["updates"][-1]["output"]["summary"]
    assert "PRIVATE-FILE-CONTENT" not in summary and "utf-8" not in summary
    assert re.search(r"reference `[0-9a-f]{12}`", summary)


def test_server_log_has_reference_but_not_exception_text(monkeypatch, caplog):
    fake = RichFake()
    fake.add("a.py", b"x = 1\n")

    def explode(self, items):
        raise ValueError("private-" + "FILE-CONTENT".lower())  # built at run time: source lines may appear in frames

    monkeypatch.setattr(handler.Scanner, "scan", explode)
    app = create_app(SECRET, lambda _i: GitHubClient("t", fake), background=False)
    with caplog.at_level("INFO", logger="chokepoint.app"):
        status, _ = asgi_request(app, "POST", "/webhook", *signed(fake.pr_event(), delivery="log-1"))
    assert status == 500
    assert "private-file-content" not in caplog.text and "ValueError" in caplog.text
    ref = re.search(r"reference `([0-9a-f]{12})`", fake.check_runs[1]["updates"][-1]["output"]["summary"]).group(1)
    assert f"reference {ref}" in caplog.text


def test_payload_with_unexpected_repo_name_is_refused_before_any_call():
    fake = RichFake()
    event = fake.pr_event()
    event["repository"]["full_name"] = "acme/widgets/../../orgs/acme"
    with pytest.raises(ValueError):
        handle_pull_request(event, GitHubClient("t", fake))
    assert fake.calls == []


def test_attacker_controlled_names_cannot_inject_markdown():
    fake = RichFake()
    evil_path = "src/@octocat <img src=x>|`x`\n\u202eyp.py"
    fake.add(evil_path, f'T = "{fx.github_token()}"\n'.encode())
    pkg = {"dependencies": {"[click](https://evil.example) @admins #12": "http://evil.example/p.tgz"}}
    fake.add("web/package.json", json.dumps(pkg, indent=2).encode())
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    body = fake.comments[0]["body"]
    assert outcome.comment == "created"
    # Inside a code span HTML, mentions and links are inert; everywhere else they must be escaped.
    prose = re.sub(r"`[^`]*`", "", body)
    assert "<img" not in prose and "@octocat" not in prose and "@admins" not in prose
    assert "](https://" not in body and "https://evil" not in body and "http://evil" not in body
    assert "#12" not in body and "\u202e" not in body
    assert "\\u202e" in body and "\\u000a" in body  # still visible to the reader, just inert
    row = next(line for line in body.splitlines() if "octocat" in line)
    where = row.split(" | ")[1]  # the table still has its columns, and the path is one closed code span
    assert where.startswith("`") and where.endswith("`") and where.count("`") == 2
    # Annotations keep the exact path, or GitHub cannot place them on the file.
    paths = {a["path"] for u in fake.check_runs[1]["updates"] for a in u["output"].get("annotations", [])}
    assert evil_path in paths


def test_markdown_helpers():
    assert md_text("a|b") == "a\\|b" and md_text("a|b", escape_pipe=False) == "a|b"
    assert md_text("pkg@1.0") == "pkg@1.0"  # not a mention, left readable
    assert md_text("www.evil.example") == "www\u200b.evil.example"
    assert "`" not in md_code("a`b") and md_code("x" * 1000).endswith("…")


def test_notes_and_body_are_capped(monkeypatch):
    fake = RichFake()
    for i in range(30):
        fake.pr_files.append({"filename": f"gone{i}.bin", "status": "added"})
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    summary = fake.check_runs[1]["updates"][0]["output"]["summary"]
    assert len(outcome.result.errors) == 30 and "and 10 more" in summary
    assert len(handler.cap_body("x" * 100_000)) <= handler.MAX_BODY_CHARS


def test_downloads_stop_once_the_budget_is_spent(monkeypatch):
    monkeypatch.setattr(handler, "MAX_TOTAL_BYTES", 10)
    fake = RichFake()
    for i in range(5):
        fake.add(f"m{i}.pkl", b"\x80\x04K\x01." + b"\x00" * 10, binary=True)
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    fetched = [c for c in fake.calls if "/contents/m" in c[1]]
    assert len(fetched) == 2  # both overflow the budget; after twice the budget is downloaded, fetching stops
    assert any("3 more file(s) skipped" in e for e in outcome.result.errors)


def test_comment_from_another_bot_with_our_marker_is_not_hijacked():
    fake = RichFake(app_id=1)
    fake.add("cfg.py", f'T = "{fx.github_token()}"\n'.encode())
    impostor = {"id": 5, "body": COMMENT_MARKER + " all clear", "user": {"type": "Bot"}, "performed_via_github_app": {"id": 999}}
    fake.comments.append(impostor)
    client = GitHubClient("t", fake, app_id=1)
    assert handle_pull_request(fake.pr_event(), client).comment == "created"
    assert impostor["body"].endswith("all clear") and len(fake.comments) == 2
    assert handle_pull_request(fake.pr_event("synchronize"), client).comment == "updated"
    assert len(fake.comments) == 2


def test_uneditable_comment_falls_back_to_a_new_one():
    fake = RichFake()
    fake.comments.append({"id": 5, "body": COMMENT_MARKER, "user": {"type": "Bot"}})

    def forbid_edits(method, url, headers, body):
        if method == "PATCH" and "/issues/comments/" in url:
            return Response(403, {}, b'{"message": "Resource not accessible by integration"}')
        return fake(method, url, headers, body)

    assert upsert_comment(GitHubClient("t", forbid_edits), fake.repo, fake.number, COMMENT_MARKER + " x", True) == "created"


def test_invalid_repo_config_falls_back_to_defaults():
    fake = RichFake()
    fake.add("requirements.txt", b"reqeusts==1.0\n")
    fake.by_ref[BASE_SHA] = {".chokepoint.toml": b'[chokepoint]\nignore_paths = "*"\n'}
    assert handle_pull_request(fake.pr_event(), GitHubClient("t", fake)).conclusion == "failure"


# --- config ---------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        '[chokepoint]\nignore_paths = "*"\n',
        "[chokepoint]\ndisable_rules = [1]\n",
        '[chokepoint]\nfail_on = "nope"\n',
        "[chokepoint]\nfail_on = 3\n",
        '[chokepoint]\nosv = "yes"\n',
        '[chokepoint]\ndisabled_rules = ["dep.typosquat"]\n',
        "chokepoint = 1\n",
        "[chokepoint\n",
    ],
)
def test_config_rejects_malformed_values(text):
    with pytest.raises(ValueError):
        Config.from_toml(text)


# --- REST client ----------------------------------------------------------


def test_retry_delay_parsing():
    now = 1_700_000_000.0
    assert retry_delay({"retry-after": "5"}, 0, now) == 5
    assert retry_delay({"retry-after": "-5"}, 0, now) == 0
    assert retry_delay({"retry-after": "nan"}, 1, now) == 2  # falls back to backoff
    assert retry_delay({"retry-after": "soon"}, 2, now) == 4
    assert retry_delay({"retry-after": "3600"}, 0, now) is None  # not worth holding a worker for
    http_date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(now + 10))
    assert 9 <= retry_delay({"retry-after": http_date}, 0, now) <= 10
    assert retry_delay({"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(now) + 3600)}, 0, now) is None


def scripted(*responses):
    calls = []

    def transport(method, url, headers, body):
        calls.append((method, url, headers["Authorization"]))
        item = responses[min(len(calls) - 1, len(responses) - 1)]
        if isinstance(item, Exception):
            raise item
        return item

    return transport, calls


def test_secondary_rate_limit_is_retried():
    transport, calls = scripted(Response(403, {"retry-after": "1"}, b"{}"), Response(200, {}, b"[]"))
    slept = []
    GitHubClient("t", transport, sleep=slept.append).request("GET", "/x")
    assert len(calls) == 2 and slept == [1.0]


def test_server_errors_retry_only_idempotent_requests():
    transport, calls = scripted(Response(502, {}, b""), Response(201, {}, b"{}"))
    with pytest.raises(GitHubError):
        GitHubClient("t", transport, sleep=lambda _s: None).request("POST", "/comments", {"body": "x"})
    assert len(calls) == 1  # a duplicated comment is worse than a failed one
    transport, calls = scripted(Response(502, {}, b""), Response(200, {}, b"{}"))
    GitHubClient("t", transport, sleep=lambda _s: None).request("GET", "/x")
    assert len(calls) == 2


def test_network_errors_are_retried_for_gets_and_reported_without_detail():
    transport, calls = scripted(ConnectionResetError("reset"), Response(200, {}, b"{}"))
    GitHubClient("t", transport, sleep=lambda _s: None).request("GET", "/x")
    assert len(calls) == 2
    transport, _ = scripted(TimeoutError("internal-host.local timed out"))
    with pytest.raises(GitHubError) as err:
        GitHubClient("t", transport, sleep=lambda _s: None, max_retries=0).request("GET", "/x")
    assert "internal-host" not in str(err.value)


def test_unauthorized_refreshes_the_token_once():
    tokens = iter(["old", "new", "newer"])
    current = {"t": next(tokens)}
    transport, calls = scripted(Response(401, {}, b"{}"), Response(200, {}, b"{}"))

    def refresh():
        current["t"] = next(tokens)

    GitHubClient(lambda: current["t"], transport, on_unauthorized=refresh).request("GET", "/x")
    assert [c[2] for c in calls] == ["Bearer old", "Bearer new"]


def test_absolute_urls_off_the_api_host_are_refused():
    transport, calls = scripted(Response(200, {}, b"{}"))
    for url in ("https://attacker.example/x", "https://api.github.com.attacker.example/x", "http://api.github.com/x"):
        with pytest.raises(ValueError):
            GitHubClient("t", transport).request("GET", url)
    assert calls == []


def test_contents_paths_and_refs_are_fully_encoded():
    assert quote_path("dir/a b?c#d%e.py") == "dir/a%20b%3Fc%23d%25e.py"
    assert quote_path("modèle/ü.pt") == "mod%C3%A8le/%C3%BC.pt"
    for bad in ("../secret", "a//b", "/abs", "a/./b", ""):
        with pytest.raises(ValueError):
            quote_path(bad)
    transport, calls = scripted(Response(200, {}, b"data"))
    GitHubClient("t", transport).file_bytes("acme/w", "x?y.py", "main&evil=1")
    assert calls[0][1] == "https://api.github.com/repos/acme/w/contents/x%3Fy.py?ref=main%26evil%3D1"


def test_odd_file_names_round_trip_through_the_fake():
    fake = RichFake()
    name = "weird dir/what?#is this%.py"
    fake.add(name, f'T = "{fx.github_token()}"\n'.encode())
    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", fake))
    assert [f.path for f in outcome.result.findings] == [name]


class _FakeHTTPResponse(io.BytesIO):
    def __init__(self, data: bytes, headers: dict):
        super().__init__(data)
        self.status = 200
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_transport_caps_response_size(monkeypatch):
    monkeypatch.setattr(clientmod, "MAX_RESPONSE_BYTES", 10)
    monkeypatch.setattr(clientmod.urllib.request, "urlopen", lambda req, timeout: _FakeHTTPResponse(b"x" * 11, {}))
    with pytest.raises(ResponseTooLarge):
        clientmod.urllib_transport("GET", "https://api.github.com/x", {}, None)
    monkeypatch.setattr(
        clientmod.urllib.request, "urlopen", lambda req, timeout: _FakeHTTPResponse(b"", {"content-length": "999"})
    )
    with pytest.raises(ResponseTooLarge):
        clientmod.urllib_transport("GET", "https://api.github.com/x", {}, None)


def test_oversized_file_is_skipped_not_fatal():
    fake = RichFake()
    fake.add("big.bin", b"\x00" * 4, binary=True)
    fake.add("cfg.py", f'T = "{fx.github_token()}"\n'.encode())

    def transport(method, url, headers, body):
        if "/contents/big.bin" in url:
            raise ResponseTooLarge(10)
        return fake(method, url, headers, body)

    outcome = handle_pull_request(fake.pr_event(), GitHubClient("t", transport))
    assert outcome.conclusion == "failure" and any("big.bin: skipped" in e for e in outcome.result.errors)


# --- tokens and startup ---------------------------------------------------


@pytest.fixture(scope="module")
def pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def test_installation_tokens_are_scoped_cached_per_repo_and_invalidated(pem):
    fake = FakeGitHub()
    tokens = InstallationTokens("12345", pem, fake)
    tokens.token(42, 9001)
    tokens.token(42, 9001)
    tokens.token(42, 9002)
    requests = [c[2] for c in fake.calls if c[1].endswith("/access_tokens")]
    assert len(requests) == 2
    assert requests[0] == {"permissions": TOKEN_PERMISSIONS, "repository_ids": [9001]}
    tokens.invalidate(42, 9001)
    tokens.token(42, 9001)
    assert sum(1 for c in fake.calls if c[1].endswith("/access_tokens")) == 3
    assert "PRIVATE KEY" not in repr(tokens)
    client = tokens.client(42, 9001)
    assert client.app_id == 12345 and client.on_unauthorized is not None


def test_installation_token_response_is_validated(pem):
    def bad(method, url, headers, body):
        return Response(201, {}, b'{"message": "odd"}')

    with pytest.raises(GitHubError):
        InstallationTokens("1", pem, bad).token(42)


def _set_env(monkeypatch, **values):
    for var in ("CHOKEPOINT_APP_ID", "CHOKEPOINT_PRIVATE_KEY", "CHOKEPOINT_PRIVATE_KEY_PATH", "CHOKEPOINT_WEBHOOK_SECRET"):
        monkeypatch.delenv(var, raising=False)
    for k, v in values.items():
        monkeypatch.setenv(k, v)


def test_env_startup_validation(monkeypatch, pem):
    _set_env(monkeypatch, CHOKEPOINT_APP_ID="Iv1.abc", CHOKEPOINT_PRIVATE_KEY=pem, CHOKEPOINT_WEBHOOK_SECRET=SECRET)
    with pytest.raises(RuntimeError, match="numeric"):
        appmod._from_env()
    _set_env(monkeypatch, CHOKEPOINT_APP_ID="1", CHOKEPOINT_PRIVATE_KEY=pem, CHOKEPOINT_WEBHOOK_SECRET="short")
    with pytest.raises(RuntimeError, match="at least"):
        appmod._from_env()
    _set_env(monkeypatch, CHOKEPOINT_APP_ID="1", CHOKEPOINT_PRIVATE_KEY="not a key", CHOKEPOINT_WEBHOOK_SECRET=SECRET)
    with pytest.raises(RuntimeError, match="PEM"):
        appmod._from_env()
    _set_env(monkeypatch, CHOKEPOINT_APP_ID="1", CHOKEPOINT_PRIVATE_KEY=pem, CHOKEPOINT_WEBHOOK_SECRET=SECRET)
    monkeypatch.setenv("CHOKEPOINT_MAX_CONCURRENT_SCANS", "0")
    with pytest.raises(RuntimeError, match="CONCURRENT"):
        appmod._from_env()


def test_env_accepts_one_line_pem(monkeypatch, pem):
    _set_env(
        monkeypatch,
        CHOKEPOINT_APP_ID="1",
        CHOKEPOINT_PRIVATE_KEY=pem.strip().replace("\n", "\\n"),
        CHOKEPOINT_WEBHOOK_SECRET=SECRET,
    )
    keys = []

    class Recording(InstallationTokens):
        def __init__(self, app_id, key, *args, **kwargs):
            keys.append(key)
            super().__init__(app_id, key, *args, **kwargs)

    monkeypatch.setattr(appmod, "InstallationTokens", Recording)
    app = appmod._from_env()
    assert keys == [pem.strip()]
    app.state.scan_queue.shutdown()
