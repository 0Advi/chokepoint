"""A small GitHub REST client. stdlib only; the transport is injectable for tests."""

from __future__ import annotations

import email.utils
import json
import logging
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

API = "https://api.github.com"
USER_AGENT = "chokepoint-app"
# The contents API serves files up to 100 MB; anything bigger is not a GitHub answer we want in memory.
MAX_RESPONSE_BYTES = 101 * 1024 * 1024
MAX_RETRY_SLEEP = 30.0
IDEMPOTENT = {"GET", "HEAD", "PUT", "PATCH", "DELETE"}

log = logging.getLogger("chokepoint.app")


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self):
        return json.loads(self.body) if self.body else None


class Transport(Protocol):
    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response: ...


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"GitHub API {status}: {message}")
        self.status = status


class ResponseTooLarge(GitHubError):
    def __init__(self, limit: int):
        super().__init__(413, f"response larger than {limit} bytes")


def _read_capped(resp, limit: int) -> bytes:
    declared = resp.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise ResponseTooLarge(limit)
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge(limit)
    return data


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
    if not url.startswith("https://"):
        raise ValueError("refusing a non-https URL")
    req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310 - https checked
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, _read_capped(resp, MAX_RESPONSE_BYTES))
    except urllib.error.HTTPError as err:
        return Response(err.code, {k.lower(): v for k, v in err.headers.items()}, _read_capped(err, 64 * 1024))


def retry_delay(headers: dict[str, str], attempt: int, now: float | None = None) -> float | None:
    """Seconds to wait before retrying, or None when waiting is pointless (the limit resets too far away).

    Retry-After may be delta-seconds or an HTTP date; anything unparsable, negative or
    non-finite falls back to exponential backoff instead of crashing the scan.
    """
    now = time.time() if now is None else now
    value = (headers.get("retry-after") or "").strip()
    if value:
        try:
            delay = float(value)
        except ValueError:
            parsed = None
            try:
                parsed = email.utils.parsedate_to_datetime(value)
            except (TypeError, ValueError, IndexError):
                parsed = None
            delay = parsed.timestamp() - now if parsed else float("nan")
        if math.isfinite(delay):
            return None if delay > MAX_RETRY_SLEEP else max(delay, 0.0)
    if headers.get("x-ratelimit-remaining") == "0":
        reset = headers.get("x-ratelimit-reset", "")
        if reset.isdigit():
            delay = int(reset) - now
            return None if delay > MAX_RETRY_SLEEP else max(delay, 0.0)
    return float(min(2**attempt, MAX_RETRY_SLEEP))


def quote_path(path: str) -> str:
    """Percent-encode a repository file path for a contents URL, refusing anything that could change the route."""
    # Every byte except "/" is percent-encoded, so "?", "#", "%", spaces, newlines and
    # non-ASCII names stay inside the path. Dot segments could be normalised by a proxy
    # into a different API route, and Git never produces them, so they are refused.
    parts = path.split("/")
    if not path or any(p in ("", ".", "..") for p in parts):
        raise ValueError("refusing a repository path with empty or dot segments")
    return "/".join(urllib.parse.quote(p, safe="") for p in parts)


class GitHubClient:
    def __init__(
        self,
        token: Callable[[], str] | str,
        transport: Transport = urllib_transport,
        api: str = API,
        max_retries: int = 3,
        *,
        on_unauthorized: Callable[[], None] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        app_id: int | None = None,
    ):
        self._token = token if callable(token) else (lambda: token)
        self.transport = transport
        self.api = api.rstrip("/")
        self.max_retries = max_retries
        self.on_unauthorized = on_unauthorized
        self.sleep = sleep
        # Set by InstallationTokens.client: lets the handler recognise its own comments.
        self.app_id = app_id

    def _url(self, path: str) -> str:
        if path.startswith("/"):
            return f"{self.api}{path}"
        # Absolute URLs (pagination links) must stay on the API host, or the token goes with them.
        if path.startswith(self.api + "/"):
            return path
        raise ValueError("refusing to send a request off the GitHub API host")

    def request(
        self, method: str, path: str, payload: dict | None = None, accept: str = "application/vnd.github+json"
    ) -> Response:
        url = self._url(path)
        body = None
        content_type = None
        if payload is not None:
            body = json.dumps(payload).encode()
            content_type = "application/json"
        refreshed = False
        attempt = 0
        while True:
            headers = {
                "Authorization": f"Bearer {self._token()}",
                "Accept": accept,
                "User-Agent": USER_AGENT,
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if content_type:
                headers["Content-Type"] = content_type
            try:
                resp = self.transport(method, url, headers, body)
            except (OSError, TimeoutError) as err:
                # Connection reset, DNS hiccup, timeout. Only safe to repeat when the request is idempotent.
                if method not in IDEMPOTENT or attempt >= self.max_retries:
                    raise GitHubError(0, f"network error: {type(err).__name__}") from None
                self.sleep(float(min(2**attempt, MAX_RETRY_SLEEP)))
                attempt += 1
                continue
            if resp.status == 401 and self.on_unauthorized and not refreshed:
                # A cached installation token was revoked (App suspended, permissions changed): fetch a new one once.
                self.on_unauthorized()
                refreshed = True
                continue
            rate_limited = resp.status in (403, 429) and (
                "retry-after" in resp.headers or resp.headers.get("x-ratelimit-remaining") == "0"
            )
            # A 5xx on a POST may have been applied already; repeating it would duplicate a comment or check run.
            server_error = resp.status in (500, 502, 503, 504) and method in IDEMPOTENT
            if not (rate_limited or server_error) or attempt >= self.max_retries:
                break
            delay = retry_delay(resp.headers, attempt)
            if delay is None:
                break
            log.info("GitHub %s on %s %s; retrying in %.1fs", resp.status, method, urllib.parse.urlsplit(url).path, delay)
            self.sleep(delay)
            attempt += 1
        if resp.status >= 400:
            try:
                message = str((resp.json() or {}).get("message", ""))[:200]
            except (ValueError, AttributeError):
                message = resp.body[:200].decode(errors="replace")
            raise GitHubError(resp.status, message)
        return resp

    def paginate(self, path: str, limit: int = 3000) -> list:
        items: list = []
        url: str | None = path + ("&" if "?" in path else "?") + "per_page=100"
        while url and len(items) < limit:
            resp = self.request("GET", url)
            page = resp.json()
            if not isinstance(page, list):
                raise GitHubError(resp.status, "expected a JSON list")
            items += page
            m = re.search(r'<([^>]+)>;\s*rel="next"', resp.headers.get("link", ""))
            url = m.group(1) if m and m.group(1).startswith(self.api + "/") else None
        return items[:limit]

    # --- endpoints used by the app ---------------------------------------

    def pr_files(self, repo: str, number: int) -> list[dict]:
        return self.paginate(f"/repos/{repo}/pulls/{int(number)}/files")

    def pr_head_sha(self, repo: str, number: int) -> str | None:
        data = self.request("GET", f"/repos/{repo}/pulls/{int(number)}").json() or {}
        return ((data.get("head") or {}).get("sha")) if isinstance(data, dict) else None

    def file_bytes(self, repo: str, path: str, ref: str | None) -> bytes | None:
        url = f"/repos/{repo}/contents/{quote_path(path)}"
        if ref:
            url += "?ref=" + urllib.parse.quote(ref, safe="")
        try:
            return self.request("GET", url, accept="application/vnd.github.raw+json").body
        except GitHubError as err:
            if err.status == 404:
                return None
            raise

    def create_check_run(self, repo: str, sha: str, name: str) -> int:
        resp = self.request("POST", f"/repos/{repo}/check-runs", {"name": name, "head_sha": sha, "status": "in_progress"})
        return resp.json()["id"]

    def update_check_run(self, repo: str, check_id: int, payload: dict) -> None:
        self.request("PATCH", f"/repos/{repo}/check-runs/{int(check_id)}", payload)

    def issue_comments(self, repo: str, number: int) -> list[dict]:
        return self.paginate(f"/repos/{repo}/issues/{int(number)}/comments", limit=1000)

    def create_comment(self, repo: str, number: int, body: str) -> None:
        self.request("POST", f"/repos/{repo}/issues/{int(number)}/comments", {"body": body})

    def update_comment(self, repo: str, comment_id: int, body: str) -> None:
        self.request("PATCH", f"/repos/{repo}/issues/comments/{int(comment_id)}", {"body": body})
