"""A small GitHub REST client. stdlib only; the transport is injectable for tests."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

API = "https://api.github.com"
USER_AGENT = "chokepoint-app"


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


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
    if not url.startswith("https://"):
        raise ValueError("refusing a non-https URL")
    req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310 - https checked
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as err:
        return Response(err.code, {k.lower(): v for k, v in err.headers.items()}, err.read())


class GitHubClient:
    def __init__(
        self, token: Callable[[], str] | str, transport: Transport = urllib_transport, api: str = API, max_retries: int = 3
    ):
        self._token = token if callable(token) else (lambda: token)
        self.transport = transport
        self.api = api.rstrip("/")
        self.max_retries = max_retries

    def request(
        self, method: str, path: str, payload: dict | None = None, accept: str = "application/vnd.github+json"
    ) -> Response:
        url = path if path.startswith("http") else f"{self.api}{path}"
        headers = {
            "Authorization": f"Bearer {self._token()}",
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        for attempt in range(self.max_retries + 1):
            resp = self.transport(method, url, headers, body)
            retryable = resp.status in (502, 503, 504) or (
                resp.status in (403, 429) and resp.headers.get("x-ratelimit-remaining") == "0"
            )
            if not retryable or attempt == self.max_retries:
                break
            reset = resp.headers.get("retry-after")
            time.sleep(min(float(reset) if reset else 2**attempt, 30))
        if resp.status >= 400:
            try:
                message = (resp.json() or {}).get("message", "")
            except ValueError:
                message = resp.body[:200].decode(errors="replace")
            raise GitHubError(resp.status, message)
        return resp

    def paginate(self, path: str, limit: int = 3000) -> list:
        items: list = []
        url: str | None = path + ("&" if "?" in path else "?") + "per_page=100"
        while url and len(items) < limit:
            resp = self.request("GET", url)
            items += resp.json()
            m = re.search(r'<([^>]+)>;\s*rel="next"', resp.headers.get("link", ""))
            url = m.group(1) if m and m.group(1).startswith(self.api + "/") else None
        return items[:limit]

    # --- endpoints used by the app ---------------------------------------

    def pr_files(self, repo: str, number: int) -> list[dict]:
        return self.paginate(f"/repos/{repo}/pulls/{number}/files")

    def file_bytes(self, repo: str, path: str, ref: str) -> bytes | None:
        quoted = urllib.request.quote(path)
        try:
            return self.request(
                "GET", f"/repos/{repo}/contents/{quoted}?ref={ref}", accept="application/vnd.github.raw+json"
            ).body
        except GitHubError as err:
            if err.status == 404:
                return None
            raise

    def create_check_run(self, repo: str, sha: str, name: str) -> int:
        resp = self.request("POST", f"/repos/{repo}/check-runs", {"name": name, "head_sha": sha, "status": "in_progress"})
        return resp.json()["id"]

    def update_check_run(self, repo: str, check_id: int, payload: dict) -> None:
        self.request("PATCH", f"/repos/{repo}/check-runs/{check_id}", payload)

    def issue_comments(self, repo: str, number: int) -> list[dict]:
        return self.paginate(f"/repos/{repo}/issues/{number}/comments", limit=1000)

    def create_comment(self, repo: str, number: int, body: str) -> None:
        self.request("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body})

    def update_comment(self, repo: str, comment_id: int, body: str) -> None:
        self.request("PATCH", f"/repos/{repo}/issues/comments/{comment_id}", {"body": body})
