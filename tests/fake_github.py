"""An in-memory GitHub API, enough of it for the app's pull-request flow."""

from __future__ import annotations

import base64
import json
import re
from urllib.parse import unquote, urlparse

from chokepoint.github.client import Response


def make_patch(text: str) -> str:
    lines = text.splitlines()
    return f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + line for line in lines)


class FakeGitHub:
    def __init__(self, repo: str = "acme/widgets", number: int = 7, sha: str = "c0ffee" * 6 + "abcd"):
        self.repo, self.number, self.sha = repo, number, sha
        self.files: dict[str, bytes] = {}
        self.pr_files: list[dict] = []
        self.calls: list[tuple[str, str, dict | None]] = []
        self.comments: list[dict] = []
        self.check_runs: dict[int, dict] = {}
        self.page_size = 100

    def add(self, path: str, data: bytes, *, binary: bool = False, patch: str | None = None, status: str = "added"):
        self.files[path] = data
        entry = {"filename": path, "status": status}
        if not binary:
            entry["patch"] = patch if patch is not None else make_patch(data.decode())
        self.pr_files.append(entry)

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        parsed = urlparse(url)
        path, query = parsed.path, dict(p.split("=", 1) for p in parsed.query.split("&") if "=" in p)
        payload = json.loads(body) if body else None
        self.calls.append((method, path, payload))
        assert headers["Authorization"].startswith("Bearer ")
        r = f"/repos/{self.repo}"

        if method == "GET" and path == f"{r}/pulls/{self.number}/files":
            page = int(query.get("page", 1))
            chunk = self.pr_files[(page - 1) * self.page_size : page * self.page_size]
            link = ""
            if page * self.page_size < len(self.pr_files):
                link = f'<https://api.github.com{path}?per_page=100&page={page + 1}>; rel="next"'
            return Response(200, {"link": link}, json.dumps(chunk).encode())
        if method == "GET" and path.startswith(f"{r}/contents/"):
            name = unquote(path[len(f"{r}/contents/") :])
            if name not in self.files:
                return Response(404, {}, b'{"message": "Not Found"}')
            return Response(200, {}, self.files[name])
        if method == "POST" and path == f"{r}/check-runs":
            cid = len(self.check_runs) + 1
            self.check_runs[cid] = {**payload, "updates": []}
            return Response(201, {}, json.dumps({"id": cid}).encode())
        m = re.fullmatch(rf"{r}/check-runs/(\d+)", path)
        if method == "PATCH" and m:
            run = self.check_runs[int(m.group(1))]
            run["updates"].append(payload)
            run.update({k: v for k, v in payload.items() if k != "output"})
            return Response(200, {}, b"{}")
        if method == "GET" and path == f"{r}/issues/{self.number}/comments":
            return Response(200, {}, json.dumps(self.comments).encode())
        if method == "POST" and path == f"{r}/issues/{self.number}/comments":
            self.comments.append({"id": 100 + len(self.comments), "body": payload["body"], "user": {"type": "Bot"}})
            return Response(201, {}, b"{}")
        m = re.fullmatch(rf"{r}/issues/comments/(\d+)", path)
        if method == "PATCH" and m:
            for c in self.comments:
                if c["id"] == int(m.group(1)):
                    c["body"] = payload["body"]
            return Response(200, {}, b"{}")
        if method == "POST" and re.fullmatch(r"/app/installations/\d+/access_tokens", path):
            token = "ghs_" + base64.b32encode(b"installation-token-x").decode().lower()[:36]
            return Response(201, {}, json.dumps({"token": token, "expires_at": "2099-01-01T00:00:00Z"}).encode())
        return Response(404, {}, json.dumps({"message": f"no route {method} {path}"}).encode())

    def pr_event(self, action: str = "opened", draft: bool = False) -> dict:
        return {
            "action": action,
            "installation": {"id": 42},
            "repository": {"full_name": self.repo},
            "pull_request": {"number": self.number, "draft": draft, "head": {"sha": self.sha}},
        }
