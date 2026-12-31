"""GitHub App authentication: a short-lived app JWT, exchanged for installation tokens."""

from __future__ import annotations

import threading
import time
from datetime import datetime

import jwt

from .client import GitHubClient, GitHubError, Transport, urllib_transport

# The installation token is narrowed to exactly what a scan needs, even if the
# App registration is later given more. A token that leaks through a bug can
# then only read code and write checks and comments on one repository.
TOKEN_PERMISSIONS = {"checks": "write", "contents": "read", "pull_requests": "write", "metadata": "read"}
REFRESH_MARGIN = 120  # seconds before expiry at which a cached token is replaced


def app_jwt(app_id: str, private_key_pem: str, now: float | None = None) -> str:
    now = int(now if now is not None else time.time())
    # GitHub allows at most 10 minutes; back-date iat to absorb clock skew.
    payload = {"iat": now - 60, "exp": now + 9 * 60, "iss": str(app_id)}
    return jwt.encode(payload, private_key_pem, algorithm="RS256")


class InstallationTokens:
    """Caches one installation token per (installation, repository) until shortly before it expires.

    Tokens are requested per repository and with TOKEN_PERMISSIONS, so each one is the
    least-privileged token GitHub will issue for the job. Locking is per key: a slow
    token request for one installation does not stall scans for the others.
    """

    def __init__(
        self, app_id: str, private_key_pem: str, transport: Transport = urllib_transport, api: str = "https://api.github.com"
    ):
        self.app_id = app_id
        self.key = private_key_pem
        self.transport = transport
        self.api = api
        self._cache: dict[tuple[int, int | None], tuple[str, float]] = {}
        self._locks: dict[tuple[int, int | None], threading.Lock] = {}
        self._guard = threading.Lock()

    def __repr__(self) -> str:  # never show the key or tokens in a traceback or debugger
        return f"InstallationTokens(app_id={self.app_id!r}, cached={len(self._cache)})"

    def _lock_for(self, key: tuple[int, int | None]) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(key, threading.Lock())

    def token(self, installation_id: int, repository_id: int | None = None) -> str:
        key = (int(installation_id), int(repository_id) if repository_id is not None else None)
        with self._lock_for(key):
            cached = self._cache.get(key)
            if cached and cached[1] - time.time() > REFRESH_MARGIN:
                return cached[0]
            body: dict = {"permissions": TOKEN_PERMISSIONS}
            if key[1] is not None:
                body["repository_ids"] = [key[1]]
            client = GitHubClient(lambda: app_jwt(self.app_id, self.key), self.transport, self.api)
            data = client.request("POST", f"/app/installations/{key[0]}/access_tokens", body).json() or {}
            token, expires_at = data.get("token"), data.get("expires_at")
            if not isinstance(token, str) or not isinstance(expires_at, str):
                raise GitHubError(502, "installation token response is missing token or expires_at")
            expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).timestamp()
            self._cache[key] = (token, expires)
            return token

    def invalidate(self, installation_id: int, repository_id: int | None = None) -> None:
        key = (int(installation_id), int(repository_id) if repository_id is not None else None)
        with self._lock_for(key):
            self._cache.pop(key, None)

    def client(self, installation_id: int, repository_id: int | None = None) -> GitHubClient:
        return GitHubClient(
            lambda: self.token(installation_id, repository_id),
            self.transport,
            self.api,
            on_unauthorized=lambda: self.invalidate(installation_id, repository_id),
            app_id=int(self.app_id),
        )
