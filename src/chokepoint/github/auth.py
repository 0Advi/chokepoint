"""GitHub App authentication: a short-lived app JWT, exchanged for installation tokens."""

from __future__ import annotations

import threading
import time
from datetime import datetime

import jwt

from .client import GitHubClient, Transport, urllib_transport


def app_jwt(app_id: str, private_key_pem: str, now: float | None = None) -> str:
    now = int(now if now is not None else time.time())
    # GitHub allows at most 10 minutes; back-date iat to absorb clock skew.
    payload = {"iat": now - 60, "exp": now + 9 * 60, "iss": str(app_id)}
    return jwt.encode(payload, private_key_pem, algorithm="RS256")


class InstallationTokens:
    """Caches one installation token per installation until shortly before it expires."""

    def __init__(
        self, app_id: str, private_key_pem: str, transport: Transport = urllib_transport, api: str = "https://api.github.com"
    ):
        self.app_id = app_id
        self.key = private_key_pem
        self.transport = transport
        self.api = api
        self._cache: dict[int, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def token(self, installation_id: int) -> str:
        with self._lock:
            cached = self._cache.get(installation_id)
            if cached and cached[1] - time.time() > 120:
                return cached[0]
            client = GitHubClient(lambda: app_jwt(self.app_id, self.key), self.transport, self.api)
            data = client.request("POST", f"/app/installations/{installation_id}/access_tokens").json()
            expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
            self._cache[installation_id] = (data["token"], expires)
            return data["token"]

    def client(self, installation_id: int) -> GitHubClient:
        return GitHubClient(lambda: self.token(installation_id), self.transport, self.api)
