"""Minimal OSV.dev client (https://google.github.io/osv.dev/api/), stdlib only."""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable

QUERYBATCH = "https://api.osv.dev/v1/querybatch"
Transport = Callable[[str, bytes], bytes]


def _urllib_transport(url: str, body: bytes) -> bytes:
    if not url.startswith("https://api.osv.dev/"):
        raise ValueError(f"refusing to contact {url}")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - host checked above
        return resp.read()


class OSVClient:
    def __init__(self, transport: Transport | None = None, batch_size: int = 500):
        self.transport = transport or _urllib_transport
        self.batch_size = batch_size
        self.cache: dict[tuple[str, str, str], list[str]] = {}
        self.errors: list[str] = []

    def query(self, items: list[tuple[str, str, str]]) -> list[list[str]]:
        """Return the vulnerability ids affecting each (ecosystem, name, version)."""
        todo = [i for i in dict.fromkeys(items) if i not in self.cache]
        for start in range(0, len(todo), self.batch_size):
            chunk = todo[start : start + self.batch_size]
            body = json.dumps(
                {"queries": [{"package": {"ecosystem": eco, "name": name}, "version": version} for eco, name, version in chunk]}
            ).encode()
            try:
                results = json.loads(self.transport(QUERYBATCH, body)).get("results", [])
            except Exception as exc:  # network trouble must not fail the whole scan
                self.errors.append(f"OSV query failed: {exc}")
                results = [{}] * len(chunk)
            for item, result in zip(chunk, results, strict=False):
                self.cache[item] = [v["id"] for v in (result or {}).get("vulns", [])]
        return [self.cache.get(i, []) for i in items]
