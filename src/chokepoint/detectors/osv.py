"""Minimal OSV.dev client (https://google.github.io/osv.dev/api/), stdlib only.

Design points:

* A failed or malformed batch is never cached, so a transient outage cannot
  make a vulnerable package look clean for the rest of the client's life.
* Every response is checked against the request: the result count must match
  and each advisory id must look like an OSV id before it reaches a report
  (ids end up in Markdown and links).
* ``next_page_token`` in a batch result means the package has more advisories
  than fit in one page; those packages are queried again with the token.
* One network failure stops the remaining batches of the same call, so a dead
  network costs one timeout instead of one per batch.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from collections.abc import Callable

QUERYBATCH = "https://api.osv.dev/v1/querybatch"
Transport = Callable[[str, bytes], bytes]

MAX_BATCH = 1000  # the API rejects larger batches
MAX_PAGES = 10  # page_token follow-ups per package before giving up
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
VULN_ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]{1,96}")


class OSVError(Exception):
    """The response could not be trusted, so nothing from it is used."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # The host check below only covers the first request; never follow a
    # redirect to somewhere else (or to plain http).
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _urllib_transport(url: str, body: bytes, timeout: float = 15.0) -> bytes:
    if not url.startswith("https://api.osv.dev/"):
        raise ValueError(f"refusing to contact {url}")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})  # noqa: S310
    with _OPENER.open(req, timeout=timeout) as resp:  # noqa: S310 - host checked above
        data = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise OSVError("response larger than the size limit")
    return data


def _query_key(item: tuple[str, str, str]) -> tuple[str, str, str]:
    eco, name, version = item
    if eco == "PyPI":  # OSV matches PyPI names in PEP 503 form
        name = re.sub(r"[-_.]+", "-", name.strip().lower())
    return eco, name, version.strip()


class OSVClient:
    def __init__(self, transport: Transport | None = None, batch_size: int = 500, time_budget: float = 120.0):
        self.transport = transport or _urllib_transport
        self.batch_size = max(1, min(batch_size, MAX_BATCH))
        self.time_budget = time_budget
        self.cache: dict[tuple[str, str, str], list[str]] = {}
        self.errors: list[str] = []

    def query(self, items: list[tuple[str, str, str]]) -> list[list[str]]:
        """Return the vulnerability ids affecting each (ecosystem, name, version).

        Items that could not be checked come back as an empty list and the
        reason is appended to ``errors``.
        """
        keys = [_query_key(i) for i in items]
        todo = [k for k in dict.fromkeys(keys) if k not in self.cache]
        deadline = time.monotonic() + self.time_budget
        for start in range(0, len(todo), self.batch_size):
            chunk = todo[start : start + self.batch_size]
            if time.monotonic() > deadline:
                self.errors.append(f"OSV time budget spent; {len(todo) - start} package(s) not checked")
                break
            try:
                found = self._query_chunk(chunk)
            except Exception as exc:  # network trouble must not fail the whole scan
                skipped = len(todo) - start
                self.errors.append(f"OSV query failed ({type(exc).__name__}: {exc}); {skipped} package(s) not checked")
                break
            for key, ids in zip(chunk, found, strict=True):
                self.cache[key] = ids
        return [list(self.cache.get(k, [])) for k in keys]

    def _query_chunk(self, chunk: list[tuple[str, str, str]]) -> list[list[str]]:
        found: list[list[str]] = [[] for _ in chunk]
        tokens: dict[int, str] = {}
        active = list(range(len(chunk)))
        for _page in range(MAX_PAGES):
            queries = []
            for idx in active:
                eco, name, version = chunk[idx]
                query: dict = {"package": {"ecosystem": eco, "name": name}, "version": version}
                if idx in tokens:
                    query["page_token"] = tokens[idx]
                queries.append(query)
            payload = json.loads(self.transport(QUERYBATCH, json.dumps({"queries": queries}).encode()))
            results = payload.get("results") if isinstance(payload, dict) else None
            if not isinstance(results, list) or len(results) != len(queries):
                got = len(results) if isinstance(results, list) else "no"
                raise OSVError(f"expected {len(queries)} results, got {got}")
            more = []
            for idx, result in zip(active, results, strict=True):
                result = result or {}
                if not isinstance(result, dict):
                    raise OSVError("result is not an object")
                for vuln in result.get("vulns") or []:
                    vuln_id = vuln.get("id") if isinstance(vuln, dict) else None
                    if not isinstance(vuln_id, str) or not VULN_ID_RE.fullmatch(vuln_id):
                        raise OSVError("advisory without a valid id")
                    if vuln_id not in found[idx]:
                        found[idx].append(vuln_id)
                token = result.get("next_page_token")
                if isinstance(token, str) and token:
                    tokens[idx] = token
                    more.append(idx)
            if not more:
                return found
            active = more
        self.errors.append(f"OSV listed more than {MAX_PAGES} pages of advisories for {len(active)} package(s); shown in part")
        return found
