"""Webhook server. Run with `uvicorn chokepoint.github.app:app`.

Environment:
  CHOKEPOINT_APP_ID              numeric GitHub App id
  CHOKEPOINT_PRIVATE_KEY         PEM text, or CHOKEPOINT_PRIVATE_KEY_PATH to a file
  CHOKEPOINT_WEBHOOK_SECRET      the webhook secret set on the App (at least 16 characters)
  CHOKEPOINT_MAX_CONCURRENT_SCANS  scans that may run at once (default 4)
  CHOKEPOINT_MAX_QUEUED_PRS        pull requests that may wait for a scan slot (default 200)
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import logging
import os
import threading
import traceback
from collections import OrderedDict
from collections.abc import Callable, Hashable
from concurrent.futures import ThreadPoolExecutor

from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from .. import __version__
from .auth import InstallationTokens
from .client import GitHubClient
from .handler import HANDLED_ACTIONS, handle_pull_request

log = logging.getLogger("chokepoint.app")
MAX_BODY = 25 * 1024 * 1024  # GitHub caps webhook payloads at 25 MB
MIN_SECRET_LENGTH = 16


def _frames(exc: BaseException) -> str:
    """The traceback without the exception message: messages can quote file contents or API answers."""
    return "".join(traceback.format_tb(exc.__traceback__)).rstrip()


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header:
        return False
    try:
        raw = header.strip().encode("ascii")
    except UnicodeEncodeError:
        return False  # compare_digest on non-ASCII str raises TypeError; bytes never do
    if not raw.startswith(b"sha256="):
        return False
    expected = b"sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest().encode()
    return hmac.compare_digest(expected, b"sha256=" + raw[7:].lower())


class DeliveryCache:
    """Remembers recent delivery ids so a redelivered webhook is not processed twice."""

    def __init__(self, size: int = 2048):
        self.size = size
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()

    def seen(self, delivery_id: str) -> bool:
        with self._lock:
            if delivery_id in self._seen:
                return True
            self._seen[delivery_id] = None
            if len(self._seen) > self.size:
                self._seen.popitem(last=False)
            return False

    def forget(self, delivery_id: str) -> None:
        """Called when processing failed, so a manual "Redeliver" from GitHub can retry it."""
        with self._lock:
            self._seen.pop(delivery_id, None)


class ScanQueue:
    """Runs scans on a bounded pool, one at a time per pull request, newest event wins.

    Ten quick pushes to one PR must not start ten parallel scans that race to edit
    the same comment. While a PR is being scanned, later events for it wait in a
    single slot, and each newer event replaces the one waiting. Different PRs run
    in parallel up to `workers`, and at most `max_keys` PRs can be in flight or
    waiting, so a flood of webhooks cannot grow memory or threads without bound.
    """

    def __init__(self, run: Callable[[dict], None], workers: int = 4, max_keys: int = 200):
        self._run = run
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="chokepoint-scan")
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._active: set[Hashable] = set()
        self._pending: dict[Hashable, dict] = {}
        self._idle = threading.Condition(self._lock)

    def submit(self, key: Hashable, payload: dict) -> str:
        """Returns "started", "queued", "replaced" or "rejected"."""
        with self._lock:
            if key in self._active:
                status = "replaced" if key in self._pending else "queued"
                self._pending[key] = payload
                return status
            if len(self._active) >= self._max_keys:
                return "rejected"
            self._active.add(key)
        self._pool.submit(self._drain, key, payload)
        return "started"

    def _drain(self, key: Hashable, payload: dict) -> None:
        while True:
            try:
                self._run(payload)
            except Exception as exc:  # _run should log its own errors; never let one kill the slot
                log.error("scan worker error: %s\n%s", type(exc).__name__, _frames(exc))
            with self._lock:
                nxt = self._pending.pop(key, None)
                if nxt is None:
                    self._active.discard(key)
                    self._idle.notify_all()
                    return
            payload = nxt

    def wait_idle(self, timeout: float | None = None) -> bool:
        with self._lock:
            return self._idle.wait_for(lambda: not self._active, timeout)

    def shutdown(self, wait: bool = True) -> None:
        self._pool.shutdown(wait=wait, cancel_futures=not wait)


async def _read_body(request: Request, limit: int) -> bytes | None:
    """Read at most `limit` bytes. Returns None when the body is (or claims to be) larger."""
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit() or int(declared) > limit:
            return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(
    secret: str,
    client_for: Callable[[int], GitHubClient] | None = None,
    background: bool = True,
    *,
    repo_client_for: Callable[[int, int], GitHubClient] | None = None,
    workers: int = 4,
    max_queued: int = 200,
    max_body: int = MAX_BODY,
) -> Starlette:
    """Build the webhook app.

    `repo_client_for(installation_id, repository_id)` is preferred: it gets a token scoped to the
    one repository being scanned. `client_for(installation_id)` is the simpler form tests use.
    """
    if not secret or len(secret) < MIN_SECRET_LENGTH:
        # An empty HMAC key makes every signature forgeable by anyone who knows the scheme.
        raise ValueError(f"the webhook secret must be at least {MIN_SECRET_LENGTH} characters")
    if client_for is None and repo_client_for is None:
        raise ValueError("pass client_for or repo_client_for")
    deliveries = DeliveryCache()

    def make_client(payload: dict) -> GitHubClient:
        installation = int(payload["installation"]["id"])
        if repo_client_for is not None:
            return repo_client_for(installation, int(payload["repository"]["id"]))
        return client_for(installation)

    def process(payload: dict, delivery: str = "") -> bool:
        try:
            outcome = handle_pull_request(payload, make_client(payload))
            if outcome:
                log.info(
                    "scanned %s#%s: %s, %d finding(s), comment %s",
                    payload["repository"]["full_name"],
                    payload["pull_request"]["number"],
                    outcome.conclusion,
                    len(outcome.result.findings),
                    outcome.comment,
                )
            return True
        except Exception as exc:
            log.error(
                "scan failed (reference %s) for delivery %s: %s\n%s",
                getattr(exc, "chokepoint_ref", "-"),
                delivery or "-",
                type(exc).__name__,
                _frames(exc),
            )
            if delivery:
                deliveries.forget(delivery)
            return False

    queue = ScanQueue(lambda item: process(item["payload"], item["delivery"]), workers, max_queued) if background else None

    async def webhook(request: Request):
        try:
            body = await _read_body(request, max_body)
        except ClientDisconnect:
            return PlainTextResponse("client disconnected", status_code=400)
        if body is None:
            return PlainTextResponse("payload too large", status_code=413)
        if not verify_signature(secret, body, request.headers.get("x-hub-signature-256")):
            return PlainTextResponse("bad signature", status_code=401)
        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")[:100]
        if event == "ping":
            return JSONResponse({"ok": True, "zen": "pong"})
        if event != "pull_request":
            return JSONResponse({"ignored": event[:50]}, status_code=202)
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return PlainTextResponse("invalid JSON", status_code=400)
        if not isinstance(payload, dict):
            return PlainTextResponse("invalid payload", status_code=400)
        installation = payload.get("installation")
        repository = payload.get("repository")
        pr = payload.get("pull_request")
        if not (isinstance(installation, dict) and isinstance(installation.get("id"), int)):
            return PlainTextResponse("no installation", status_code=400)
        if not (isinstance(repository, dict) and isinstance(pr, dict)):
            return PlainTextResponse("invalid payload", status_code=400)
        action = payload.get("action")
        if action not in HANDLED_ACTIONS:
            # labeled, edited, assigned...: nothing to scan, so do not spend a queue slot or a token on it.
            return JSONResponse({"ignored": f"pull_request.{str(action)[:50]}"}, status_code=202)
        if delivery and deliveries.seen(delivery):
            return JSONResponse({"duplicate": delivery}, status_code=202)
        if queue is None:
            ok = process(payload, delivery)
            return JSONResponse({"processed": delivery} if ok else {"failed": delivery}, status_code=200 if ok else 500)
        # GitHub gives up on a delivery after 10 seconds, so answer first and scan after.
        key = (installation["id"], repository.get("id") or repository.get("full_name"), pr.get("number"))
        status = queue.submit(key, {"payload": payload, "delivery": delivery})
        if status == "rejected":
            if delivery:
                deliveries.forget(delivery)
            log.warning("scan queue full; rejecting delivery %s", delivery or "-")
            return JSONResponse({"busy": delivery}, status_code=503, headers={"Retry-After": "60"})
        return JSONResponse({"accepted": delivery, "queue": status}, status_code=202)

    async def health(_request: Request):
        return JSONResponse({"status": "ok", "version": __version__})

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        yield
        if queue is not None:
            queue.shutdown(wait=True)  # let running scans close their check runs before exit

    app = Starlette(
        routes=[
            Route("/webhook", webhook, methods=["POST"]),
            Route("/healthz", health, methods=["GET"]),
        ],
        lifespan=lifespan,
    )
    app.state.scan_queue = queue
    return app


def _env_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise RuntimeError(f"{name} must be a whole number from {low} to {high}")
    return int(raw)


def _from_env() -> Starlette:
    key = os.environ.get("CHOKEPOINT_PRIVATE_KEY")
    if not key and os.environ.get("CHOKEPOINT_PRIVATE_KEY_PATH"):
        with open(os.environ["CHOKEPOINT_PRIVATE_KEY_PATH"]) as fh:
            key = fh.read()
    if key and "\\n" in key and "\n" not in key.strip():
        key = key.replace("\\n", "\n")  # hosting dashboards often store a PEM on one line with literal \n
    app_id = (os.environ.get("CHOKEPOINT_APP_ID") or "").strip()
    secret = os.environ.get("CHOKEPOINT_WEBHOOK_SECRET")
    if not (key and app_id and secret):
        raise RuntimeError("Set CHOKEPOINT_APP_ID, CHOKEPOINT_PRIVATE_KEY(_PATH) and CHOKEPOINT_WEBHOOK_SECRET")
    if not app_id.isdigit():
        raise RuntimeError("CHOKEPOINT_APP_ID must be the numeric App ID, not the client ID or slug")
    if "PRIVATE KEY-----" not in key:
        raise RuntimeError("CHOKEPOINT_PRIVATE_KEY does not look like a PEM private key")
    if len(secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"CHOKEPOINT_WEBHOOK_SECRET must be at least {MIN_SECRET_LENGTH} characters")
    tokens = InstallationTokens(app_id, key)
    return create_app(
        secret,
        repo_client_for=tokens.client,
        workers=_env_int("CHOKEPOINT_MAX_CONCURRENT_SCANS", 4, 1, 64),
        max_queued=_env_int("CHOKEPOINT_MAX_QUEUED_PRS", 200, 1, 10_000),
    )


def __getattr__(name: str):
    # `uvicorn chokepoint.github.app:app` builds the app lazily so importing
    # this module in tests never needs real credentials.
    if name == "app":
        return _from_env()
    raise AttributeError(name)
