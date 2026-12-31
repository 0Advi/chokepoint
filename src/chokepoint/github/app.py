"""Webhook server. Run with `uvicorn chokepoint.github.app:app`.

Environment:
  CHOKEPOINT_APP_ID            numeric GitHub App id
  CHOKEPOINT_PRIVATE_KEY       PEM text, or CHOKEPOINT_PRIVATE_KEY_PATH to a file
  CHOKEPOINT_WEBHOOK_SECRET    the webhook secret set on the App
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from collections import OrderedDict
from collections.abc import Callable

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from .. import __version__
from .auth import InstallationTokens
from .client import GitHubClient
from .handler import handle_pull_request

log = logging.getLogger("chokepoint.app")
MAX_BODY = 25 * 1024 * 1024  # GitHub caps webhook payloads at 25 MB


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


class DeliveryCache:
    """Remembers recent delivery ids so a redelivered webhook is not processed twice."""

    def __init__(self, size: int = 2048):
        self.size = size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def seen(self, delivery_id: str) -> bool:
        if delivery_id in self._seen:
            return True
        self._seen[delivery_id] = None
        if len(self._seen) > self.size:
            self._seen.popitem(last=False)
        return False


def create_app(secret: str, client_for: Callable[[int], GitHubClient], background: bool = True) -> Starlette:
    deliveries = DeliveryCache()

    def process(payload: dict) -> None:
        try:
            outcome = handle_pull_request(payload, client_for(payload["installation"]["id"]))
            if outcome:
                log.info(
                    "scanned %s#%s: %s, %d finding(s)",
                    payload["repository"]["full_name"],
                    payload["pull_request"]["number"],
                    outcome.conclusion,
                    len(outcome.result.findings),
                )
        except Exception:
            log.exception("scan failed")

    async def webhook(request: Request):
        body = await request.body()
        if len(body) > MAX_BODY:
            return PlainTextResponse("payload too large", status_code=413)
        if not verify_signature(secret, body, request.headers.get("x-hub-signature-256")):
            return PlainTextResponse("bad signature", status_code=401)
        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")
        if event == "ping":
            return JSONResponse({"ok": True, "zen": "pong"})
        if event != "pull_request":
            return JSONResponse({"ignored": event}, status_code=202)
        if delivery and deliveries.seen(delivery):
            return JSONResponse({"duplicate": delivery}, status_code=202)
        payload = json.loads(body)
        if not payload.get("installation"):
            return PlainTextResponse("no installation", status_code=400)
        # GitHub gives up on a delivery after 10 seconds, so answer first and scan after.
        if background:
            return JSONResponse({"accepted": delivery}, status_code=202, background=BackgroundTask(process, payload))
        process(payload)
        return JSONResponse({"processed": delivery}, status_code=200)

    async def health(_request: Request):
        return JSONResponse({"status": "ok", "version": __version__})

    return Starlette(
        routes=[
            Route("/webhook", webhook, methods=["POST"]),
            Route("/healthz", health, methods=["GET"]),
        ]
    )


def _from_env() -> Starlette:
    key = os.environ.get("CHOKEPOINT_PRIVATE_KEY")
    if not key and os.environ.get("CHOKEPOINT_PRIVATE_KEY_PATH"):
        with open(os.environ["CHOKEPOINT_PRIVATE_KEY_PATH"]) as fh:
            key = fh.read()
    app_id = os.environ.get("CHOKEPOINT_APP_ID")
    secret = os.environ.get("CHOKEPOINT_WEBHOOK_SECRET")
    if not (key and app_id and secret):
        raise RuntimeError("Set CHOKEPOINT_APP_ID, CHOKEPOINT_PRIVATE_KEY(_PATH) and CHOKEPOINT_WEBHOOK_SECRET")
    tokens = InstallationTokens(app_id, key)
    return create_app(secret, tokens.client)


def __getattr__(name: str):
    # `uvicorn chokepoint.github.app:app` builds the app lazily so importing
    # this module in tests never needs real credentials.
    if name == "app":
        return _from_env()
    raise AttributeError(name)
