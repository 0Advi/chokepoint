"""Turns a pull_request webhook into a check run and one PR comment."""

from __future__ import annotations

import contextlib
import logging
import re
import uuid
from dataclasses import dataclass

from ..config import Config
from ..detectors import models
from ..diff import added_lines
from ..findings import Severity
from ..report import render
from ..scanner import FileInput, Scanner, ScanResult
from .client import GitHubClient, GitHubError, ResponseTooLarge

log = logging.getLogger("chokepoint.app")

CHECK_NAME = "Chokepoint supply-chain scan"
CONFIG_PATH = ".chokepoint.toml"
HANDLED_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
MAX_FILES = 300
MAX_TOTAL_BYTES = 400 * 1024 * 1024
MAX_FILE_BYTES = 100 * 1024 * 1024  # the contents API limit
ANNOTATIONS_PER_REQUEST = 50  # GitHub's limit per check-run update
MAX_BODY_CHARS = 65000  # GitHub rejects comments and check-run summaries over 65,536 characters

REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


@dataclass
class Outcome:
    conclusion: str
    result: ScanResult
    comment: str  # "created", "updated", "skipped" or "superseded"


# --- comment size ---------------------------------------------------------
def cap_body(body: str) -> str:
    if len(body) <= MAX_BODY_CHARS:
        return body
    return body[: MAX_BODY_CHARS - 80] + "\n\n_…report truncated to fit GitHub's size limit. See the check run._"


# --- scanning ------------------------------------------------------------


def load_config(client: GitHubClient, repo: str, ref: str | None) -> Config:
    """Read .chokepoint.toml at `ref`. The handler passes the PR's *base* commit: see handle_pull_request."""
    try:
        raw = client.file_bytes(repo, CONFIG_PATH, ref)
    except ResponseTooLarge:
        raw = None
    if not raw:
        return Config()
    try:
        return Config.from_toml(raw.decode())
    except (ValueError, UnicodeDecodeError) as exc:  # a broken config should not disable scanning
        log.warning("ignoring invalid %s in %s: %s", CONFIG_PATH, repo, type(exc).__name__)
        return Config()


def collect_files(client: GitHubClient, repo: str, number: int, sha: str, config: Config) -> tuple[list[FileInput], list[str]]:
    items: list[FileInput] = []
    notes: list[str] = []
    total = 0  # bytes kept for scanning
    downloaded = 0  # bytes fetched, kept or not: bounds network and memory churn on hostile PRs
    budget_hit = 0
    files = client.pr_files(repo, number)
    for meta in files[:MAX_FILES]:
        path = meta.get("filename")
        if not isinstance(path, str) or meta.get("status") == "removed" or config.ignored(path):
            continue
        patch = meta.get("patch")
        is_model = path.lower().endswith(models.MODEL_EXTENSIONS)
        # Without a patch GitHub is telling us the file is binary or too large
        # to diff, so it is scanned whole. Text files are scanned only on the
        # lines this pull request added.
        changed = None if (is_model or patch is None) else added_lines(patch)
        if changed is not None and not changed:
            continue
        if total >= MAX_TOTAL_BYTES or downloaded >= 2 * MAX_TOTAL_BYTES:
            budget_hit += 1  # stop downloading once the budget is spent, instead of fetching and discarding
            continue
        try:
            data = client.file_bytes(repo, path, sha)
        except ValueError:
            notes.append(f"{path}: skipped, unusual file name")
            continue
        except ResponseTooLarge:
            notes.append(f"{path}: skipped, over the size budget")
            continue
        if data is None:
            notes.append(f"{path}: could not be fetched")
            continue
        downloaded += len(data)
        if len(data) > MAX_FILE_BYTES or total + len(data) > MAX_TOTAL_BYTES:
            notes.append(f"{path}: skipped, over the size budget")
            continue
        total += len(data)
        items.append(FileInput(path, data, changed))
    if budget_hit:
        notes.append(f"{budget_hit} more file(s) skipped: the {MAX_TOTAL_BYTES // (1024 * 1024)} MB per-PR budget was spent")
    if len(files) > MAX_FILES:
        notes.append(f"only the first {MAX_FILES} of {len(files)} changed files were scanned")
    return items, notes


def conclusion_for(result: ScanResult, fail_on: Severity) -> str:
    worst = result.max_severity()
    if worst is None:
        return "success"
    return "failure" if worst >= fail_on else "neutral"


def _pr_fields(payload: dict) -> tuple[str, int, str, str | None]:
    repo = payload["repository"]["full_name"]
    pr = payload["pull_request"]
    number, sha = pr["number"], pr["head"]["sha"]
    base_sha = (pr.get("base") or {}).get("sha")
    if not (isinstance(repo, str) and REPO_RE.fullmatch(repo)):
        raise ValueError("unexpected repository name in payload")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise ValueError("unexpected pull request number in payload")
    if not (isinstance(sha, str) and SHA_RE.fullmatch(sha)):
        raise ValueError("unexpected head sha in payload")
    if base_sha is not None and not (isinstance(base_sha, str) and SHA_RE.fullmatch(base_sha)):
        base_sha = None
    return repo, number, sha, base_sha


def handle_pull_request(payload: dict, client: GitHubClient) -> Outcome | None:
    if payload.get("action") not in HANDLED_ACTIONS:
        return None
    pr = payload["pull_request"]
    if pr.get("draft") and payload["action"] != "ready_for_review":
        return None
    repo, number, sha, base_sha = _pr_fields(payload)

    check_id = client.create_check_run(repo, sha, CHECK_NAME)
    try:
        # Settings come from the base branch, not the PR head: otherwise a PR could add
        # `disable_rules`, `ignore_paths = ["*"]` or `fail_on = "critical"` and pass its own check.
        # Without a base sha (older payloads) the default branch is used, which is equally out of the author's reach.
        config = load_config(client, repo, base_sha)
        items, notes = collect_files(client, repo, number, sha, config)
        if any(item.path == CONFIG_PATH for item in items) or any(n.startswith(CONFIG_PATH + ":") for n in notes):
            notes.append(f"this pull request changes {CONFIG_PATH}; the new settings apply once it is merged")
        result = Scanner(config).scan(items)
        result.errors += notes
    except Exception as exc:
        # The check run is visible to anyone who can read the repository. Exception text can carry
        # file contents (decode errors), internal URLs or API messages, so it stays in our logs.
        ref = uuid.uuid4().hex[:12]
        with contextlib.suppress(AttributeError, TypeError):
            exc.chokepoint_ref = ref  # picked up by the server's error log line
        log.error("scan %s failed for %s#%s: %s", ref, repo, number, type(exc).__name__)
        try:
            client.update_check_run(
                repo,
                check_id,
                {
                    "status": "completed",
                    "conclusion": "neutral",
                    "output": {
                        "title": "Scan could not finish",
                        "summary": f"Chokepoint hit an internal error and did not finish this scan (reference `{ref}`). "
                        "Push again or re-run the check; the App's logs have the details under that reference.",
                    },
                },
            )
        except Exception:
            log.error("scan %s: could not close check run %s", ref, check_id)
        raise

    conclusion = conclusion_for(result, config.fail_on)
    # render.markdown escapes every repository-controlled value (paths, messages,
    # evidence, notes) itself, so nothing is escaped twice.
    body = cap_body(render.markdown(result, fail_on=config.fail_on, sha=sha, include_notes=True))
    notes_all = render.annotations(result)
    title = (
        "No supply-chain issues found"
        if not result.findings
        else (f"{len(result.findings)} finding(s), worst: {result.max_severity().label}")
    )
    output = {"title": title, "summary": body, "annotations": notes_all[:ANNOTATIONS_PER_REQUEST]}
    client.update_check_run(repo, check_id, {"status": "completed", "conclusion": conclusion, "output": output})
    for start in range(ANNOTATIONS_PER_REQUEST, len(notes_all), ANNOTATIONS_PER_REQUEST):
        client.update_check_run(
            repo,
            check_id,
            {"output": {"title": title, "summary": body, "annotations": notes_all[start : start + ANNOTATIONS_PER_REQUEST]}},
        )

    # The check run belongs to this commit, so it is always completed. The comment belongs to the
    # whole PR: if a newer push landed while we scanned, its scan owns the comment.
    if is_superseded(client, repo, number, sha):
        log.info("%s#%s: head moved past %s, leaving the comment to the newer scan", repo, number, sha[:7])
        return Outcome(conclusion, result, "superseded")
    return Outcome(conclusion, result, upsert_comment(client, repo, number, body, bool(result.findings)))


def is_superseded(client: GitHubClient, repo: str, number: int, sha: str) -> bool:
    try:
        head = client.pr_head_sha(repo, number)
    except GitHubError:
        return False  # cannot tell; posting is the old behaviour and the safer default for visibility
    return bool(head) and head != sha


def _is_own_comment(comment: dict, app_id: int | None) -> bool:
    if render.COMMENT_MARKER not in (comment.get("body") or ""):
        return False
    user = comment.get("user") or {}
    if user.get("type") != "Bot":
        return False
    if app_id is None:
        return True  # identity unknown (tests, token clients): fall back to marker + bot
    # Another App or github-actions[bot] can post the marker too. Editing their comment would fail,
    # and trusting it would let them suppress ours, so only the comment our App created counts.
    return (comment.get("performed_via_github_app") or {}).get("id") == app_id


def upsert_comment(client: GitHubClient, repo: str, number: int, body: str, has_findings: bool) -> str:
    """Keep exactly one Chokepoint comment per PR: edit it on every push instead of adding more."""
    app_id = getattr(client, "app_id", None)
    try:
        existing = next((c for c in client.issue_comments(repo, number) if _is_own_comment(c, app_id)), None)
    except GitHubError:
        existing = None
    if existing:
        try:
            client.update_comment(repo, int(existing["id"]), body)
            return "updated"
        except GitHubError as err:
            if err.status not in (403, 404):
                raise
            log.warning("%s#%s: could not edit comment %s (%s); posting a new one", repo, number, existing.get("id"), err.status)
    if not has_findings and not existing:
        return "skipped"  # stay quiet on clean PRs; the green check says enough
    client.create_comment(repo, number, body)
    return "created"
