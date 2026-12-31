"""Turns a pull_request webhook into a check run and one PR comment."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from ..config import Config
from ..detectors import models
from ..diff import added_lines
from ..findings import Severity
from ..report import render
from ..scanner import FileInput, Scanner, ScanResult
from .client import GitHubClient, GitHubError

log = logging.getLogger("chokepoint.app")

CHECK_NAME = "Chokepoint supply-chain scan"
HANDLED_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
MAX_FILES = 300
MAX_TOTAL_BYTES = 400 * 1024 * 1024
MAX_FILE_BYTES = 100 * 1024 * 1024  # the contents API limit
ANNOTATIONS_PER_REQUEST = 50  # GitHub's limit per check-run update


@dataclass
class Outcome:
    conclusion: str
    result: ScanResult
    comment: str  # "created", "updated" or "skipped"


def load_config(client: GitHubClient, repo: str, sha: str) -> Config:
    raw = client.file_bytes(repo, ".chokepoint.toml", sha)
    if not raw:
        return Config()
    try:
        return Config.from_toml(raw.decode())
    except Exception as exc:  # a broken config should not disable scanning
        log.warning("ignoring invalid .chokepoint.toml in %s: %s", repo, exc)
        return Config()


def collect_files(client: GitHubClient, repo: str, number: int, sha: str, config: Config) -> tuple[list[FileInput], list[str]]:
    items: list[FileInput] = []
    notes: list[str] = []
    total = 0
    files = client.pr_files(repo, number)
    for meta in files[:MAX_FILES]:
        path = meta["filename"]
        if meta.get("status") == "removed" or config.ignored(path):
            continue
        patch = meta.get("patch")
        is_model = path.lower().endswith(models.MODEL_EXTENSIONS)
        # Without a patch GitHub is telling us the file is binary or too large
        # to diff, so it is scanned whole. Text files are scanned only on the
        # lines this pull request added.
        changed = None if (is_model or patch is None) else added_lines(patch)
        if changed is not None and not changed:
            continue
        data = client.file_bytes(repo, path, sha)
        if data is None:
            notes.append(f"{path}: could not be fetched")
            continue
        if len(data) > MAX_FILE_BYTES or total + len(data) > MAX_TOTAL_BYTES:
            notes.append(f"{path}: skipped, over the size budget")
            continue
        total += len(data)
        items.append(FileInput(path, data, changed))
    if len(files) > MAX_FILES:
        notes.append(f"only the first {MAX_FILES} of {len(files)} changed files were scanned")
    return items, notes


def conclusion_for(result: ScanResult, fail_on: Severity) -> str:
    worst = result.max_severity()
    if worst is None:
        return "success"
    return "failure" if worst >= fail_on else "neutral"


def handle_pull_request(payload: dict, client: GitHubClient) -> Outcome | None:
    if payload.get("action") not in HANDLED_ACTIONS:
        return None
    pr = payload["pull_request"]
    if pr.get("draft") and payload["action"] != "ready_for_review":
        return None
    repo = payload["repository"]["full_name"]
    number, sha = pr["number"], pr["head"]["sha"]

    check_id = client.create_check_run(repo, sha, CHECK_NAME)
    try:
        config = load_config(client, repo, sha)
        items, notes = collect_files(client, repo, number, sha, config)
        result = Scanner(config).scan(items)
        result.errors += notes
    except Exception as exc:
        client.update_check_run(
            repo,
            check_id,
            {
                "status": "completed",
                "conclusion": "neutral",
                "output": {"title": "Scan could not finish", "summary": f"Chokepoint hit an error: {exc}"},
            },
        )
        raise

    conclusion = conclusion_for(result, config.fail_on)
    body = render.markdown(result, fail_on=config.fail_on, sha=sha)
    if result.errors:
        body += "\n\n<sub>Notes: " + "; ".join(result.errors) + "</sub>"
    notes_all = render.annotations(result)
    title = (
        "No supply-chain issues found"
        if not result.findings
        else (f"{len(result.findings)} finding(s), worst: {result.max_severity().label}")
    )
    output = {"title": title, "summary": body[:65000], "annotations": notes_all[:ANNOTATIONS_PER_REQUEST]}
    client.update_check_run(repo, check_id, {"status": "completed", "conclusion": conclusion, "output": output})
    for start in range(ANNOTATIONS_PER_REQUEST, len(notes_all), ANNOTATIONS_PER_REQUEST):
        client.update_check_run(
            repo,
            check_id,
            {
                "output": {
                    "title": title,
                    "summary": body[:65000],
                    "annotations": notes_all[start : start + ANNOTATIONS_PER_REQUEST],
                }
            },
        )

    return Outcome(conclusion, result, upsert_comment(client, repo, number, body, bool(result.findings)))


def upsert_comment(client: GitHubClient, repo: str, number: int, body: str, has_findings: bool) -> str:
    """Keep exactly one Chokepoint comment per PR: edit it on every push instead of adding more."""
    try:
        existing = next(
            (
                c
                for c in client.issue_comments(repo, number)
                if render.COMMENT_MARKER in (c.get("body") or "") and (c.get("user") or {}).get("type") == "Bot"
            ),
            None,
        )
    except GitHubError:
        existing = None
    if existing:
        client.update_comment(repo, existing["id"], body)
        return "updated"
    if not has_findings:
        return "skipped"  # stay quiet on clean PRs; the green check says enough
    client.create_comment(repo, number, body)
    return "created"
