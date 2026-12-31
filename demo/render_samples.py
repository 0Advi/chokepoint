"""Run the real GitHub App handler against an in-memory GitHub holding the demo
pull request, and save what the App would post. Output goes to docs/samples/."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from chokepoint.detectors.models import MODEL_EXTENSIONS  # noqa: E402
from chokepoint.github.client import GitHubClient  # noqa: E402
from chokepoint.github.handler import handle_pull_request  # noqa: E402
from chokepoint.report import render  # noqa: E402
from demo.make_demo_repo import CLEAN, planted  # noqa: E402
from tests.fake_github import FakeGitHub  # noqa: E402


def main() -> None:
    out = ROOT / "docs" / "samples"
    out.mkdir(parents=True, exist_ok=True)
    gh = FakeGitHub(repo="0Advi/chokepoint-demo", number=1)
    for path, content in planted().items():
        if CLEAN.get(path) == content:
            continue
        data = content if isinstance(content, bytes) else content.encode()
        gh.add(path, data, binary=path.endswith(MODEL_EXTENSIONS))
    outcome = handle_pull_request(gh.pr_event(), GitHubClient("demo", gh))
    (out / "pr-comment.md").write_text(gh.comments[0]["body"] + "\n")
    run = gh.check_runs[1]
    (out / "check-run.json").write_text(
        json.dumps(
            {
                "name": run["name"],
                "conclusion": run["conclusion"],
                "title": run["updates"][0]["output"]["title"],
                "annotations": run["updates"][0]["output"]["annotations"],
            },
            indent=2,
        )
        + "\n"
    )
    (out / "results.sarif").write_text(render.sarif(outcome.result) + "\n")
    (out / "cli.txt").write_text(render.text(outcome.result) + "\n")
    print(f"{outcome.conclusion}: {len(outcome.result.findings)} findings -> {out}")


if __name__ == "__main__":
    main()
