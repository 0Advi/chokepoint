import json
import subprocess

import pytest

from chokepoint.cli import main
from chokepoint.diff import added_lines, split_git_diff
from chokepoint.report import render
from chokepoint.scanner import FileInput, Scanner
from tests import fixtures as fx


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app.py").write_text(f'TOKEN = "{fx.github_token()}"\n')
    (tmp_path / "requirements.txt").write_text("reqeusts==1.0\n")
    (tmp_path / "model.pkl").write_bytes(fx.evil_pickle(4))
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f'k = "{fx.github_token()}"')
    return tmp_path


def test_cli_exit_code_and_json(repo, capsys):
    assert main(["scan", str(repo), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["critical"] == 2
    paths = {f["path"] for f in data["findings"]}
    assert paths == {"app.py", "requirements.txt", "model.pkl"}  # node_modules skipped


def test_cli_clean_repo_exits_zero(tmp_path, capsys):
    (tmp_path / "main.py").write_text("print('hi')\n")
    assert main(["scan", str(tmp_path)]) == 0
    assert "0 finding(s)" in capsys.readouterr().out


def test_cli_fail_on_threshold(repo):
    (repo / "model.pkl").unlink()
    (repo / "app.py").write_text("x = 1\n")
    assert main(["scan", str(repo), "--fail-on", "critical", "-o", str(repo / "out.txt")]) == 0
    assert main(["scan", str(repo), "--fail-on", "high", "-o", str(repo / "out.txt")]) == 1


def test_sarif_shape(repo, tmp_path):
    out = tmp_path / "r.sarif"
    main(["scan", str(repo), "--format", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for result in run["results"]:
        assert result["ruleId"] in rule_ids
        assert result["level"] in {"error", "warning", "note", "none"}
        assert "!" not in result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert result["partialFingerprints"]["chokepoint/v1"]


def test_markdown_comment_has_marker_and_redaction():
    token = fx.github_token()
    result = Scanner().scan([FileInput("a.py", f'T = "{token}"'.encode())])
    md = render.markdown(result, sha="abcdef1234")
    assert md.startswith(render.COMMENT_MARKER)
    assert token not in md and "abcdef1" in md and "blocking" in md


def test_config_file_respected(repo):
    (repo / ".chokepoint.toml").write_text('[chokepoint]\nignore_paths = ["model.pkl"]\ndisable_rules = ["dep.typosquat"]\n')
    result = Scanner(
        __import__("chokepoint.config", fromlist=["Config"]).Config.from_toml((repo / ".chokepoint.toml").read_text())
    ).scan_path(str(repo))
    assert {f.path for f in result.findings} == {"app.py"}


def test_added_lines_parser():
    patch = "@@ -1,3 +1,4 @@\n line1\n-old\n+new\n+newer\n line3\n@@ -10,0 +12,1 @@\n+tail"
    assert added_lines(patch) == {2, 3, 12}


def test_cli_diff_mode(tmp_path, capsys):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    old_token = fx.github_token()
    (tmp_path / "old.py").write_text(f'OLD = "{old_token}"\n')
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    (tmp_path / "old.py").write_text(f'OLD = "{old_token}"\nx = 1\n')
    (tmp_path / "new.py").write_text(f'NEW = "{fx.github_token()}"\n')
    (tmp_path / "weights.pt").write_bytes(fx.torch_zip(fx.evil_pickle(2)))
    git("add", ".")
    git("commit", "-qm", "feature")
    main(["scan", str(tmp_path), "--diff", "main", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    paths = sorted({f["path"].split("!")[0] for f in data["findings"]})
    # The token already on main is not this branch's change, so only new lines count.
    assert paths == ["new.py", "weights.pt"]


def test_split_git_diff_handles_deleted_files():
    diff = "diff --git a/x b/x\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\ndiff --git a/y b/y\n--- a/y\n+++ b/y\n@@ -0,0 +1 @@\n+hi\n"
    assert split_git_diff(diff) == {"y": {1}}
