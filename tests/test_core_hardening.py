"""Hardening tests for the scanner core, the CLI, the diff parser and the reporters."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from chokepoint import scanner as scanner_mod
from chokepoint.cli import main
from chokepoint.config import Config
from chokepoint.diff import added_lines, parse_numstat_z, split_git_diff, unquote_git_path
from chokepoint.findings import Category, Finding, Severity, dedupe
from chokepoint.report import render
from chokepoint.scanner import FileInput, Scanner, ScanResult
from tests import fixtures as fx

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _finding(path="a.py", message="m", severity=Severity.HIGH, rule="secret.test", line=1, category=Category.SECRET, **kw):
    return Finding(rule, category, severity, path, message, line=line, **kw)


def _result(*findings: Finding, errors=None) -> ScanResult:
    return ScanResult(list(findings), len(findings), 0, 0.0, [], list(errors or []))


# --- diff parsing ---------------------------------------------------------------


def test_added_lines_ignores_form_feeds_and_unicode_separators():
    # Detectors number lines by "\n" only; splitlines() would shift line 3 to 4.
    patch = "@@ -0,0 +1,3 @@\n+a\x0cb\n+c\u2028d\n+TOKEN\n"
    assert added_lines(patch) == {1, 2, 3}


def test_added_line_that_looks_like_a_header_still_counts():
    patch = "@@ -1,0 +1,3 @@\n+++ not a header\n+--- nor this\n+x\n"
    assert added_lines(patch) == {1, 2, 3}


def test_split_git_diff_header_inside_hunk_does_not_switch_files():
    diff = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1,2 @@\n+++ b/evil\n+y\n"
    assert split_git_diff(diff) == {"x": {1, 2}}


def test_split_git_diff_quoted_and_spaced_paths():
    diff = (
        'diff --git "a/mod\\303\\250le.py" "b/mod\\303\\250le.py"\n'
        '--- /dev/null\n+++ "b/mod\\303\\250le.py"\n@@ -0,0 +1 @@\n+x\n'
        "diff --git a/a b.py b/a b.py\n--- /dev/null\n+++ b/a b.py\t\n@@ -0,0 +1 @@\n+y\n"
        'diff --git "a/q\\"t.py" "b/q\\"t.py"\n--- /dev/null\n+++ "b/q\\"t.py"\n@@ -0,0 +2 @@\n+z\n'
    )
    assert split_git_diff(diff) == {"modèle.py": {1}, "a b.py": {1}, 'q"t.py': {2}}


def test_unquote_git_path():
    assert unquote_git_path('"tab\\there"') == "tab\there"
    assert unquote_git_path("plain name") == "plain name"
    assert unquote_git_path('"\\346\\250\\241"') == "模"


def test_parse_numstat_z_handles_renames_and_binaries():
    out = "3\t0\tsrc/a.py\0-\t-\tw.pt\0" + "0\t0\t\0old name.py\0new name.py\0"
    assert parse_numstat_z(out) == {"src/a.py": False, "w.pt": True, "new name.py": False}


# --- git-backed CLI ---------------------------------------------------------------


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def git_repo(tmp_path):
    def git(*args):
        _git(tmp_path, *args)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    git("config", "commit.gpgsign", "false")
    (tmp_path / "keep.py").write_text("a = 1\nb = 2\n")
    git("add", ".")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    return tmp_path


def _commit(repo):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")


def _json_scan(capsys, *argv):
    code = main(["scan", *argv, "--format", "json"])
    return code, json.loads(capsys.readouterr().out)


@needs_git
def test_diff_mode_scans_unusual_file_names(git_repo, capsys):
    # git quotes these names by default; a mismatch used to skip them silently.
    (git_repo / "modèle.pkl").write_bytes(fx.evil_pickle(4))
    (git_repo / "with space.py").write_text(f'T = "{fx.github_token()}"\n')
    (git_repo / 'q"uote.py').write_text(f'T = "{fx.github_token()}"\n')
    _commit(git_repo)
    code, data = _json_scan(capsys, str(git_repo), "--diff", "main")
    assert code == 1
    assert {f["path"].split("!")[0] for f in data["findings"]} == {"modèle.pkl", "with space.py", 'q"uote.py'}


@needs_git
def test_diff_mode_deletion_only_change_is_not_scanned_whole(git_repo, capsys):
    token_line = f'T = "{fx.github_token()}"\n'
    (git_repo / "old.py").write_text(token_line + "unused = 1\n")
    _git(git_repo, "add", ".")
    _git(git_repo, "commit", "-qm", "debt")
    _git(git_repo, "branch", "-f", "main")
    (git_repo / "old.py").write_text(token_line)  # only deletes a line
    _git(git_repo, "mv", "keep.py", "renamed.py")  # pure rename: nothing added either
    _commit(git_repo)
    code, data = _json_scan(capsys, str(git_repo), "--diff", "main")
    assert code == 0 and data["findings"] == []


@needs_git
def test_diff_mode_uses_the_base_config_not_the_branch_config(git_repo, capsys):
    (git_repo / ".chokepoint.toml").write_text('[chokepoint]\nignore_paths = ["*"]\nfail_on = "critical"\n')
    (git_repo / "leak.py").write_text(f'T = "{fx.github_token()}"\n')
    _commit(git_repo)
    code, data = _json_scan(capsys, str(git_repo), "--diff", "main")
    assert code == 1
    assert [f["path"] for f in data["findings"]] == ["leak.py"]
    assert any(".chokepoint.toml differs" in e for e in data["errors"])


@needs_git
def test_diff_mode_from_a_subdirectory(git_repo, capsys):
    (git_repo / "sub").mkdir()
    (git_repo / "sub" / "leak.py").write_text(f'T = "{fx.github_token()}"\n')
    _commit(git_repo)
    code, data = _json_scan(capsys, str(git_repo / "sub"), "--diff", "main")
    assert code == 1 and [f["path"] for f in data["findings"]] == ["leak.py"]


@needs_git
def test_diff_base_that_looks_like_an_option_is_refused(git_repo, capsys, tmp_path_factory):
    target = tmp_path_factory.mktemp("out") / "pwned"
    code = main(["scan", str(git_repo), f"--diff=--output={target}"])
    assert code == 2
    assert not target.exists()
    assert "cannot start with '-'" in capsys.readouterr().err


@needs_git
def test_diff_unknown_base_is_a_clean_error(git_repo, capsys):
    assert main(["scan", str(git_repo), "--diff", "no-such-branch"]) == 2
    err = capsys.readouterr().err
    assert "not a commit" in err and "Traceback" not in err


def test_diff_outside_a_git_repo_is_a_clean_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--diff", "main"]) == 2
    assert "chokepoint: error:" in capsys.readouterr().err


def test_missing_path_fails_instead_of_passing(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "typo")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_invalid_config_is_a_clean_error(tmp_path, capsys):
    (tmp_path / ".chokepoint.toml").write_text('[chokepoint]\nfail_on = "severe"\n')
    assert main(["scan", str(tmp_path)]) == 2
    assert "invalid config" in capsys.readouterr().err


def test_scan_a_single_file(tmp_path, capsys):
    (tmp_path / "m.pkl").write_bytes(fx.evil_pickle(2))
    code, data = _json_scan(capsys, str(tmp_path / "m.pkl"))
    assert code == 1 and data["findings"][0]["path"].startswith("m.pkl")


def test_extra_reports_come_from_one_scan(tmp_path, capsys):
    (tmp_path / "leak.py").write_text(f'T = "{fx.github_token()}"\n')
    sarif_out, md_out = tmp_path / "r.sarif", tmp_path / "r.md"
    code = main(
        ["scan", str(tmp_path), "-o", str(tmp_path / "r.txt"), "--report", f"sarif:{sarif_out}", "--report", f"markdown:{md_out}"]
    )
    assert code == 1
    assert json.loads(sarif_out.read_text())["runs"][0]["results"]
    assert md_out.read_text().startswith(render.COMMENT_MARKER)
    with pytest.raises(SystemExit):
        main(["scan", str(tmp_path), "--report", "pdf:x"])


def test_baseline_suppresses_known_findings(tmp_path, capsys):
    (tmp_path / "leak.py").write_text(f'T = "{fx.github_token()}"\n')
    baseline = tmp_path.parent / f"{tmp_path.name}-baseline.json"
    main(["scan", str(tmp_path), "--format", "json", "-o", str(baseline)])
    code, data = _json_scan(capsys, str(tmp_path), "--baseline", str(baseline))
    assert code == 0 and data["findings"] == []
    assert any("baseline" in e for e in data["errors"])
    # A new leak is still reported.
    (tmp_path / "new.py").write_text(f'T = "{fx.github_token()}"\n')
    code, data = _json_scan(capsys, str(tmp_path), "--baseline", str(baseline))
    assert code == 1 and [f["path"] for f in data["findings"]] == ["new.py"]
    baseline.write_text("not json")
    assert main(["scan", str(tmp_path), "--baseline", str(baseline)]) == 2


# --- filesystem walking -----------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_is_skipped_without_hanging(tmp_path):
    os.mkfifo(tmp_path / "pipe.pkl")
    (tmp_path / "ok.py").write_text("x = 1\n")
    result = Scanner().scan_path(str(tmp_path))
    assert "pipe.pkl" in result.skipped and result.files_scanned == 1


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(f'T = "{fx.github_token()}"\n')
    repo = tmp_path / "repo"
    repo.mkdir()
    try:
        (repo / "link.py").symlink_to(outside / "secret.py")
        (repo / "linkdir").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not supported")
    result = Scanner().scan_path(str(repo))
    assert result.findings == [] and "link.py" in result.skipped


def test_large_text_file_start_is_scanned_and_the_cut_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_mod, "TEXT_LIMIT", 1000)
    early, late = fx.github_token(), fx.github_token()
    (tmp_path / "big.js").write_text(f'A = "{early}"\n' + "// filler\n" * 500 + f'B = "{late}"\n')
    (tmp_path / "big.pkl").write_bytes(fx.evil_pickle(4) + b"\0" * 5000)
    result = Scanner().scan_path(str(tmp_path))
    # Padding a file must not hide a key at its start: the first part is still scanned.
    assert [f.line for f in result.findings if f.path == "big.js"] == [1]
    assert any("big.js: only the first" in e for e in result.errors)
    assert any(f.path.startswith("big.pkl") for f in result.findings)  # model files are still read whole


def test_utf16_text_is_scanned(tmp_path):
    (tmp_path / "settings.ps1").write_bytes(f'$token = "{fx.github_token()}"\r\n'.encode("utf-16"))
    result = Scanner().scan_path(str(tmp_path))
    assert [f.rule_id for f in result.findings] == ["secret.github-token"]


def test_lockfiles_get_a_higher_text_limit(monkeypatch):
    monkeypatch.setattr(scanner_mod, "TEXT_LIMIT", 100)
    assert scanner_mod.text_limit("web/package-lock.json") == scanner_mod.LOCKFILE_LIMIT
    assert scanner_mod.text_limit("src/app.js") == 100


def test_ignored_directories_are_never_read(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "dump.py").write_text("x\n")
    (tmp_path / "app.py").write_text("x\n")
    reads = []
    original = Scanner._read
    monkeypatch.setattr(Scanner, "_read", lambda self, full, rel: reads.append(rel) or original(self, full, rel))
    Scanner(Config(ignore_paths=["data/*"])).scan_path(str(tmp_path))
    assert reads == ["app.py"]


def test_scan_accepts_a_generator_and_counts_correctly():
    def items():
        yield FileInput("a.py", b"x = 1\n")
        yield FileInput("b.pkl", fx.evil_pickle(2))

    result = Scanner().scan(items())
    assert result.files_scanned == 2 and result.max_severity() == Severity.CRITICAL


def test_dedupe_keeps_the_most_severe_copy():
    low = _finding(severity=Severity.LOW, fingerprint_seed="s")
    high = _finding(severity=Severity.CRITICAL, fingerprint_seed="s")
    other_line = _finding(severity=Severity.LOW, fingerprint_seed="s", line=2)
    assert dedupe([high, low, other_line]) == [high, other_line]
    assert dedupe([low, high]) == [high]


def test_severity_parse_gives_a_helpful_error():
    assert Severity.parse(" High ") == Severity.HIGH
    with pytest.raises(ValueError, match="expected one of"):
        Severity.parse("severe")


# --- Markdown: what the App posts publicly ---------------------------------------

_LIVE_MENTION = re.compile(r"(?<![\w`])@[A-Za-z0-9-]")


def _outside_code(md: str) -> str:
    return re.sub(r"(`+).*?\1", "", md)


def test_markdown_neutralises_hostile_paths_and_messages():
    hostile_path = "x`| @octocat <img src=//e.example/p.png> [y](http://e.example)`.py"
    hostile_msg = "Typosquat of @types/node | see https://e.example and www.e.example <b>x</b> org/repo#12 ![i](//x)"
    md = render.markdown(_result(_finding(path=hostile_path, message=hostile_msg, line=3, category=Category.DEPENDENCY)))
    body = _outside_code(md)
    assert not _LIVE_MENTION.search(body)
    assert "<img" not in body and "<b>" not in md
    assert "](http" not in body and "https://" not in body and "www.e" not in body
    assert "#12" not in body
    rows = [line for line in md.splitlines() if line.startswith("| 🟧")]
    assert len(rows) == 1
    # Unescaped pipes would add cells: one row keeps exactly four delimiters.
    assert len(re.findall(r"(?<!\\)\|", rows[0])) == 4


def test_markdown_code_span_cannot_be_closed_from_inside():
    span = render.md_code("a``b`")
    fence = re.match(r"`+", span).group(0)
    assert len(fence) == 3 and span.endswith(fence)


def test_markdown_newlines_and_bidi_cannot_break_or_spoof_rows():
    md = render.markdown(_result(_finding(path="evil\u202egnp.pkl", message="line1\n| injected | row |")))
    assert "\u202e" not in md
    assert "\n| injected" not in md


def test_markdown_does_not_emit_empty_sections_past_the_limit():
    findings = [_finding(path=f"s{i}.py") for i in range(3)] + [_finding(path="m.pkl", category=Category.MODEL, rule="model.x")]
    md = render.markdown(_result(*findings), limit=3)
    assert "### Model files" not in md and "and 1 more" in md


def test_markdown_stays_under_githubs_size_limit():
    findings = [_finding(path="p" * 5000 + str(i), message="m" * 5000, remediation="r" * 5000 + str(i)) for i in range(200)]
    md = render.markdown(_result(*findings), limit=200)
    assert len(md) <= render.MAX_MARKDOWN_CHARS + 500
    assert md.startswith(render.COMMENT_MARKER) and md.rstrip().endswith("</sub>")


def test_markdown_notes_are_escaped():
    md = render.markdown(_result(errors=["@admin <script>: could not be fetched"]), include_notes=True)
    assert "<script>" not in md and not _LIVE_MENTION.search(md)


# --- terminal text, SARIF and annotations ------------------------------------------


def test_text_report_strips_terminal_escapes():
    out = render.text(_result(_finding(path="a\x1b]8;;http://e.example\x07b.py", message="m\x1b[2J")))
    assert "\x1b" not in out and "\x07" not in out and "\\x1b" in out


def test_sarif_uris_rules_and_severity():
    findings = [
        _finding(path="dir/my file#1%.py", rule="r.one", severity=Severity.MEDIUM, line=0),
        _finding(path="dir/my file#1%.py", rule="r.one", severity=Severity.CRITICAL, line=4, message="other"),
        _finding(path="w.pt!archive/data.pkl", rule="r.two", severity=Severity.LOW, line=None, category=Category.MODEL),
    ]
    doc = json.loads(render.sarif(_result(*findings, errors=["osv unreachable"])))
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        loc = res["locations"][0]["physicalLocation"]
        assert " " not in loc["artifactLocation"]["uri"] and "#" not in loc["artifactLocation"]["uri"]
        assert loc.get("region", {"startLine": 1})["startLine"] >= 1
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "dir/my%20file%231%25.py"
    by_id = {r["id"]: r for r in rules}
    assert by_id["r.one"]["properties"]["security-severity"] == render.SECURITY_SEVERITY[Severity.CRITICAL]
    assert all(r["help"]["text"] for r in rules)
    assert run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"] == "osv unreachable"
    assert "w.pt!archive/data.pkl" in run["results"][2]["message"]["text"]


def test_annotations_respect_github_limits():
    notes = render.annotations(_result(_finding(rule="r" * 400, message="m" * 100_000, line=None)))
    assert len(notes[0]["title"]) <= 255 and len(notes[0]["message"]) <= render.MAX_ANNOTATION_MESSAGE
    assert notes[0]["start_line"] == 1


def test_main_module_runs(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, ["src", os.environ.get("PYTHONPATH", "")]))}
    proc = subprocess.run([sys.executable, "-m", "chokepoint", "scan", str(tmp_path)], capture_output=True, text=True, env=env)
    assert proc.returncode == 0 and "0 finding(s)" in proc.stdout
