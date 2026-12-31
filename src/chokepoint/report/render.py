from __future__ import annotations

import json
import re
import unicodedata
from urllib.parse import quote

from .. import __version__
from ..findings import Category, Finding, Severity
from ..scanner import ScanResult

COMMENT_MARKER = "<!-- chokepoint-report -->"
ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}
CATEGORY_TITLE = {
    Category.SECRET: "Secrets",
    Category.DEPENDENCY: "Dependencies",
    Category.MODEL: "Model files",
}
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}
# GitHub's security-severity drives the Critical/High/... badges in code scanning.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
ANNOTATION_LEVEL = {
    Severity.CRITICAL: "failure",
    Severity.HIGH: "failure",
    Severity.MEDIUM: "warning",
    Severity.LOW: "notice",
    Severity.INFO: "notice",
}

# GitHub limits: comment bodies and check-run summaries are capped at 65,536
# characters, annotation titles at 255 and annotation messages at 64 KB.
MAX_MARKDOWN_CHARS = 60_000
MAX_ANNOTATION_TITLE = 255
MAX_ANNOTATION_MESSAGE = 4_000
# Per-cell caps keep one hostile file name or message from eating the comment.
MAX_CELL_PATH = 300
MAX_CELL_MESSAGE = 600
MAX_FIX_ENTRIES = 20

_ZWSP = "\u200b"


# --- sanitising untrusted text ------------------------------------------------
#
# Paths, package names and pickle import names come from the pull request, so
# they are attacker-controlled. Everything printed to a terminal or posted to
# GitHub goes through these helpers.


def _visible(text: str) -> str:
    """Replace control and bidirectional-formatting characters with visible escapes.

    Stops terminal escape sequences (ANSI, OSC 8 links) and Trojan Source style
    reordering of file names in every output format.
    """
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat == "Cc" or (cat == "Cf" and ch != _ZWSP) or cat in ("Zl", "Zp"):
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


_MD_ESCAPE = re.compile(r"([\\`*_\[\]|~$])")  # $ starts GitHub math


def md_text(text: str, limit: int | None = None) -> str:
    """Make untrusted text inert in GitHub-flavoured Markdown.

    No HTML, links, images, emphasis, table breaks, @-mentions (which would
    notify users or teams), #-references (which cross-post to other
    repositories) or autolinked URLs and e-mail addresses survive.
    """
    text = _visible(text)
    if limit is not None:
        text = _clip(text, limit)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE.sub(r"\\\1", text)
    text = text.replace("@", "@" + _ZWSP).replace("#", "#" + _ZWSP)
    text = re.sub(r"(?i)(?<=[a-z0-9]):(?=//)", ":" + _ZWSP, text)
    text = re.sub(r"(?i)\bwww\.", "www" + _ZWSP + ".", text)
    return text


def md_code(text: str, limit: int | None = None, *, in_table: bool = True) -> str:
    """Render untrusted text as an inline code span that nothing inside can close.

    Mentions, links and HTML are not processed inside code spans. In a table
    cell a pipe still splits the row, so it is escaped there.
    """
    text = _visible(text)
    if limit is not None:
        text = _clip(text, limit)
    if in_table:
        text = text.replace("|", "\\|")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    if text.startswith(("`", " ")) or text.endswith(("`", " ")):
        text = f" {text} "
    return f"{fence}{text or ' '}{fence}"


# --- terminal text ------------------------------------------------------------


def _location(f: Finding) -> str:
    return f"{f.path}:{f.line}" if f.line else f.path


def text(result: ScanResult) -> str:
    lines = []
    for f in result.findings:
        lines.append(f"{f.severity.label.upper():8} {f.rule_id:34} {_visible(_location(f))}")
        lines.append(f"         {_visible(f.message)}")
        if f.evidence:
            lines.append(f"         evidence: {_visible(f.evidence)}")
    counts = ", ".join(f"{n} {s}" for s, n in result.counts().items() if n)
    lines.append(
        f"\n{len(result.findings)} finding(s){' (' + counts + ')' if counts else ''} "
        f"in {result.files_scanned} file(s), {result.seconds * 1000:.0f} ms"
    )
    if result.skipped:
        shown = ", ".join(_visible(p) for p in result.skipped[:5])
        more = f" and {len(result.skipped) - 5} more" if len(result.skipped) > 5 else ""
        lines.append(f"{len(result.skipped)} file(s) not scanned (ignored, too large or not regular files): {shown}{more}")
    for err in result.errors:
        lines.append(f"warning: {_visible(err)}")
    return "\n".join(lines)


# --- JSON -----------------------------------------------------------------------


def as_json(result: ScanResult) -> str:
    worst = result.max_severity()
    return json.dumps(
        {
            "version": __version__,
            "files_scanned": result.files_scanned,
            "bytes_scanned": result.bytes_scanned,
            "seconds": round(result.seconds, 4),
            "max_severity": worst.label if worst is not None else None,
            "counts": result.counts(),
            "findings": [f.to_dict() for f in result.findings],
            "skipped": result.skipped,
            "errors": result.errors,
        },
        indent=2,
    )


# --- SARIF 2.1.0 --------------------------------------------------------------


def sarif_uri(path: str) -> str:
    """A relative URI reference for a repository path (RFC 3986), as SARIF requires."""
    return quote(path.split("!", 1)[0], safe="/-._~")


def sarif(result: ScanResult) -> str:
    # GitHub code scanning takes an alert's severity from its rule, so a rule
    # carries the worst severity any of its findings has.
    worst_by_rule: dict[str, Finding] = {}
    for f in result.findings:
        if f.rule_id not in worst_by_rule or f.severity > worst_by_rule[f.rule_id].severity:
            worst_by_rule[f.rule_id] = f
    rule_ids = sorted(worst_by_rule)
    rule_index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    rules = []
    for rule_id in rule_ids:
        f = worst_by_rule[rule_id]
        rules.append(
            {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]+", "_", rule_id),
                "shortDescription": {"text": rule_id},
                "fullDescription": {"text": f"Chokepoint {f.category} check {rule_id}"},
                "help": {"text": f.remediation or f"See {rule_id} in the Chokepoint documentation."},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
                "properties": {
                    "tags": ["security", "supply-chain", f.category],
                    "security-severity": SECURITY_SEVERITY[f.severity],
                },
            }
        )

    results = []
    for f in result.findings:
        physical: dict = {"artifactLocation": {"uri": sarif_uri(f.path), "uriBaseId": "%SRCROOT%"}}
        if f.line and f.line >= 1:
            physical["region"] = {"startLine": f.line}
        message = f.message
        if "!" in f.path:
            message = f"[{f.path}] {message}"
        if f.remediation:
            message += f" Fix: {f.remediation}"
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": message},
                "locations": [{"physicalLocation": physical}],
                "partialFingerprints": {"chokepoint/v1": f.fingerprint},
                "properties": {"security-severity": SECURITY_SEVERITY[f.severity], "severity": f.severity.label},
            }
        )
    invocation = {
        "executionSuccessful": True,
        "toolExecutionNotifications": [{"level": "warning", "message": {"text": e}} for e in result.errors],
    }
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Chokepoint",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/0Advi/chokepoint",
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The scanned repository root"}}},
                "invocations": [invocation],
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


# --- Markdown (posted publicly on the pull request) ---------------------------


def markdown(
    result: ScanResult,
    *,
    fail_on: Severity = Severity.HIGH,
    sha: str | None = None,
    limit: int = 40,
    include_notes: bool = False,
) -> str:
    """The PR comment and check-run summary.

    Every value that comes from the scanned repository (paths, messages,
    evidence, notes) is escaped with `md_text` or `md_code`, because this text
    is posted under the App's name on a public pull request.
    """
    counts = result.counts()
    blocking = [f for f in result.findings if f.severity >= fail_on]
    if not result.findings:
        headline = "✅ **Chokepoint found no supply-chain issues in this pull request.**"
    elif blocking:
        headline = f"⛔ **Chokepoint found {len(blocking)} blocking issue(s) in this pull request.**"
    else:
        headline = f"⚠️ **Chokepoint found {len(result.findings)} non-blocking issue(s).**"
    out = [COMMENT_MARKER, headline, ""]
    if result.findings:
        summary = " · ".join(f"{ICON[Severity.parse(s)]} {n} {s}" for s, n in counts.items() if n)
        out += [summary, ""]
    shown = 0
    for category in (Category.SECRET, Category.MODEL, Category.DEPENDENCY):
        items = [f for f in result.findings if f.category == category]
        if not items or shown >= limit:
            continue
        out += [f"### {CATEGORY_TITLE[category]}", "", "| | Where | Finding |", "|---|---|---|"]
        for f in items:
            if shown >= limit:
                break
            msg = md_text(f.message, MAX_CELL_MESSAGE)
            if f.evidence and category == Category.SECRET:
                msg += f" <br><sub>{md_code(f.evidence, 200)}</sub>"
            out.append(f"| {ICON[f.severity]} | {md_code(_location(f), MAX_CELL_PATH)} | {msg} |")
            shown += 1
        out.append("")
    if len(result.findings) > shown:
        out += [f"_…and {len(result.findings) - shown} more. See the check run for the full list._", ""]
    fixes: dict[str, list[str]] = {}
    for f in result.findings:
        if f.remediation and f.severity >= Severity.MEDIUM and f.rule_id not in fixes.get(f.remediation, []):
            fixes.setdefault(f.remediation, []).append(f.rule_id)
    if fixes:
        out += ["<details><summary>How to fix</summary>", ""]
        for fix, rules in list(fixes.items())[:MAX_FIX_ENTRIES]:
            names = ", ".join(md_code(r, 80, in_table=False) for r in rules)
            out.append(f"- {names}: {md_text(fix, MAX_CELL_MESSAGE)}")
        out += ["", "</details>", ""]
    if include_notes and result.errors:
        notes = "; ".join(md_text(e, 300) for e in result.errors[:20])
        if len(result.errors) > 20:
            notes += f"; …and {len(result.errors) - 20} more"
        out += [f"<sub>Notes: {notes}</sub>", ""]
    footer = "<sub>Chokepoint " + md_text(__version__)
    if sha:
        footer += f" · scanned {md_code(sha[:7], in_table=False)}"
    footer += f" · {result.files_scanned} file(s) in {result.seconds * 1000:.0f} ms"
    footer += " · suppress a line with `chokepoint:ignore`</sub>"
    out.append(footer)
    body = "\n".join(out)
    if len(body) > MAX_MARKDOWN_CHARS:
        # Cut at a line boundary so no code span or table row is left open.
        cut = body.rfind("\n", 0, MAX_MARKDOWN_CHARS - 200)
        body = body[:cut] + "\n\n_…report truncated. See the check run for the full list._\n\n" + footer
    return body


# --- check-run annotations ----------------------------------------------------


def annotations(result: ScanResult) -> list[dict]:
    notes = []
    for f in result.findings:
        line = f.line if f.line and f.line >= 1 else 1
        parts = [_visible(f.message)]
        if "!" in f.path:
            parts.insert(0, f"In {_visible(f.path)}:")
        if f.remediation:
            parts.append(f"\nFix: {_visible(f.remediation)}")
        message = "\n".join(parts)
        notes.append(
            {
                "path": f.path.split("!", 1)[0],
                "start_line": line,
                "end_line": line,
                "annotation_level": ANNOTATION_LEVEL[f.severity],
                "title": _clip(_visible(f"{f.severity.label.upper()}: {f.rule_id}"), MAX_ANNOTATION_TITLE),
                "message": _clip(message, MAX_ANNOTATION_MESSAGE),
            }
        )
    return notes
