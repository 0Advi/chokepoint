from __future__ import annotations

import json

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


def _location(f: Finding) -> str:
    return f"{f.path}:{f.line}" if f.line else f.path


def text(result: ScanResult) -> str:
    lines = []
    for f in result.findings:
        lines.append(f"{f.severity.label.upper():8} {f.rule_id:34} {_location(f)}")
        lines.append(f"         {f.message}")
        if f.evidence:
            lines.append(f"         evidence: {f.evidence}")
    counts = ", ".join(f"{n} {s}" for s, n in result.counts().items() if n)
    lines.append(
        f"\n{len(result.findings)} finding(s){' (' + counts + ')' if counts else ''} "
        f"in {result.files_scanned} file(s), {result.seconds * 1000:.0f} ms"
    )
    for err in result.errors:
        lines.append(f"warning: {err}")
    return "\n".join(lines)


def as_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "version": __version__,
            "files_scanned": result.files_scanned,
            "bytes_scanned": result.bytes_scanned,
            "seconds": round(result.seconds, 4),
            "counts": result.counts(),
            "findings": [f.to_dict() for f in result.findings],
            "errors": result.errors,
        },
        indent=2,
    )


def sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.rule_id.replace(".", "_").replace("-", "_"),
                "shortDescription": {"text": f.rule_id},
                "help": {"text": f.remediation or ""},
                "properties": {
                    "tags": ["security", "supply-chain", f.category],
                    "security-severity": SECURITY_SEVERITY[f.severity],
                },
            },
        )
        physical = {"artifactLocation": {"uri": f.path.split("!", 1)[0]}}
        if f.line:
            physical["region"] = {"startLine": f.line}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message + (f" Fix: {f.remediation}" if f.remediation else "")},
                "locations": [{"physicalLocation": physical}],
                "partialFingerprints": {"chokepoint/v1": f.fingerprint},
                "properties": {"security-severity": SECURITY_SEVERITY[f.severity]},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Chokepoint",
                        "version": __version__,
                        "informationUri": "https://github.com/0Advi/chokepoint",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def markdown(result: ScanResult, *, fail_on: Severity = Severity.HIGH, sha: str | None = None, limit: int = 40) -> str:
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
        if not items:
            continue
        out += [f"### {CATEGORY_TITLE[category]}", "", "| | Where | Finding |", "|---|---|---|"]
        for f in items:
            if shown >= limit:
                break
            msg = f.message.replace("|", "\\|")
            if f.evidence and category == Category.SECRET:
                msg += f" <br><sub>`{f.evidence}`</sub>"
            out.append(f"| {ICON[f.severity]} | `{_location(f)}` | {msg} |")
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
        out += [f"- {', '.join(f'`{r}`' for r in rules)}: {fix}" for fix, rules in fixes.items()]
        out += ["", "</details>", ""]
    footer = f"<sub>Chokepoint {__version__}"
    if sha:
        footer += f" · scanned `{sha[:7]}`"
    footer += f" · {result.files_scanned} file(s) in {result.seconds * 1000:.0f} ms"
    footer += " · suppress a line with `chokepoint:ignore`</sub>"
    out.append(footer)
    return "\n".join(out)


def annotations(result: ScanResult) -> list[dict]:
    notes = []
    for f in result.findings:
        notes.append(
            {
                "path": f.path.split("!", 1)[0],
                "start_line": f.line or 1,
                "end_line": f.line or 1,
                "annotation_level": ANNOTATION_LEVEL[f.severity],
                "title": f"{f.severity.label.upper()}: {f.rule_id}",
                "message": f.message + (f"\n\nFix: {f.remediation}" if f.remediation else ""),
            }
        )
    return notes
