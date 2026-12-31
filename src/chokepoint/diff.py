"""Unified-diff helpers: which new-file line numbers did a patch add?"""

from __future__ import annotations

import re

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def added_lines(patch: str) -> set[int]:
    added: set[int] = set()
    new_line = 0
    for line in patch.splitlines():
        m = HUNK_RE.match(line)
        if m:
            new_line = int(m.group(1))
            continue
        if not new_line or line.startswith("\\"):
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added.add(new_line)
            new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            continue
        else:
            new_line += 1
    return added


def split_git_diff(diff: str) -> dict[str, set[int]]:
    """Map each file in `git diff` output to the line numbers it added."""
    files: dict[str, set[int]] = {}
    current: str | None = None
    chunk: list[str] = []
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            if current is not None:
                files[current] = added_lines("\n".join(chunk))
            current, chunk = None, []
        elif line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target.removeprefix("b/")
        else:
            chunk.append(line)
    if current is not None:
        files[current] = added_lines("\n".join(chunk))
    return files
