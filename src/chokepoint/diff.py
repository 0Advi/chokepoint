"""Unified-diff helpers: which new-file line numbers did a patch add?

Line numbers here must agree with the detectors, which split text on ``\\n``
only. ``str.splitlines`` also splits on form feeds, vertical tabs and Unicode
line separators, which would shift every later line and silently drop
findings, so it is never used on diff text.
"""

from __future__ import annotations

import re

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

# git's C-style quoting of unusual path names (see quote_c_style in git's quote.c).
_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _lines(text: str) -> list[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


def unquote_git_path(raw: str) -> str:
    """Undo git's quoting of a path name: ``"a\\tb\\303\\251"`` becomes ``a<TAB>bé``.

    Unquoted names are returned unchanged. Octal escapes are raw bytes of a
    UTF-8 name, so they are collected as bytes and decoded together.
    """
    if len(raw) < 2 or not (raw.startswith('"') and raw.endswith('"')):
        return raw
    body = raw[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out += ch.encode("utf-8", "surrogateescape")
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _C_ESCAPES:
            out.append(_C_ESCAPES[nxt])
            i += 2
        elif body[i + 1 : i + 4].isdigit() and len(body[i + 1 : i + 4]) == 3:
            out.append(int(body[i + 1 : i + 4], 8) & 0xFF)
            i += 4
        else:
            out += b"\\"
            i += 1
    return out.decode("utf-8", errors="replace")


def _target_path(header_value: str) -> str | None:
    """Path from a ``+++`` header, or None for ``/dev/null``."""
    # git appends a tab when the name contains a space, so the name is unambiguous.
    value = header_value.removesuffix("\t")
    if value == "/dev/null":
        return None
    value = unquote_git_path(value)
    return value.removeprefix("b/")


def added_lines(patch: str) -> set[int]:
    added: set[int] = set()
    new_line = 0
    for line in _lines(patch):
        m = HUNK_RE.match(line)
        if m:
            new_line = int(m.group(1))
            continue
        if not new_line or line.startswith("\\"):
            continue
        # Inside a hunk every line is content: an added line reading "++ x"
        # arrives as "+++ x" and must still count, or later lines drift.
        if line.startswith("+"):
            added.add(new_line)
            new_line += 1
        elif line.startswith("-"):
            continue
        else:
            new_line += 1
    return added


def split_git_diff(diff: str) -> dict[str, set[int]]:
    """Map each file in `git diff` output to the line numbers it added.

    A content line that happens to start with ``+++ `` (an added line whose
    text begins ``++ ``) is only treated as a header before the first hunk of
    a file, so it cannot redirect later hunks to another path.
    """
    files: dict[str, set[int]] = {}
    current: str | None = None
    chunk: list[str] = []
    in_hunks = False
    for line in _lines(diff):
        if line.startswith("diff --git "):
            if current is not None:
                files[current] = added_lines("\n".join(chunk))
            current, chunk, in_hunks = None, [], False
        elif line.startswith("+++ ") and not in_hunks:
            current = _target_path(line[4:])
        else:
            if line.startswith("@@"):
                in_hunks = True
            chunk.append(line)
    if current is not None:
        files[current] = added_lines("\n".join(chunk))
    return files


def parse_numstat_z(output: str) -> dict[str, bool]:
    """Parse ``git diff --numstat -z``: map each new path to whether git sees it as binary.

    Records are ``added<TAB>deleted<TAB>path<NUL>``, or for a rename or copy
    ``added<TAB>deleted<TAB><NUL>old<NUL>new<NUL>``. Binary files show ``-``
    for both counts. With ``-z`` paths are never quoted.
    """
    fields = output.split("\0")
    out: dict[str, bool] = {}
    i = 0
    while i < len(fields):
        record = fields[i]
        i += 1
        if not record:
            continue
        parts = record.split("\t", 2)
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        if path == "":  # rename/copy: the next two fields are old and new
            if i + 1 >= len(fields):
                break
            path = fields[i + 1]
            i += 2
        out[path] = added == "-" and deleted == "-"
    return out
