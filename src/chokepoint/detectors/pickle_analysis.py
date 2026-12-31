"""Static analysis of pickle streams, without ever unpickling.

A pickle is a small stack-machine program. Code execution on load comes from
two places: an import (``GLOBAL``, ``STACK_GLOBAL``, ``INST``) that resolves a
callable, and an opcode that calls it (``REDUCE``, ``OBJ``, ``NEWOBJ``,
``INST``). This module replays the opcode stream with a symbolic stack so it
can recover the real ``module.name`` behind ``STACK_GLOBAL`` even when the two
strings were memoised earlier and fetched back with ``BINGET``. A byte grep
for ``os.system`` misses that case, and it is how protocol 4+ pickles are
written by default.
"""

from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field

MAX_OPS = 2_000_000


class _Mark:
    __slots__ = ()


MARK = _Mark()
UNKNOWN = object()


@dataclass(frozen=True)
class Global:
    module: str
    name: str

    @property
    def qualname(self) -> str:
        return f"{self.module}.{self.name}"


@dataclass
class PickleReport:
    imports: list[Global] = field(default_factory=list)
    calls: list[Global] = field(default_factory=list)
    dynamic_imports: int = 0  # STACK_GLOBAL whose operands we could not resolve
    extension_codes: int = 0  # EXT1/2/4 lookups into copyreg's registry
    opcodes: int = 0
    protocol: int | None = None
    pickles: int = 0
    error: str | None = None
    bytes_consumed: int = 0


STRING_OPS = {
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
    "UNICODE",
    "BINUNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE8",
}
GET_OPS = {"GET", "BINGET", "LONG_BINGET"}
PUT_OPS = {"PUT", "BINPUT", "LONG_BINPUT"}
CALL_OPS = {"REDUCE", "NEWOBJ", "NEWOBJ_EX"}


def _pop_to_mark(stack: list) -> list:
    items = []
    while stack:
        item = stack.pop()
        if item is MARK:
            break
        items.append(item)
    items.reverse()
    return items


def analyse(data: bytes, *, multi: bool = True) -> PickleReport:
    """Analyse one pickle, or a run of pickles back to back (legacy torch.save)."""
    report = PickleReport()
    buf = io.BytesIO(data)
    while True:
        start = buf.tell()
        if start >= len(data):
            break
        if report.pickles and data[start : start + 1] != b"\x80":
            break  # raw tensor bytes follow the pickles in legacy torch files
        try:
            _analyse_one(buf, report)
        except Exception as exc:  # malformed or truncated: report what we saw
            report.error = f"{type(exc).__name__}: {exc}"[:200]
            break
        report.pickles += 1
        if not multi:
            break
    report.bytes_consumed = buf.tell()
    return report


def _analyse_one(buf: io.BytesIO, report: PickleReport) -> None:
    stack: list = []
    memo: dict = {}
    for op, arg, _pos in pickletools.genops(buf):
        report.opcodes += 1
        if report.opcodes > MAX_OPS:
            raise ValueError("opcode budget exceeded")
        name = op.name

        if name == "PROTO":
            report.protocol = arg
            continue
        if name in STRING_OPS:
            stack.append(arg.decode("latin-1") if isinstance(arg, bytes) else arg)
            continue
        if name in GET_OPS:
            stack.append(memo.get(arg, UNKNOWN))
            continue
        if name in PUT_OPS:
            memo[arg] = stack[-1] if stack else UNKNOWN
            continue
        if name == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack else UNKNOWN
            continue
        if name == "MARK":
            stack.append(MARK)
            continue
        if name == "GLOBAL":
            module, _, attr = arg.partition(" ")
            g = Global(module, attr)
            report.imports.append(g)
            stack.append(g)
            continue
        if name == "STACK_GLOBAL":
            attr = stack.pop() if stack else UNKNOWN
            module = stack.pop() if stack else UNKNOWN
            if isinstance(module, str) and isinstance(attr, str):
                g = Global(module, attr)
                report.imports.append(g)
                stack.append(g)
            else:
                report.dynamic_imports += 1
                stack.append(UNKNOWN)
            continue
        if name == "INST":
            module, _, attr = arg.partition(" ")
            g = Global(module, attr)
            report.imports.append(g)
            report.calls.append(g)
            _pop_to_mark(stack)
            stack.append(UNKNOWN)
            continue
        if name == "OBJ":
            items = _pop_to_mark(stack)
            if items and isinstance(items[0], Global):
                report.calls.append(items[0])
            stack.append(UNKNOWN)
            continue
        if name in CALL_OPS:
            depth = 3 if name == "NEWOBJ_EX" else 2
            target = stack[-depth] if len(stack) >= depth else UNKNOWN
            if isinstance(target, Global):
                report.calls.append(target)
            del stack[-depth:]
            stack.append(UNKNOWN)
            continue
        if name in {"EXT1", "EXT2", "EXT4"}:
            report.extension_codes += 1
            stack.append(UNKNOWN)
            continue
        if name == "STOP":
            return

        # Generic stack effect for everything else (containers, numbers, ...).
        before = op.stack_before
        if pickletools.markobject in before:
            _pop_to_mark(stack)
            fixed = [s for s in before if s not in (pickletools.markobject, pickletools.stackslice)]
        else:
            fixed = before
        if fixed:
            del stack[-len(fixed) :]
        stack.extend(UNKNOWN for _ in op.stack_after)
    raise ValueError("pickle ended without STOP")
