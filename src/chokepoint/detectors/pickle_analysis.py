"""Static analysis of pickle streams, without ever unpickling.

A pickle is a small stack-machine program. Code execution on load comes from
two places: an import (``GLOBAL``, ``STACK_GLOBAL``, ``INST``) that resolves a
callable, and an opcode that calls it (``REDUCE``, ``OBJ``, ``NEWOBJ``,
``INST``). This module replays the opcode stream with a symbolic stack so it
can recover the real ``module.name`` behind ``STACK_GLOBAL`` even when the two
strings were memoised earlier and fetched back with ``BINGET``. A byte grep
for ``os.system`` misses that case, and it is how protocol 4+ pickles are
written by default.

Beyond imports, the replay also tracks the gadget shapes that a payload uses
once it has a harmless-looking import:

* a call whose callable is itself the result of a call made at load time
  (``getattr(...)(...)``, ``pkgutil.resolve_name(...)(...)``)
* ``BUILD``/``SETITEM``/``APPEND`` applied to an imported global, which
  overwrites attributes of a class, function or module for later calls
* pickles nested inside bytes constants, for loaders that unpickle them

and it understands joblib's layout, where raw array bytes sit in the middle
of the opcode stream, so the opcodes after an array are still read.
"""

from __future__ import annotations

import io
import pickletools
import re
from dataclasses import dataclass, field

# Opcodes replayed per analyse() call, shared by every pickle in the stream
# (legacy torch files, joblib object arrays, nested pickles). Replay runs at
# roughly 1.5 M opcodes per second. Model pickles store tensors and arrays as
# a few large bytes arguments, so a real one stays far below this; a stream
# that does not is reported as not fully analysed rather than skipped.
MAX_OPS = 5_000_000
MAX_NESTED_DEPTH = 2


class _Mark:
    __slots__ = ()

    def __repr__(self) -> str:
        return "MARK"


class _Unknown:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


MARK = _Mark()
UNKNOWN = _Unknown()


@dataclass(frozen=True)
class Global:
    module: str
    name: str

    @property
    def qualname(self) -> str:
        return f"{self.module}.{self.name}"


class Result:
    """A value produced while loading: a call result, a persistent load, an EXT lookup."""

    __slots__ = ("callee", "args", "state")

    def __init__(self, callee: Global | None = None, args=None):
        self.callee = callee
        self.args = args
        self.state = None


class SymDict:
    """A dict literal, tracked only for constant keys (joblib array metadata)."""

    __slots__ = ("items",)

    def __init__(self):
        self.items: dict = {}


@dataclass
class PickleReport:
    imports: list[Global] = field(default_factory=list)
    calls: list[Global] = field(default_factory=list)
    dynamic_imports: int = 0  # STACK_GLOBAL whose operands we could not resolve
    extension_codes: int = 0  # EXT1/2/4 lookups into copyreg's registry
    indirect_calls: int = 0  # calls whose callable was produced at load time
    global_mutations: list[Global] = field(default_factory=list)  # BUILD/SETITEM on an import
    nested_pickles: int = 0  # pickles found inside bytes constants and analysed
    opcodes: int = 0
    protocol: int | None = None
    pickles: int = 0
    error: str | None = None  # the stream is malformed: a loader would stop there
    incomplete: str | None = None  # we stopped early although a loader would go on
    bytes_consumed: int = 0


class Budget:
    """Opcode allowance shared by every pickle analysed for one file."""

    __slots__ = ("ops",)

    def __init__(self, ops: int | None = None):
        self.ops = MAX_OPS if ops is None else ops


class _Incomplete(Exception):
    pass


STRING_OPS = {
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
    "UNICODE",
    "BINUNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE8",
}
BYTES_OPS = {"SHORT_BINBYTES", "BINBYTES", "BINBYTES8", "BYTEARRAY8"}
INT_OPS = {"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4"}
GET_OPS = {"GET", "BINGET", "LONG_BINGET"}
PUT_OPS = {"PUT", "BINPUT", "LONG_BINPUT"}
CALL_OPS = {"REDUCE", "NEWOBJ", "NEWOBJ_EX"}
TUPLE_SIZES = {"EMPTY_TUPLE": 0, "TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}

# Bytes that can begin a pickle: opcodes that need nothing on the stack. A
# pickle needs no PROTO header, and the unpickler does not check that an
# opcode belongs to the declared protocol, so a stream may open with any of
# these (``\x8c`` SHORT_BINUNICODE included).
START_OPCODES = frozenset(op.code.encode("latin-1")[0] for op in pickletools.opcodes if not op.stack_before)

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
JOBLIB_WRAPPERS = {
    "joblib.numpy_pickle.NumpyArrayWrapper",
    "sklearn.externals.joblib.numpy_pickle.NumpyArrayWrapper",
}
NUMPY_DTYPE = {"numpy.dtype", "numpy.core.multiarray.dtype", "numpy._core.multiarray.dtype"}


def plausible_import(g: Global) -> bool:
    """True when a loader could actually import this name (both parts are dotted identifiers)."""
    return bool(_IDENT.fullmatch(g.module) and _IDENT.fullmatch(g.name))


def _pop_to_mark(stack: list) -> list:
    items = []
    while stack:
        item = stack.pop()
        if item is MARK:
            break
        items.append(item)
    items.reverse()
    return items


def _pop(stack: list):
    if stack and stack[-1] is not MARK:
        return stack.pop()
    return UNKNOWN  # a real unpickler raises here; keep the model's marks intact


def analyse(data: bytes, *, multi: bool = True, budget: Budget | None = None, _depth: int = 0) -> PickleReport:
    """Analyse one pickle, or a run of pickles back to back (legacy torch.save).

    After the first pickle, analysis continues while the next byte could start
    another one, whatever its protocol, because ``torch.load`` on a legacy file
    unpickles five streams in a row and any of them can carry the payload. Raw
    tensor bytes follow those pickles, so a continuation that fails is dropped
    unless it already imported something a loader could import.
    """
    report = PickleReport()
    budget = budget if budget is not None else Budget()
    buf = io.BytesIO(data)
    size = len(data)
    while True:
        start = buf.tell()
        if start >= size:
            break
        if report.pickles == 0:
            try:
                _analyse_one(buf, report, budget, _depth)
            except _Incomplete as exc:
                report.incomplete = str(exc)
                break
            except Exception as exc:  # malformed or truncated: report what we saw
                report.error = f"{type(exc).__name__}: {exc}"[:200]
                break
        else:
            if data[start] not in START_OPCODES or not _speculative(buf, report, budget, _depth):
                buf.seek(start)
                break
        report.pickles += 1
        if not multi:
            break
    report.bytes_consumed = buf.tell()
    return report


def _merge(into: PickleReport, part: PickleReport) -> None:
    into.imports += part.imports
    into.calls += part.calls
    into.dynamic_imports += part.dynamic_imports
    into.extension_codes += part.extension_codes
    into.indirect_calls += part.indirect_calls
    into.global_mutations += part.global_mutations
    into.nested_pickles += part.nested_pickles
    into.opcodes += part.opcodes
    if part.incomplete and not into.incomplete:
        into.incomplete = part.incomplete


def _speculative(buf: io.BytesIO, report: PickleReport, budget: Budget, depth: int, joblib: bool = True) -> bool:
    """Analyse what may or may not be another pickle; merge it if a loader could run it.

    Returns True when a complete pickle was read, so the caller may look for
    the next one.
    """
    part = PickleReport()
    try:
        _analyse_one(buf, part, budget, depth, joblib)
    except _Incomplete as exc:
        part.incomplete = str(exc)
        _merge(report, part)
        return False
    except Exception:
        # Random bytes decode as opcodes for a while, STACK_GLOBAL and EXT
        # included, so a broken stream only counts if it really imports a
        # name, or calls what an unresolved import produced.
        hidden = (part.dynamic_imports or part.extension_codes) and part.indirect_calls
        if any(plausible_import(g) for g in part.imports) or hidden:
            _merge(report, part)
        return False
    _merge(report, part)
    return True


def _nested(blob: bytes | bytearray, report: PickleReport, budget: Budget, depth: int) -> None:
    """A bytes constant that is a complete pickle: a loader may unpickle it later."""
    if depth >= MAX_NESTED_DEPTH or len(blob) < 4 or blob[0] != 0x80 or blob[1] > 5 or blob[-1] != 0x2E:
        return
    part = PickleReport()
    try:
        _analyse_one(io.BytesIO(blob), part, budget, depth + 1, joblib=False)
    except _Incomplete as exc:
        part.incomplete = str(exc)
    except Exception:
        return
    if part.imports or part.dynamic_imports or part.extension_codes:
        part.nested_pickles += 1
        _merge(report, part)


def _wrap_int64(value: int) -> int:
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >= 1 << 63 else value


def _dtype_layout(dtype) -> tuple[int, bool] | None:
    """(itemsize, hasobject) of a symbolically reconstructed numpy.dtype, or None if unknown."""
    if not (isinstance(dtype, Result) and dtype.callee is not None and dtype.callee.qualname in NUMPY_DTYPE):
        return None
    args = dtype.args
    if not (isinstance(args, tuple) and args and isinstance(args[0], str)):
        return None
    m = re.fullmatch(r"[<>|=]?([A-Za-z])(\d*)", args[0])
    if not m:
        return None
    kind, digits = m.group(1), m.group(2)
    state = dtype.state if isinstance(dtype.state, tuple) else ()
    flags = state[7] if len(state) > 7 and type(state[7]) is int else 0
    if kind == "O" or flags & 1:  # NPY_ITEM_REFCOUNT: the dtype holds Python objects
        return 0, True
    # numpy takes the item size of flexible dtypes from the pickled state and
    # of every other dtype from its type code; mirror that exactly, because
    # this decides how many raw bytes joblib skips.
    elsize = state[5] if len(state) > 5 and type(state[5]) is int else -1
    if kind in "SUVa" and elsize >= 0:
        return elsize, False
    if not digits:
        return None
    n = int(digits)
    return (4 * n if kind == "U" else n), False


def _joblib_array(wrapper: Result, buf: io.BytesIO, report: PickleReport, budget: Budget, depth: int) -> None:
    """Follow joblib's NumpyUnpickler: after this BUILD it reads the array from the stream."""
    state = wrapper.state.items if isinstance(wrapper.state, SymDict) else {}
    shape = state.get("shape")
    layout = _dtype_layout(state.get("dtype"))
    if not isinstance(shape, tuple) or layout is None:
        raise _Incomplete("joblib array with a shape or dtype that cannot be resolved statically")
    count = 1
    for dim in shape:
        if type(dim) is not int or not -(1 << 63) <= dim < 1 << 63:
            raise _Incomplete("joblib array with a non-integer shape")
        count = _wrap_int64(count * dim)  # joblib multiplies in int64, overflow included
    itemsize, hasobject = layout
    start = buf.tell()
    if hasobject:
        # Object arrays are a complete pickle of their own, written in place
        # and read back with a plain pickle.load, not joblib's unpickler.
        _analyse_one(buf, report, budget, depth, joblib=False)
        return
    if count < 0:
        raise ValueError("joblib array with a negative element count")
    alignment = state.get("numpy_array_alignment_bytes")
    skip = 0
    if alignment is not None:
        pad = buf.read(1)
        if not pad:
            raise ValueError("joblib array padding is truncated")
        skip = 1 + pad[0]
    skip += count * itemsize
    end = start + skip
    size = buf.seek(0, io.SEEK_END)
    if end > size:
        raise ValueError("joblib array data runs past the end of the stream")
    # A plain pickle.load reads these bytes as opcodes instead of skipping them,
    # so a payload can hide in the padding. Look at them the way it would.
    buf.seek(start)
    first = buf.read(1)
    if start < end and first and first[0] in START_OPCODES:
        buf.seek(start)
        side = PickleReport()
        _speculative(buf, side, budget, depth, joblib=False)
        if side.imports or side.dynamic_imports or side.extension_codes:
            _merge(report, side)
    buf.seek(end)


def _analyse_one(buf: io.BytesIO, report: PickleReport, budget: Budget, depth: int = 0, joblib: bool = True) -> None:
    """Replay one pickle. With ``joblib``, follow NumpyUnpickler's in-stream array reads."""
    stack: list = []
    memo: dict = {}
    for op, arg, _pos in pickletools.genops(buf):
        report.opcodes += 1
        budget.ops -= 1
        if budget.ops < 0:
            raise _Incomplete(f"opcode budget exhausted after {report.opcodes} opcodes")
        name = op.name

        if name == "PROTO":
            if report.protocol is None:
                report.protocol = arg
            continue
        if name == "FRAME":
            continue
        if name in STRING_OPS:
            stack.append(arg.decode("latin-1") if isinstance(arg, bytes) else arg)
            continue
        if name in BYTES_OPS:
            if isinstance(arg, bytes | bytearray):
                _nested(arg, report, budget, depth)
            stack.append(UNKNOWN)
            continue
        if name in INT_OPS:
            stack.append(arg)
            continue
        if name == "NONE":
            stack.append(None)
            continue
        if name in ("NEWTRUE", "NEWFALSE"):
            stack.append(name == "NEWTRUE")
            continue
        if name in GET_OPS:
            stack.append(memo.get(arg, UNKNOWN))
            continue
        if name in PUT_OPS:
            memo[arg] = stack[-1] if stack and stack[-1] is not MARK else UNKNOWN
            continue
        if name == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack and stack[-1] is not MARK else UNKNOWN
            continue
        if name == "MARK":
            stack.append(MARK)
            continue
        if name == "POP":
            if stack:
                stack.pop()  # pops the mark itself when the frame is empty, as the unpickler does
            continue
        if name == "DUP":
            stack.append(stack[-1] if stack and stack[-1] is not MARK else UNKNOWN)
            continue
        if name == "GLOBAL":
            module, _, attr = arg.partition(" ")
            g = Global(module, attr)
            report.imports.append(g)
            stack.append(g)
            continue
        if name == "STACK_GLOBAL":
            attr = _pop(stack)
            module = _pop(stack)
            if type(module) is str and type(attr) is str:
                g = Global(module, attr)
                report.imports.append(g)
                stack.append(g)
            else:
                report.dynamic_imports += 1
                stack.append(Result())
            continue
        if name == "INST":
            module, _, attr = arg.partition(" ")
            g = Global(module, attr)
            report.imports.append(g)
            report.calls.append(g)
            args = _pop_to_mark(stack)
            stack.append(Result(g, tuple(args)))
            continue
        if name == "OBJ":
            items = _pop_to_mark(stack)
            target = items[0] if items else UNKNOWN
            stack.append(_call(report, target, tuple(items[1:])))
            continue
        if name in CALL_OPS:
            if name == "NEWOBJ_EX":
                _pop(stack)  # kwargs
            args = _pop(stack)
            target = _pop(stack)
            stack.append(_call(report, target, args))
            continue
        if name in {"EXT1", "EXT2", "EXT4"}:
            report.extension_codes += 1
            stack.append(Result())
            continue
        if name in ("PERSID", "BINPERSID"):
            if name == "BINPERSID":
                _pop(stack)
            stack.append(Result())  # whatever the loader's persistent_load returns
            continue
        if name in TUPLE_SIZES:
            n = TUPLE_SIZES[name]
            items = [_pop(stack) for _ in range(n)]
            stack.append(tuple(reversed(items)))
            continue
        if name == "TUPLE":
            stack.append(tuple(_pop_to_mark(stack)))
            continue
        if name == "EMPTY_DICT":
            stack.append(SymDict())
            continue
        if name == "DICT":
            items = _pop_to_mark(stack)
            d = SymDict()
            _set_items(d, items)
            stack.append(d)
            continue
        if name in ("SETITEM", "SETITEMS", "APPEND", "APPENDS", "ADDITEMS"):
            if name == "SETITEM":
                value = _pop(stack)
                items = [_pop(stack), value]
            elif name == "APPEND":
                items = [_pop(stack)]
            else:
                items = _pop_to_mark(stack)
            target = stack[-1] if stack else UNKNOWN
            if isinstance(target, Global):
                report.global_mutations.append(target)
            elif isinstance(target, SymDict) and name.startswith("SETITEM"):
                _set_items(target, items)
            continue
        if name == "BUILD":
            state = _pop(stack)
            inst = stack[-1] if stack else UNKNOWN
            if isinstance(inst, Global):
                report.global_mutations.append(inst)
            elif isinstance(inst, Result):
                inst.state = state
                if joblib and inst.callee is not None and inst.callee.qualname in JOBLIB_WRAPPERS:
                    stack[-1] = Result()  # joblib swaps the wrapper for the array it reads
                    _joblib_array(inst, buf, report, budget, depth)
            continue
        if name == "STOP":
            return

        # Generic stack effect for everything else (lists, sets, floats, buffers...).
        before = op.stack_before
        if pickletools.markobject in before:
            _pop_to_mark(stack)
            fixed = [s for s in before if s not in (pickletools.markobject, pickletools.stackslice)]
        else:
            fixed = before
        for _ in fixed:
            _pop(stack)
        stack.extend(UNKNOWN for _ in op.stack_after)
    raise ValueError("pickle ended without STOP")


def _call(report: PickleReport, target, args):
    if isinstance(target, Global):
        report.calls.append(target)
        return Result(target, args)
    if isinstance(target, Result):
        report.indirect_calls += 1
        return Result()
    return UNKNOWN  # not callable in a real load; do not let a modelling gap cascade


def _set_items(d: SymDict, items: list) -> None:
    for i in range(0, len(items) - 1, 2):
        key = items[i]
        if type(key) in (str, int, bool) or key is None:
            d.items[key] = items[i + 1]
