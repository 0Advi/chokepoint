"""Model and serialized-artifact checks.

Formats handled, sniffed by magic bytes rather than trusted by extension:

* raw pickle (``.pkl``, ``.joblib``, legacy ``torch.save``), any protocol and
  with or without a ``PROTO`` header, including gzip/bz2/xz/lzma/zlib
  compressed pickles as joblib writes them
* zip archives (PyTorch ``.pt``/``.pth``/``.bin``/``.ckpt``, ``.npz``,
  ``.keras``) and tar archives (``model.tar.gz``): every member that is a
  pickle, a NumPy array, a compressed stream or another archive is scanned,
  whatever it is called, but PyTorch tensor storage is never read, so a 7 GB
  checkpoint costs a few kilobytes of I/O
* NumPy ``.npy``/``.npz`` with object arrays, which embed a pickle
* safetensors: the header is validated, because a file can be named
  ``.safetensors`` and still be a pickle
* Keras ``.keras`` and ``.h5`` with ``Lambda`` layers, which carry
  marshalled Python bytecode
* Git LFS pointers, which mean the real bytes are not in the diff
* polyglots: a pickle (or array) that is also a valid zip archive

Every decompression is capped while it runs, not after, and the caps are
shared by everything inside one file, so a zip bomb, a nest of archives or a
pickle padded with millions of opcodes cannot make the scanner run long or
run out of memory. Where a cap stops the scan before a loader would stop,
that is reported, because an attacker can put the payload past the cap.
"""

from __future__ import annotations

import ast
import bz2
import io
import json
import lzma
import pickletools
import posixpath
import re
import struct
import tarfile
import zipfile
import zlib

from ..findings import Category, Finding, Severity
from . import pickle_analysis, pickle_policy

MODEL_EXTENSIONS = (
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".joblib",
    ".dill",
    ".sav",
    ".npy",
    ".npz",
    ".safetensors",
    ".keras",
    ".h5",
    ".hdf5",
    ".model",
    ".mar",
    ".pb",
    ".onnx",
    ".gguf",
    ".msgpack",
    ".pdparams",
    ".nemo",
)
MAX_DEPTH = 4  # archives inside compressed streams inside archives...
MAX_ZIP_MEMBERS = 10_000
MAX_MEMBER_BYTES = 256 * 1024 * 1024  # largest single stream we decompress
MAX_DECOMPRESSED = 512 * 1024 * 1024  # all decompressed bytes for one file
MAX_NPY_HEADER = 1024 * 1024
MAX_STREAMS = 10_000  # concatenated gzip/bz2/xz members in one file
HEAD_BYTES = 4096
LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1"
# Bits per element: safetensors also has 4- and 6-bit float formats.
SAFETENSORS_DTYPES = {
    "BOOL": 8,
    "U8": 8,
    "I8": 8,
    "F8_E5M2": 8,
    "F8_E4M3": 8,
    "F8_E8M0": 8,
    "F4": 4,
    "F6_E2M3": 6,
    "F6_E3M2": 6,
    "I16": 16,
    "U16": 16,
    "F16": 16,
    "BF16": 16,
    "I32": 32,
    "U32": 32,
    "F32": 32,
    "C64": 64,
    "I64": 64,
    "U64": 64,
    "F64": 64,
}
COMPRESSED = {"gzip", "bz2", "xz", "lzma", "zlib", "zfile"}
CONTAINERS = {"pickle", "npy", "zip", "tar"} | COMPRESSED
# Raw tensor storage inside a PyTorch zip: never unpickled by torch.load.
_TORCH_STORAGE = re.compile(r"(?:.*/)?(?:data|\.data)/\d+")

SAFE_FORMAT_ADVICE = (
    "Store weights as safetensors, or load with torch.load(..., weights_only=True) and only from sources you trust."
)


class _Context:
    """Limits shared by everything scanned inside one top-level file."""

    def __init__(self):
        self.bytes_left = MAX_DECOMPRESSED
        self.ops = pickle_analysis.Budget()


def is_candidate(path: str, data: bytes) -> bool:
    if path.lower().endswith(MODEL_EXTENSIONS):
        return True
    kind = sniff(data)
    if kind in {"pickle", "npy", "zip", "tar"}:
        return True
    if kind in COMPRESSED:
        # A compressed file is a model only if what it holds is: peek, don't inflate.
        inner, _, _ = _inflate(kind, data, HEAD_BYTES)
        return sniff(inner) in CONTAINERS
    return False


def sniff(data: bytes) -> str:
    head = data[:16]
    if data.startswith(LFS_PREFIX):
        return "lfs"
    # PROTO accepts every protocol up to the current one, 0 and 1 included;
    # those two are rare enough in other binary formats to need a closer look.
    if head[:1] == b"\x80" and len(head) > 1 and (2 <= head[1] <= 5 or (head[1] <= 1 and _parses_as_pickle(data))):
        return "pickle"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"\x93NUMPY"):
        return "npy"
    if head.startswith(b"\x89HDF\r\n\x1a\n"):
        return "hdf5"
    if head.startswith(b"GGUF"):
        return "gguf"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"]\x00\x00"):
        return "lzma"  # joblib's .lzma (LZMA "alone" format)
    if head.startswith(b"\x04\x22\x4d\x18"):
        return "lz4"
    if head[:2] in (b"x\x01", b"x\x5e", b"x\x9c", b"x\xda"):
        return "zlib"
    if head[:2] == b"ZF" and data[20:21] == b"x":
        return "zfile"  # joblib < 0.10: 'ZF', an 18-byte length, then zlib
    if data[257:262] == b"ustar":
        return "tar"
    if len(data) >= 8:
        (n,) = struct.unpack("<Q", data[:8])
        if 2 <= n <= min(len(data) - 8, 100 * 1024 * 1024) and data[8:9] == b"{":
            return "safetensors"
    if _parses_as_pickle(data):
        return "pickle"
    return "unknown"


def _parses_as_pickle(data: bytes) -> bool:
    """Pickles need no magic bytes: try to walk the first few opcodes.

    Text can parse as a few opcodes ("CRITICAL..." is SHORT_BINBYTES, DUP,
    STOP), so a short stream only counts when it imports something; without
    an import a pickle cannot run code. A stream that stays valid for 64
    opcodes counts either way.
    """
    if not data or data[0] not in pickle_analysis.START_OPCODES:
        return False
    ops = 0
    imported = called = False
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data[:65536])):
            ops += 1
            if op.name in ("GLOBAL", "INST"):
                module, _, name = arg.partition(" ")
                imported = imported or pickle_analysis.plausible_import(pickle_analysis.Global(module, name))
            elif op.name in ("STACK_GLOBAL", "EXT1", "EXT2", "EXT4"):
                imported = True
            if op.name in ("REDUCE", "OBJ", "INST", "NEWOBJ", "NEWOBJ_EX"):
                called = True
            if op.name == "STOP":
                return imported
            if ops >= 64:
                return True
    except Exception:
        # A loader runs everything before the error, so a call already counts.
        return imported and called
    return False


def scan(path: str, data: bytes) -> list[Finding]:
    try:
        return _scan(path, data, _Context(), depth=0)
    except Exception as exc:  # a scanner crash must not turn into a silent pass
        return [
            Finding(
                "model.scan-error",
                Category.MODEL,
                Severity.MEDIUM,
                path,
                f"File could not be scanned ({type(exc).__name__}); treat it as unverified",
                remediation=SAFE_FORMAT_ADVICE,
            )
        ]


def _incomplete(path: str, what: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        "model.scan-incomplete",
        Category.MODEL,
        severity,
        path,
        f"{what}; a loader would go on reading, so a payload there was not checked",
        remediation="Re-export the model in a format without code (safetensors), or review it by hand before loading.",
        fingerprint_seed=what,
    )


def _malformed(path: str, what: str) -> Finding:
    return Finding("model.archive-malformed", Category.MODEL, Severity.MEDIUM, path, what, fingerprint_seed=what)


def _scan(path: str, data: bytes, ctx: _Context, depth: int) -> list[Finding]:
    if depth > MAX_DEPTH:
        return [_incomplete(path, f"Archives nested more than {MAX_DEPTH} deep were not opened", Severity.MEDIUM)]
    kind = sniff(data)
    lower = path.lower()
    findings: list[Finding] = []

    if kind == "lfs":
        return [
            Finding(
                "model.lfs-pointer",
                Category.MODEL,
                Severity.LOW,
                path,
                "Git LFS pointer: the model bytes are not in the pull request, so they were not scanned",
                remediation="Run `chokepoint scan` in CI after `git lfs pull` to cover LFS objects.",
            )
        ]

    if lower.endswith(".safetensors") and kind != "safetensors":
        findings.append(
            Finding(
                "model.extension-mismatch",
                Category.MODEL,
                Severity.HIGH,
                path,
                f"File is named .safetensors but its bytes are {kind}, not safetensors",
                remediation="Loaders that sniff content may treat this as a pickle. Regenerate the file with safetensors.",
            )
        )

    if kind == "pickle":
        findings += _pickle_findings(path, data, ctx)
    elif kind in COMPRESSED:
        findings += _scan_compressed(path, kind, data, ctx, depth)
    elif kind == "lz4":
        findings.append(_incomplete(path, "lz4-compressed file: the scanner core cannot decompress lz4", Severity.MEDIUM))
    elif kind == "zip":
        findings += _scan_zip(path, data, ctx, depth)
    elif kind == "tar":
        findings += _scan_tar(path, data, ctx, depth)
    elif kind == "npy":
        findings += _scan_npy(path, data, ctx)
    elif kind == "safetensors":
        findings += _validate_safetensors(path, data)
    elif kind == "hdf5":
        findings += _scan_keras_config(path, data, raw=True)

    if kind in {"pickle", "npy", "safetensors", "hdf5", "unknown"}:
        findings += _polyglot_zip(path, kind, data, ctx, depth)
    return findings


# --- compressed streams ----------------------------------------------------


def _inflate(kind: str, data: bytes, limit: int) -> tuple[bytes, bool, str | None]:
    """Decompress at most ``limit`` bytes. Returns (output, hit_limit, error).

    Output produced before a corrupt or truncated tail is kept: joblib streams
    the decompressed bytes into the unpickler, so whatever precedes the error
    has already run by the time the loader notices it.
    """
    if kind == "zfile":
        kind, data = "zlib", data[20:]
    out = bytearray()
    rest = data
    error = None
    streams = 0
    try:
        while rest and len(out) <= limit:
            streams += 1
            if streams > MAX_STREAMS:
                error = f"more than {MAX_STREAMS} concatenated streams"
                break
            if kind in ("gzip", "zlib"):
                d = zlib.decompressobj(31 if kind == "gzip" else 15)
                out += d.decompress(rest, limit + 1 - len(out))
                while d.unconsumed_tail and len(out) <= limit:
                    out += d.decompress(d.unconsumed_tail, limit + 1 - len(out))
            else:
                if kind == "bz2":
                    d = bz2.BZ2Decompressor()
                else:
                    d = lzma.LZMADecompressor(lzma.FORMAT_XZ if kind == "xz" else lzma.FORMAT_ALONE)
                out += d.decompress(rest, limit + 1 - len(out))
                while not d.eof and not d.needs_input and len(out) <= limit:
                    out += d.decompress(b"", limit + 1 - len(out))
            if len(out) > limit:
                break
            if not d.eof:
                error = "compressed stream ends early"
                break
            rest = d.unused_data
            magic = {"gzip": b"\x1f\x8b", "bz2": b"BZh", "xz": b"\xfd7zXZ\x00"}.get(kind)
            if magic is None or not rest.startswith(magic):
                break  # single-stream format, or trailing bytes the loader ignores
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        error = f"{type(exc).__name__}: {exc}"[:120]
    hit_limit = len(out) > limit
    return bytes(out[:limit]), hit_limit, error


def _scan_compressed(path: str, kind: str, data: bytes, ctx: _Context, depth: int) -> list[Finding]:
    limit = min(MAX_MEMBER_BYTES if depth else MAX_DECOMPRESSED, ctx.bytes_left)
    inner, hit_limit, error = _inflate(kind, data, limit)
    ctx.bytes_left -= len(inner)
    findings: list[Finding] = []
    if error:
        findings.append(_malformed(path, f"{kind} stream is corrupt after {len(inner)} bytes ({error})"))
    if hit_limit:
        # Real models compress a few times at most; padding that compresses a
        # hundredfold is how a payload gets pushed past the limit.
        bomb = sniff(inner) == "pickle" and len(inner) >= 100 * len(data)
        findings.append(
            _incomplete(
                path,
                f"Decompressed {kind} data stopped at the {len(inner) // (1024 * 1024)} MB scan limit"
                + (f" (compression ratio over {len(inner) // max(len(data), 1)}:1)" if bomb else ""),
                Severity.HIGH if bomb else Severity.MEDIUM,
            )
        )
    if inner:
        findings += _scan(path, inner, ctx, depth + 1)
    return findings


# --- pickles ---------------------------------------------------------------


def _pickle_findings(where: str, data: bytes, ctx: _Context) -> list[Finding]:
    report = pickle_analysis.analyse(data, budget=ctx.ops)
    findings: list[Finding] = []

    by_class: dict[str, list[str]] = {"dangerous": [], "unknown": [], "library": []}
    called = {g.qualname for g in report.calls}
    for g in dict.fromkeys(report.imports):
        verdict = pickle_policy.classify(g)
        if verdict in by_class:
            by_class[verdict].append(g.qualname)

    if by_class["dangerous"]:
        names = by_class["dangerous"]
        invoked = [n for n in names if n in called]
        detail = ", ".join(names[:6])
        message = f"Pickle imports code-execution capable callables: {detail}"
        if invoked:
            message += f" (called during load: {', '.join(invoked[:4])})"
        findings.append(
            Finding(
                "model.pickle-dangerous-import",
                Category.MODEL,
                Severity.CRITICAL,
                where,
                message,
                evidence=detail,
                remediation="Do not load this file. Loading a pickle runs these calls with your privileges. "
                + SAFE_FORMAT_ADVICE,
                fingerprint_seed="|".join(sorted(names)),
            )
        )
    if report.dynamic_imports:
        findings.append(
            Finding(
                "model.pickle-dynamic-import",
                Category.MODEL,
                Severity.HIGH,
                where,
                f"{report.dynamic_imports} import(s) whose module or name is computed at load time "
                "and cannot be resolved statically",
                remediation="Legitimate serializers write constant import names. "
                "Treat this file as hostile until proven otherwise.",
            )
        )
    if report.indirect_calls:
        findings.append(
            Finding(
                "model.pickle-indirect-call",
                Category.MODEL,
                Severity.HIGH,
                where,
                f"Pickle calls {report.indirect_calls} value(s) that were themselves produced by a call "
                "during load, the second step of a getattr-style gadget chain",
                remediation="Legitimate serializers only call imported constructors. " + SAFE_FORMAT_ADVICE,
            )
        )
    if report.global_mutations:
        names = list(dict.fromkeys(g.qualname for g in report.global_mutations))
        findings.append(
            Finding(
                "model.pickle-global-mutation",
                Category.MODEL,
                Severity.HIGH,
                where,
                f"Pickle overwrites attributes or items of imported objects: {', '.join(names[:5])}; "
                "later calls through them run whatever was put there",
                evidence=", ".join(names[:10]),
                remediation="Legitimate serializers set state on new instances, never on classes, "
                "functions or modules. " + SAFE_FORMAT_ADVICE,
                fingerprint_seed="|".join(sorted(names)),
            )
        )
    if report.extension_codes:
        findings.append(
            Finding(
                "model.pickle-extension-registry",
                Category.MODEL,
                Severity.HIGH,
                where,
                "Pickle uses copyreg extension codes (EXT1/2/4) to hide which callables it imports",
                remediation=SAFE_FORMAT_ADVICE,
            )
        )
    if report.incomplete:
        findings.append(_incomplete(where, f"Pickle analysis stopped early: {report.incomplete}"))
    if by_class["unknown"]:
        names = by_class["unknown"]
        findings.append(
            Finding(
                "model.pickle-unknown-import",
                Category.MODEL,
                Severity.MEDIUM,
                where,
                f"Pickle imports {len(names)} callable(s) not on the safe list: {', '.join(names[:5])}"
                + (" ..." if len(names) > 5 else ""),
                evidence=", ".join(names[:10]),
                remediation="Check that each import is a class from your own code base. " + SAFE_FORMAT_ADVICE,
                fingerprint_seed="|".join(sorted(names)),
            )
        )
    if report.error and report.opcodes:
        findings.append(
            Finding(
                "model.pickle-malformed",
                Category.MODEL,
                Severity.MEDIUM,
                where,
                f"Pickle stream is malformed after {report.opcodes} opcodes ({report.error}); "
                "a loader would still execute everything before the error",
                remediation=SAFE_FORMAT_ADVICE,
            )
        )
    if not findings:
        libs = by_class["library"]
        found = "only standard tensor and container types found"
        if libs:
            found = f"only standard types and {len(libs)} ML library class(es) found ({', '.join(libs[:3])})"
        findings.append(
            Finding(
                "model.pickle-format",
                Category.MODEL,
                Severity.LOW,
                where,
                f"Pickle-based model file; {found}",
                remediation=SAFE_FORMAT_ADVICE,
            )
        )
    return findings


# --- archives --------------------------------------------------------------


def _unsafe_member_path(name: str) -> bool:
    norm = name.replace("\\", "/")
    return ".." in norm.split("/") or norm.startswith("/") or bool(re.match(r"[A-Za-z]:", norm))


def _traversal(path: str, name: str, what: str = "escapes the extraction directory") -> Finding:
    return Finding(
        "model.archive-path-traversal",
        Category.MODEL,
        Severity.HIGH,
        path,
        f"Archive member '{name[:200]}' {what}",
        remediation="Reject the archive; extracting it can overwrite files outside the target folder.",
        fingerprint_seed=name,
    )


def _wants(name: str, head: bytes) -> bool:
    """Should this archive member be read in full and scanned?"""
    kind = sniff(head)
    if kind in CONTAINERS or kind in {"lfs", "lz4"}:
        return True
    return name.lower().endswith((".pkl", ".pickle", ".joblib", ".dill", ".pt", ".pth", ".ckpt", ".sav"))


def _scan_member(
    path: str, name: str, open_member, ctx: _Context, depth: int, torch_layout: bool, crc: int | None = None
) -> list[Finding]:
    """Read one archive member under the shared limits and scan it as a file of its own."""
    where = f"{path}!{name}"
    if torch_layout and _TORCH_STORAGE.fullmatch(name):
        return []  # raw tensor storage: torch.load copies it, never unpickles it
    with open_member() as fh:
        head = fh.read(HEAD_BYTES)
        if not _wants(name, head):
            return []
        kind = sniff(head)
        if kind == "npy" and len(head) == HEAD_BYTES:
            # Only the header decides; a numeric array's data is never read.
            head += fh.read(MAX_NPY_HEADER + 16 - len(head))
            try:
                header, _ = _npy_header(head)
            except Exception:
                return _scan_npy(where, head, ctx)
            if not _descr_has_object(header.get("descr")):
                return []
        limit = min(MAX_MEMBER_BYTES, ctx.bytes_left)
        body = head
        if len(head) == HEAD_BYTES or kind == "npy":
            body = head + fh.read(max(limit - len(head), 0) + 1)
    findings: list[Finding] = []
    if crc is not None and len(body) <= limit and zlib.crc32(body) != crc:
        findings.append(_malformed(where, "Archive member fails its CRC check; it was scanned as stored"))
    if len(body) > limit:
        body = body[:limit]
        severity = Severity.HIGH if kind in {"pickle", "npy"} else Severity.MEDIUM
        findings.append(_incomplete(where, f"Member is larger than the {limit // (1024 * 1024)} MB left to scan", severity))
    ctx.bytes_left -= len(body)
    return findings + _scan(where, body, ctx, depth + 1)


def _open_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo):
    fh = zf.open(info)
    # zipfile raises on a CRC mismatch only after decompressing the whole
    # member and throws the bytes away; a loader that skips the check would
    # still unpickle them. Read them, and report the mismatch separately.
    fh._expected_crc = None
    return fh


def _scan_zip(path: str, data: bytes, ctx: _Context, depth: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except Exception as exc:
        return [_malformed(path, f"Archive could not be opened: {exc}")]
    if len(infos) > MAX_ZIP_MEMBERS:
        findings.append(
            _incomplete(
                path,
                f"Archive has {len(infos)} members; only the first {MAX_ZIP_MEMBERS} and those "
                "with model-file names were scanned",
                Severity.MEDIUM,
            )
        )
        infos = infos[:MAX_ZIP_MEMBERS] + [i for i in infos[MAX_ZIP_MEMBERS:] if i.filename.lower().endswith(MODEL_EXTENSIONS)]
    names = [i.filename for i in infos]
    torch_layout = any(n.endswith("data.pkl") for n in names)
    is_keras = "config.json" in names and any(n.endswith(".weights.h5") or n == "metadata.json" for n in names)
    for info in infos:
        name = info.filename
        if _unsafe_member_path(name):
            findings.append(_traversal(path, name))
            continue
        if info.is_dir():
            continue
        try:
            if is_keras and name == "config.json":
                with zf.open(info) as fh:
                    config = fh.read(min(MAX_MEMBER_BYTES, ctx.bytes_left))
                ctx.bytes_left -= len(config)
                findings += _scan_keras_config(path, config, raw=False)
                continue
            findings += _scan_member(path, name, lambda info=info: _open_zip_member(zf, info), ctx, depth, torch_layout, info.CRC)
        except Exception as exc:  # CRC error, encryption, unsupported compression...
            findings.append(_malformed(f"{path}!{name}", f"Archive member could not be read: {type(exc).__name__}"))
    return findings


def _scan_tar(path: str, data: bytes, ctx: _Context, depth: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except Exception as exc:
        return [_malformed(path, f"Tar archive could not be opened: {type(exc).__name__}")]
    count = 0
    try:
        while (info := tf.next()) is not None:
            count += 1
            if count > MAX_ZIP_MEMBERS:
                findings.append(_incomplete(path, f"Tar archive has more than {MAX_ZIP_MEMBERS} members", Severity.MEDIUM))
                break
            name = info.name
            if _unsafe_member_path(name):
                findings.append(_traversal(path, name))
                continue
            if info.issym() or info.islnk():
                link = info.linkname.replace("\\", "/")
                base = posixpath.dirname(name) if info.issym() else ""
                target = posixpath.normpath(posixpath.join(base, link))
                if link.startswith("/") or target == ".." or target.startswith("../") or re.match(r"[A-Za-z]:", link):
                    findings.append(_traversal(path, name, f"is a link to '{info.linkname[:200]}' outside the archive"))
                continue
            if info.isfile():
                findings += _scan_member(path, name, lambda info=info: tf.extractfile(info), ctx, depth, False)
    except Exception as exc:
        findings.append(_malformed(path, f"Tar archive is corrupt after {count} members: {type(exc).__name__}"))
    return findings


def _polyglot_zip(path: str, kind: str, data: bytes, ctx: _Context, depth: int) -> list[Finding]:
    """A file that starts as one format and also parses as a zip from its end."""
    if b"PK\x05\x06" not in data[-(65536 + 22) :]:
        return []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            if not zf.infolist():
                return []
    except Exception:
        return []
    return [
        Finding(
            "model.polyglot",
            Category.MODEL,
            Severity.HIGH,
            path,
            f"File is {'both a ' + kind if kind != 'unknown' else 'unrecognised data that is also'} a zip archive; "
            "loaders that find zips from the end of the file (zipfile.is_zipfile, Keras) read the archive instead",
            remediation="Legitimate model files are one format. Regenerate the file from a trusted source.",
        )
    ] + _scan_zip(path, data, ctx, depth)


# --- NumPy -----------------------------------------------------------------


def _descr_has_object(descr) -> bool:
    """numpy's descr_to_dtype, reduced to the one question: does it hold Python objects?"""
    if isinstance(descr, str):
        return descr.lstrip("<>|=").lower().startswith("o")
    if isinstance(descr, tuple) and descr:  # subarray: (base, shape)
        return _descr_has_object(descr[0])
    if isinstance(descr, list):  # structured: [(name, format[, shape]), ...]
        return any(isinstance(f, tuple) and len(f) >= 2 and _descr_has_object(f[1]) for f in descr)
    return False


def _npy_header(data: bytes) -> tuple[dict, int]:
    major = data[6]
    if major == 1:
        (hlen,) = struct.unpack("<H", data[8:10])
        start = 10
    elif major in (2, 3):
        (hlen,) = struct.unpack("<I", data[8:12])
        start = 12
    else:
        raise ValueError(f"unsupported format version {major}")
    if hlen > MAX_NPY_HEADER:
        raise ValueError(f"header of {hlen} bytes is implausibly large")
    if start + hlen > len(data):
        raise ValueError("header is truncated")
    header = ast.literal_eval(data[start : start + hlen].decode("latin-1"))
    if not isinstance(header, dict):
        raise ValueError("header is not a dict")
    return header, start + hlen


def _scan_npy(path: str, data: bytes, ctx: _Context) -> list[Finding]:
    try:
        header, offset = _npy_header(data)
    except Exception as exc:
        return [Finding("model.npy-malformed", Category.MODEL, Severity.MEDIUM, path, f"NumPy header could not be parsed: {exc}")]
    if not _descr_has_object(header.get("descr")):
        return []
    inner = _pickle_findings(path, data[offset:], ctx)
    risky = [f for f in inner if f.severity >= Severity.MEDIUM]
    return risky or [
        Finding(
            "model.npy-object-array",
            Category.MODEL,
            Severity.LOW,
            path,
            "NumPy object array: numpy.load(allow_pickle=True) will unpickle it",
            remediation="Save numeric arrays with a numeric dtype so allow_pickle can stay off.",
        )
    ]


# --- safetensors -----------------------------------------------------------


def _no_duplicates(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        dup = next(k for k in keys if keys.count(k) > 1)
        raise ValueError(f"duplicate key {dup[:80]!r}")
    return dict(pairs)


def _is_int(value) -> bool:
    return type(value) is int  # JSON true/false parse as bool, which is an int subclass


def _validate_safetensors(path: str, data: bytes) -> list[Finding]:
    def bad(reason: str) -> list[Finding]:
        return [
            Finding(
                "model.safetensors-invalid",
                Category.MODEL,
                Severity.HIGH,
                path,
                f"safetensors header does not validate: {reason}",
                remediation="A malformed header can crash or confuse loaders. Regenerate the file from a trusted source.",
            )
        ]

    (n,) = struct.unpack("<Q", data[:8])
    try:
        # Loaders disagree on which of two duplicate keys wins, so a duplicate
        # lets a file show one tensor to a validator and another to the model.
        header = json.loads(data[8 : 8 + n], object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError) as exc:
        return bad(f"header is not valid JSON ({str(exc)[:120]})")
    if not isinstance(header, dict):
        return bad("header is not an object")
    buffer_len = len(data) - 8 - n
    spans = []
    for name, spec in header.items():
        if name == "__metadata__":
            if not isinstance(spec, dict) or not all(isinstance(v, str) for v in spec.values()):
                return bad("__metadata__ must map strings to strings")
            continue
        if not isinstance(spec, dict) or set(spec) != {"dtype", "shape", "data_offsets"}:
            return bad(f"tensor '{name}' has unexpected keys")
        bits = SAFETENSORS_DTYPES.get(spec["dtype"]) if isinstance(spec["dtype"], str) else None
        if bits is None:
            return bad(f"tensor '{name}' has unknown dtype {str(spec['dtype'])[:40]!r}")
        shape, offsets = spec["shape"], spec["data_offsets"]
        if not (isinstance(shape, list) and all(_is_int(d) and d >= 0 for d in shape)):
            return bad(f"tensor '{name}' has an invalid shape")
        if not (isinstance(offsets, list) and len(offsets) == 2 and all(_is_int(o) for o in offsets)):
            return bad(f"tensor '{name}' has invalid offsets")
        begin, end = offsets
        if not 0 <= begin <= end <= buffer_len:
            return bad(f"tensor '{name}' points outside the data buffer")
        count = 1
        for d in shape:
            count *= d
        if (count * bits) % 8 or count * bits // 8 != end - begin:
            return bad(f"tensor '{name}' byte length does not match its shape and dtype")
        spans.append((begin, end, name))
    spans.sort()
    cursor = 0
    for begin, end, name in spans:
        if begin != cursor:
            return bad(f"tensor '{name}' overlaps another tensor or leaves a gap")
        cursor = end
    if cursor != buffer_len:
        return bad(f"{buffer_len - cursor} trailing bytes after the last tensor")
    return []


# --- Keras -----------------------------------------------------------------


def _walk_layers(node):
    if isinstance(node, dict):
        if "class_name" in node:
            yield node
        for value in node.values():
            yield from _walk_layers(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_layers(value)


def _scan_keras_config(path: str, data: bytes, raw: bool) -> list[Finding]:
    if raw:
        # HDF5 stores the model config as a JSON attribute; a byte search is
        # enough to spot a Lambda layer without an HDF5 parser.
        hit = b'"class_name": "Lambda"' in data or b'"class_name":"Lambda"' in data
        lambdas = 1 if hit else 0
    else:
        try:
            config = json.loads(data)
            lambdas = sum(1 for layer in _walk_layers(config) if layer.get("class_name") == "Lambda")
        except (ValueError, RecursionError):
            return []
    if not lambdas:
        return []
    return [
        Finding(
            "model.keras-lambda-layer",
            Category.MODEL,
            Severity.HIGH,
            path,
            f"Keras model contains {lambdas} Lambda layer(s), which store Python bytecode "
            "that runs on load when safe_mode is off",
            remediation="Replace Lambda layers with registered custom layers, and keep keras.models.load_model(safe_mode=True).",
        )
    ]
