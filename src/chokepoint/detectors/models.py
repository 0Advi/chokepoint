"""Model and serialized-artifact checks.

Formats handled, sniffed by magic bytes rather than trusted by extension:

* raw pickle (``.pkl``, ``.joblib``, legacy ``torch.save``), including
  gzip/bz2/lzma/zlib-compressed pickles as joblib writes them
* PyTorch zip archives (``.pt``, ``.pth``, ``.bin``, ``.ckpt``): only the
  ``*.pkl`` members are read, never the tensor storage, so a 7 GB checkpoint
  costs a few kilobytes of I/O
* NumPy ``.npy``/``.npz`` with object arrays, which embed a pickle
* safetensors: the header is validated, because a file can be named
  ``.safetensors`` and still be a pickle
* Keras ``.keras`` and ``.h5`` with ``Lambda`` layers, which carry
  marshalled Python bytecode
* Git LFS pointers, which mean the real bytes are not in the diff
"""

from __future__ import annotations

import ast
import bz2
import gzip
import io
import json
import lzma
import pickletools
import struct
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
)
MAX_ZIP_MEMBERS = 10_000
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_DECOMPRESSED = 512 * 1024 * 1024
LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1"
SAFETENSORS_DTYPES = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E5M2": 1,
    "F8_E4M3": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}

SAFE_FORMAT_ADVICE = (
    "Store weights as safetensors, or load with torch.load(..., weights_only=True) and only from sources you trust."
)


def is_candidate(path: str, data: bytes) -> bool:
    if path.lower().endswith(MODEL_EXTENSIONS):
        return True
    return sniff(data) in {"pickle", "torch-zip", "npy"}


def sniff(data: bytes) -> str:
    head = data[:16]
    if data.startswith(LFS_PREFIX):
        return "lfs"
    if head.startswith(b"\x80") and len(head) > 1 and 2 <= head[1] <= 5:
        return "pickle"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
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
    if head[:2] in (b"x\x01", b"x\x5e", b"x\x9c", b"x\xda"):
        return "zlib"
    if len(data) >= 8:
        (n,) = struct.unpack("<Q", data[:8])
        if 2 <= n <= min(len(data) - 8, 100 * 1024 * 1024) and data[8:9] == b"{":
            return "safetensors"
    if _parses_as_pickle(data):
        return "pickle"
    return "unknown"


# Opcodes a protocol 0/1 pickle (which has no PROTO header) can start with.
_P01_START = set(b"(}])cKJMIFGNSVXUTq.lt\x88\x89")


def _parses_as_pickle(data: bytes) -> bool:
    """Protocol 0/1 pickles have no magic bytes: try to walk the first few opcodes."""
    if not data or data[0] not in _P01_START:
        return False
    ops = 0
    try:
        for op, _arg, _pos in pickletools.genops(io.BytesIO(data[:65536])):
            ops += 1
            if op.name == "STOP":
                return ops >= 2
            if ops >= 64:
                return True
    except Exception:
        return False
    return False


def scan(path: str, data: bytes) -> list[Finding]:
    return _scan(path, data, depth=0)


def _scan(path: str, data: bytes, depth: int) -> list[Finding]:
    if depth > 3:
        return []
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
        findings += _pickle_findings(path, data, container=None)
    elif kind in {"gzip", "bz2", "xz", "zlib"}:
        inner = _decompress(kind, data)
        if inner is not None:
            findings += _scan(path, inner, depth + 1)
    elif kind == "zip":
        findings += _scan_zip(path, data, depth)
    elif kind == "npy":
        findings += _scan_npy(path, data)
    elif kind == "safetensors":
        findings += _validate_safetensors(path, data)
    elif kind == "hdf5":
        findings += _scan_keras_config(path, data, raw=True)
    return findings


def _decompress(kind: str, data: bytes) -> bytes | None:
    try:
        if kind == "gzip":
            stream = gzip.GzipFile(fileobj=io.BytesIO(data))
        elif kind == "bz2":
            stream = bz2.BZ2File(io.BytesIO(data))
        elif kind == "xz":
            stream = lzma.LZMAFile(io.BytesIO(data))
        else:
            obj = zlib.decompressobj()
            out = obj.decompress(data, MAX_DECOMPRESSED)
            return out
        return stream.read(MAX_DECOMPRESSED)
    except Exception:
        return None


def _pickle_findings(path: str, data: bytes, container: str | None) -> list[Finding]:
    where = f"{path}!{container}" if container else path
    report = pickle_analysis.analyse(data)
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
        findings.append(
            Finding(
                "model.pickle-format",
                Category.MODEL,
                Severity.LOW,
                where,
                "Pickle-based model file; only standard tensor and container types found",
                remediation=SAFE_FORMAT_ADVICE,
            )
        )
    return findings


def _scan_zip(path: str, data: bytes, depth: int) -> list[Finding]:
    findings: list[Finding] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        return [Finding("model.archive-malformed", Category.MODEL, Severity.MEDIUM, path, f"Archive could not be opened: {exc}")]
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_MEMBERS:
        return [
            Finding(
                "model.archive-too-large",
                Category.MODEL,
                Severity.MEDIUM,
                path,
                f"Archive has {len(infos)} members; scan skipped",
            )
        ]
    names = [i.filename for i in infos]
    is_keras = any(n == "config.json" for n in names) and any(n.endswith(".weights.h5") or n == "metadata.json" for n in names)
    for info in infos:
        name = info.filename
        if info.file_size > MAX_MEMBER_BYTES:
            continue
        if ".." in name.split("/") or name.startswith("/"):
            findings.append(
                Finding(
                    "model.archive-path-traversal",
                    Category.MODEL,
                    Severity.HIGH,
                    path,
                    f"Archive member '{name}' escapes the extraction directory",
                    remediation="Reject the archive; extracting it can overwrite files outside the target folder.",
                )
            )
            continue
        lowered = name.lower()
        if lowered.endswith((".pkl", ".pickle")):
            member = zf.read(info)
            if sniff(member) == "pickle":
                findings += _pickle_findings(path, member, container=name)
        elif lowered.endswith(".npy"):
            findings += _scan_npy(f"{path}!{name}", zf.read(info))
        elif is_keras and name == "config.json":
            findings += _scan_keras_config(path, zf.read(info), raw=False)
    return findings


def _scan_npy(path: str, data: bytes) -> list[Finding]:
    try:
        major = data[6]
        if major == 1:
            (hlen,) = struct.unpack("<H", data[8:10])
            start = 10
        else:
            (hlen,) = struct.unpack("<I", data[8:12])
            start = 12
        header = ast.literal_eval(data[start : start + hlen].decode("latin-1"))
        descr = header.get("descr")
    except Exception as exc:
        return [Finding("model.npy-malformed", Category.MODEL, Severity.MEDIUM, path, f"NumPy header could not be parsed: {exc}")]
    if "O" in str(descr):
        payload = data[start + hlen :]
        inner = _pickle_findings(path, payload, container="object-array")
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
    return []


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
        header = json.loads(data[8 : 8 + n])
    except ValueError as exc:
        return bad(f"header is not JSON ({exc})")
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
        size = SAFETENSORS_DTYPES.get(spec["dtype"])
        if size is None:
            return bad(f"tensor '{name}' has unknown dtype {spec['dtype']!r}")
        shape, offsets = spec["shape"], spec["data_offsets"]
        if not (isinstance(shape, list) and all(isinstance(d, int) and d >= 0 for d in shape)):
            return bad(f"tensor '{name}' has an invalid shape")
        if not (isinstance(offsets, list) and len(offsets) == 2 and all(isinstance(o, int) for o in offsets)):
            return bad(f"tensor '{name}' has invalid offsets")
        begin, end = offsets
        if not 0 <= begin <= end <= buffer_len:
            return bad(f"tensor '{name}' points outside the data buffer")
        count = 1
        for d in shape:
            count *= d
        if count * size != end - begin:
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
        except ValueError:
            return []
        lambdas = sum(1 for layer in _walk_layers(config) if layer.get("class_name") == "Lambda")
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
