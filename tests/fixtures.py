"""Test fixtures built at runtime.

Nothing secret-shaped or malicious is committed to the repository: tokens are
generated with valid structure on the fly, and hostile pickles are assembled
from opcodes or produced with pickle.dumps and never loaded.
"""

from __future__ import annotations

import io
import json
import os
import pickle
import random
import string
import struct
import zipfile

from chokepoint.detectors.secrets import github_checksum

ALNUM = string.ascii_letters + string.digits
rng = random.Random(1337)  # noqa: S311 - deterministic test data, not crypto


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


# --- secrets ---------------------------------------------------------------


def github_token(prefix: str = "ghp", valid: bool = True) -> str:
    body = rand(30)
    check = github_checksum(body) if valid else "zzzzzz"
    return f"{prefix}_{body}{check}"


def aws_key_id() -> str:
    return "AKIA" + rand(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def aws_secret() -> str:
    return rand(40, ALNUM + "/+")


def stripe_live() -> str:
    return "sk_" + "live_" + rand(32)


def slack_bot() -> str:
    return "xoxb-" + rand(12, string.digits) + "-" + rand(12, string.digits) + "-" + rand(24)


def google_key() -> str:
    return "AIza" + rand(35, ALNUM + "_-")


def openai_key() -> str:
    return "sk-proj-" + rand(24) + "T3Blbk" + "FJ" + rand(24)


def anthropic_key() -> str:
    return "sk-ant-" + "api03-" + rand(95, ALNUM + "_-")


def hf_token() -> str:
    return "hf_" + rand(34, string.ascii_letters)


def pem_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


# --- pickles ---------------------------------------------------------------


class _Reduce:
    """Pickles as an arbitrary call. Never unpickle the result."""

    def __init__(self, func, args):
        self.func, self.args = func, args

    def __reduce__(self):
        return self.func, self.args


def evil_pickle(protocol: int = 4, func=os.system, args=("echo pwned",)) -> bytes:
    return pickle.dumps({"weights": [0.1, 0.2], "payload": _Reduce(func, args)}, protocol=protocol)


def benign_pickle(protocol: int = 4) -> bytes:
    from collections import OrderedDict

    return pickle.dumps(OrderedDict(layer1=[1.0, 2.0], layer2={"bias": 0.5}), protocol=protocol)


def assemble(*parts: bytes | str) -> bytes:
    """Build a pickle from raw opcodes; str parts become SHORT_BINUNICODE pushes."""
    out = bytearray()
    for p in parts:
        if isinstance(p, str):
            raw = p.encode()
            out += pickle.SHORT_BINUNICODE + bytes([len(raw)]) + raw
        else:
            out += p
    return bytes(out)


def memo_obfuscated_pickle() -> bytes:
    """os.system via STACK_GLOBAL whose strings are memoised early and fetched back
    with BINGET, so 'posix' and 'system' never sit next to each other in the bytes."""
    return assemble(
        pickle.PROTO,
        b"\x04",
        "posix",
        pickle.BINPUT,
        b"\x00",
        pickle.POP,
        "weights",
        pickle.POP,
        "system",
        pickle.BINPUT,
        b"\x01",
        pickle.POP,
        pickle.BINGET,
        b"\x00",
        pickle.BINGET,
        b"\x01",
        pickle.STACK_GLOBAL,
        "id",
        pickle.TUPLE1,
        pickle.REDUCE,
        pickle.STOP,
    )


def dynamic_import_pickle() -> bytes:
    """Module name produced by a call at load time: str('posix'). Not resolvable statically."""
    return assemble(
        pickle.PROTO,
        b"\x04",
        pickle.GLOBAL,
        b"builtins\nstr\n",
        "posix",
        pickle.TUPLE1,
        pickle.REDUCE,
        "system",
        pickle.STACK_GLOBAL,
        "id",
        pickle.TUPLE1,
        pickle.REDUCE,
        pickle.STOP,
    )


def torch_like_state_dict() -> bytes:
    """What torch.save(model.state_dict()) writes for one tensor, assembled by hand."""
    G = pickle.GLOBAL
    return assemble(
        pickle.PROTO,
        b"\x02",
        G,
        b"collections\nOrderedDict\n",
        pickle.EMPTY_TUPLE,
        pickle.REDUCE,
        pickle.BINPUT,
        b"\x00",
        pickle.MARK,
        "fc.weight",
        G,
        b"torch._utils\n_rebuild_tensor_v2\n",
        pickle.MARK,
        pickle.MARK,
        "storage",
        G,
        b"torch\nFloatStorage\n",
        "0",
        "cpu",
        pickle.BININT1,
        b"\x04",
        pickle.TUPLE,
        pickle.BINPERSID,
        pickle.BININT1,
        b"\x00",
        pickle.BININT1,
        b"\x02",
        pickle.BININT1,
        b"\x02",
        pickle.TUPLE2,
        pickle.BININT1,
        b"\x02",
        pickle.BININT1,
        b"\x01",
        pickle.TUPLE2,
        pickle.NEWFALSE,
        G,
        b"collections\nOrderedDict\n",
        pickle.EMPTY_TUPLE,
        pickle.REDUCE,
        pickle.TUPLE,
        pickle.REDUCE,
        pickle.SETITEMS,
        pickle.STOP,
    )


def torch_zip(data_pkl: bytes, name: str = "archive") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{name}/data.pkl", data_pkl)
        zf.writestr(f"{name}/version", "3\n")
        zf.writestr(f"{name}/data/0", os.urandom(16))
    return buf.getvalue()


def legacy_torch(payload: bytes) -> bytes:
    """Legacy torch.save: magic number, protocol, sys info, then the object, then raw storage."""
    parts = [
        pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2),
        pickle.dumps(1001, protocol=2),
        pickle.dumps({"little_endian": True}, protocol=2),
        payload,
        os.urandom(64),
    ]
    return b"".join(parts)


# --- other formats ---------------------------------------------------------


def safetensors(tensors: dict[str, tuple[str, list[int]]], corrupt: str | None = None) -> bytes:
    sizes = {"F32": 4, "F16": 2, "I64": 8}
    header, data, offset = {}, bytearray(), 0
    for name, (dtype, shape) in tensors.items():
        n = sizes[dtype]
        for d in shape:
            n *= d
        header[name] = {"dtype": dtype, "shape": shape, "data_offsets": [offset, offset + n]}
        data += b"\x00" * n
        offset += n
    header["__metadata__"] = {"format": "pt"}
    if corrupt == "offsets":
        first = next(iter(tensors))
        header[first]["data_offsets"][1] += 1000
    if corrupt == "dtype":
        header[next(iter(tensors))]["dtype"] = "PICKLE"
    raw = json.dumps(header).encode()
    return struct.pack("<Q", len(raw)) + raw + bytes(data)


def keras_zip(with_lambda: bool) -> bytes:
    layers = [{"class_name": "Dense", "config": {"units": 4}}]
    if with_lambda:
        layers.append(
            {"class_name": "Lambda", "config": {"function": {"class_name": "__lambda__", "config": {"code": "4wEA..."}}}}
        )
    config = {"class_name": "Sequential", "config": {"layers": layers}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("config.json", json.dumps(config))
        zf.writestr("metadata.json", json.dumps({"keras_version": "3.3.0"}))
        zf.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 32)
    return buf.getvalue()


LFS_POINTER = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 1234\n"
