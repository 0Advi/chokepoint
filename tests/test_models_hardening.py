"""Evasion and robustness tests for the model-file scanner.

Every hostile sample here is assembled from opcodes or written with
pickle.dumps on a __reduce__ object. Nothing is ever unpickled or loaded.
"""

import bz2
import gzip
import io
import json
import lzma
import os
import pickle
import struct
import sys
import tarfile
import types
import zipfile
import zlib

import numpy as np
import pytest

from chokepoint.detectors import models, pickle_analysis
from chokepoint.detectors.pickle_analysis import Global
from chokepoint.detectors.pickle_policy import classify
from chokepoint.findings import Severity
from tests import fixtures as fx

A = fx.assemble
P = pickle
CALL_SYSTEM = ("posix", "system", P.STACK_GLOBAL, "id", P.TUPLE1, P.REDUCE)


def rules(findings):
    return {f.rule_id for f in findings}


def blocking(findings):
    return {f.rule_id for f in findings if f.severity >= Severity.HIGH}


def zip_of(members: dict, compression=zipfile.ZIP_STORED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def tar_of(members: dict, links: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return buf.getvalue()


def joblib_like(obj, alignment=16, protocol=4, padding=None, shape=None, raw=None) -> bytes:
    """Write obj the way joblib.dump does: each array becomes a NumpyArrayWrapper in
    the pickle, followed in the stream by a padding byte, padding and its raw bytes
    (or, for object arrays, by a complete pickle of the array)."""
    mod = types.ModuleType("joblib.numpy_pickle")

    class NumpyArrayWrapper:
        pass

    NumpyArrayWrapper.__module__ = "joblib.numpy_pickle"
    NumpyArrayWrapper.__qualname__ = "NumpyArrayWrapper"
    mod.NumpyArrayWrapper = NumpyArrayWrapper
    saved = {k: sys.modules.get(k) for k in ("joblib", "joblib.numpy_pickle")}
    sys.modules["joblib"] = types.ModuleType("joblib")
    sys.modules["joblib.numpy_pickle"] = mod
    out = io.BytesIO()

    class Pickler(pickle._Pickler):
        def save(self, o, save_persistent_id=True):
            if type(o) is not np.ndarray:
                return super().save(o, save_persistent_id)
            w = NumpyArrayWrapper()
            w.subclass, w.shape, w.order, w.dtype = np.ndarray, shape or o.shape, "C", o.dtype
            w.allow_mmap = not o.dtype.hasobject
            w.numpy_array_alignment_bytes = alignment
            super().save(w)
            if self.proto >= 4:
                self.framer.commit_frame(force=True)
            if o.dtype.hasobject:
                pickle.dump(o, out, protocol=2)
                return
            if alignment is not None:
                pad = padding if padding is not None else b"\xff" * (alignment - (out.tell() + 1) % alignment)
                out.write(bytes([len(pad)]) + pad)
            out.write(o.tobytes("C") if raw is None else raw)

    try:
        Pickler(out, protocol=protocol).dump(obj)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return out.getvalue()


# --- sniffing: pickles that announce themselves oddly -----------------------


@pytest.mark.parametrize("header", [b"\x80\x00", b"\x80\x01", b""])
def test_any_proto_header_or_none_is_a_pickle(header):
    # PROTO 0/1 are legal, and no PROTO at all is legal even with protocol 4 opcodes.
    data = header + A(*CALL_SYSTEM, P.STOP)
    assert models.is_candidate("weights.dat", data)
    assert "model.pickle-dangerous-import" in rules(models.scan("m.pkl", data))


def test_torch_zip_and_compressed_pickle_with_any_name_are_candidates():
    assert models.is_candidate("weights.dat", fx.torch_zip(fx.evil_pickle(2)))
    assert models.is_candidate("model.pkl.gz", gzip.compress(fx.evil_pickle(4)))
    assert not models.is_candidate("notes.txt.gz", gzip.compress(b"hello world\n" * 10))


# --- symbolic replay ---------------------------------------------------------


def test_dup_keeps_the_value_it_copies():
    data = A(P.PROTO, b"\x04", "posix", P.DUP, P.POP, "system", P.STACK_GLOBAL, P.STOP)
    report = pickle_analysis.analyse(data)
    assert report.dynamic_imports == 0 and Global("posix", "system") in report.imports


def test_call_of_a_call_result_is_flagged():
    # mylib.resolve is unknown, not dangerous; calling what it returned is the gadget.
    data = A(P.PROTO, b"\x04", "mylib", "resolve", P.STACK_GLOBAL, "os:system", P.TUPLE1, P.REDUCE)
    data += A("id", P.TUPLE1, P.REDUCE, P.STOP)
    found = models.scan("m.pkl", data)
    assert "model.pickle-indirect-call" in blocking(found)


@pytest.mark.parametrize("op", ["build", "setitem"])
def test_mutating_an_imported_global_is_flagged(op):
    head = (P.PROTO, b"\x04", "torch", "_utils", P.STACK_GLOBAL)
    if op == "build":  # BUILD with slot state does setattr() on the module
        body = (P.NONE, P.EMPTY_DICT, "_rebuild_tensor_v2", P.NONE, P.SETITEM, P.TUPLE2, P.BUILD)
    else:
        body = ("key", P.NONE, P.SETITEM)
    found = models.scan("m.pkl", A(*head, *body, P.STOP))
    assert "model.pickle-global-mutation" in blocking(found)


def test_put_after_mark_does_not_forge_a_mark():
    data = A(P.PROTO, b"\x04", P.MARK, P.MEMOIZE, P.POP, P.EMPTY_TUPLE, P.POP, *CALL_SYSTEM, P.STOP)
    assert Global("posix", "system") in pickle_analysis.analyse(data).calls


def test_pickle_nested_in_a_bytes_constant():
    inner = fx.evil_pickle(4)
    data = A(P.PROTO, b"\x04", P.BINBYTES, struct.pack("<I", len(inner)), inner, P.STOP)
    report = pickle_analysis.analyse(data)
    assert report.nested_pickles == 1
    assert "model.pickle-dangerous-import" in rules(models.scan("m.pkl", data))


def test_opcode_padding_cannot_push_the_payload_out_of_view(monkeypatch):
    monkeypatch.setattr(pickle_analysis, "MAX_OPS", 10_000)
    data = A(P.PROTO, b"\x04", b")0" * 20_000, *CALL_SYSTEM, P.STOP)
    found = models.scan("m.pkl", data)
    incomplete = [f for f in found if f.rule_id == "model.scan-incomplete"]
    assert incomplete and incomplete[0].severity is Severity.HIGH


# --- legacy torch.save: several pickles, then raw storage --------------------


def test_payload_in_a_later_protocol_0_pickle():
    data = pickle.dumps(1, protocol=2) + pickle.dumps(2, protocol=2) + fx.evil_pickle(0)
    assert "model.pickle-dangerous-import" in rules(models.scan("old.pth", data))


def test_storage_after_legacy_pickles_is_not_misread():
    # torch writes each storage as an int64 element count, then the data. A
    # count of 128 starts with 0x80, which looks like a PROTO opcode.
    head = fx.legacy_torch(fx.torch_like_state_dict())[:-64]
    data = head + struct.pack("<q", 128) + os.urandom(512)
    assert rules(models.scan("old.pth", data)) == {"model.pickle-format"}


# --- joblib: raw array bytes inside the opcode stream ------------------------


def test_joblib_arrays_are_skipped_like_joblib_does():
    data = joblib_like({"coef": np.arange(1000.0), "ints": np.ones((3, 4), np.int32), "s": np.array(["ab", "c"])})
    assert rules(models.scan("m.joblib", data)) == {"model.pickle-format"}
    assert rules(models.scan("m.joblib", joblib_like({"c": np.arange(9.0)}, alignment=None))) == {"model.pickle-format"}


@pytest.mark.parametrize("protocol", [2, 4])
def test_joblib_payload_after_an_array(protocol):
    obj = {"coef": np.arange(100.0), "when": np.array(["2020-01-01"], "M8[ns]"), "p": fx._Reduce(os.system, ("id",))}
    data = joblib_like(obj, protocol=protocol)
    crit = [f for f in models.scan("m.joblib", data) if f.rule_id == "model.pickle-dangerous-import"]
    assert crit and "called during load" in crit[0].message


def test_joblib_object_array_payload():
    data = joblib_like({"o": np.array([fx._Reduce(os.system, ("id",)), 1], dtype=object)})
    assert "model.pickle-dangerous-import" in rules(models.scan("m.joblib", data))


def test_joblib_padding_read_as_opcodes_by_plain_pickle():
    # joblib skips the padding; pickle.load reads it, starting at the length byte
    # (0x28 is MARK), so the padding can hold a payload for the plain loader.
    pad = A(*CALL_SYSTEM, P.STOP).ljust(0x28, b"\xff")
    data = joblib_like({"coef": np.arange(10.0)}, padding=pad)
    assert "model.pickle-dangerous-import" in rules(models.scan("m.joblib", data))


def test_joblib_shape_overflow_is_mirrored():
    # joblib multiplies the shape in int64: 2**62 * 4 wraps to 0 elements, so it
    # reads no array bytes and goes straight on to the payload.
    obj = {"a": np.zeros(1), "p": fx._Reduce(os.system, ("id",))}
    data = joblib_like(obj, shape=(2**62, 4), raw=b"")
    assert "model.pickle-dangerous-import" in rules(models.scan("m.joblib", data))


@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress, bz2.compress, lzma.compress])
def test_compressed_joblib_with_arrays(compress):
    data = compress(joblib_like({"coef": np.arange(50.0), "p": fx._Reduce(os.system, ("id",))}))
    assert "model.pickle-dangerous-import" in rules(models.scan("m.joblib", data))


# --- policy ------------------------------------------------------------------


@pytest.mark.parametrize(
    "module,name",
    [
        ("numpy.core.multiarray", "__builtins__.get"),  # dunder walk to builtins
        ("collections", "OrderedDict.__init__.__globals__"),
        ("torch", "FloatStorage.__init__"),  # a safe suffix must not cover a walk
        ("sklearn.utils", "os.execvp"),  # module re-exported by a library
        ("transformers", "utils.subprocess.run"),
        ("_operator", "attrgetter"),
        ("_functools", "reduce"),
        ("_io", "FileIO"),
        ("thread", "start_new_thread"),  # Python 2 name, mapped by fix_imports
        ("__builtin__", "reduce"),
        ("pkgutil", "resolve_name"),
        ("pandas", "read_pickle"),
        ("pandas.io.pickle", "read_pickle"),
        ("numpy.lib.format", "read_array"),
        ("numpy", "save"),
        ("numpy.ctypeslib", "load_library"),
        ("torch.utils.cpp_extension", "load_inline"),
        ("torch.hub", "download_url_to_file"),
        ("transformers.dynamic_module_utils", "get_class_from_dynamic_module"),
        ("logging.config", "dictConfig"),
    ],
)
def test_policy_closes_gadget_gaps(module, name):
    assert classify(Global(module, name)) == "dangerous"


@pytest.mark.parametrize(
    "module,name,expected",
    [
        ("__builtin__", "unicode", "safe"),  # fix_imports maps it to builtins.str
        ("copy_reg", "_reconstructor", "safe"),
        ("torch", "BFloat16Storage", "safe"),
        ("joblib.numpy_pickle", "NumpyArrayWrapper", "safe"),
        ("numpy", "trace", "library"),  # 'trace' is also a stdlib module name
        ("sklearn.tree._classes", "DecisionTreeClassifier", "library"),
        ("pandas.core.frame", "DataFrame", "library"),
        ("copyreg", "__newobj__", "unknown"),
        ("myapp.models", "Outer.Inner", "unknown"),
    ],
)
def test_policy_stays_quiet_on_ordinary_names(module, name, expected):
    assert classify(Global(module, name)) == expected


def test_low_finding_names_library_classes():
    data = A(P.PROTO, b"\x04", "sklearn.linear_model._base", "LinearRegression", P.STACK_GLOBAL, P.STOP)
    (only,) = models.scan("m.pkl", data)
    assert only.rule_id == "model.pickle-format" and "LinearRegression" in only.message


# --- archives -----------------------------------------------------------------


def test_zip_member_with_bad_crc_is_still_scanned():
    data = bytearray(fx.torch_zip(fx.evil_pickle(2)))
    i = data.find(b"echo pwned")
    data[i] = ord("E")  # payload intact, checksum now wrong
    found = models.scan("m.pt", bytes(data))
    assert {"model.pickle-dangerous-import", "model.archive-malformed"} <= rules(found)


def test_encrypted_or_garbled_member_does_not_crash():
    data = bytearray(fx.torch_zip(fx.evil_pickle(2)))
    i = data.find(b"PK\x03\x04")
    data[i + 6] |= 1  # general-purpose flag: encrypted
    found = models.scan("m.pt", bytes(data))
    assert "model.scan-error" not in rules(found)


@pytest.mark.parametrize(
    "name,member",
    [
        ("weights/model.bin", fx.torch_zip(fx.evil_pickle(2))),  # archive in an archive
        ("cache/state.pkl.gz", gzip.compress(fx.evil_pickle(4))),
        ("blob", fx.evil_pickle(4)),  # no extension at all
        ("odd/folder/name/data.pkl", fx.evil_pickle(2)),
    ],
)
def test_pickles_anywhere_in_an_archive(name, member):
    found = models.scan("bundle.zip", zip_of({"README": b"hi", name: member}, zipfile.ZIP_DEFLATED))
    crit = [f for f in found if f.rule_id == "model.pickle-dangerous-import"]
    assert crit and crit[0].path.startswith(f"bundle.zip!{name}")


def test_torch_storage_is_never_read():
    data = zip_of(
        {
            "archive/data.pkl": fx.torch_like_state_dict(),
            "archive/data/0": b"\x80\x02" + os.urandom(64),  # tensor bytes that look like PROTO
            "archive/version": b"3\n",
        }
    )
    assert rules(models.scan("m.pt", data)) == {"model.pickle-format"}


def test_oversized_member_is_reported_not_skipped(monkeypatch):
    monkeypatch.setattr(models, "MAX_MEMBER_BYTES", 64 * 1024)
    member = fx.evil_pickle(2) + b"\x00" * (256 * 1024)
    found = models.scan("m.pt", zip_of({"archive/data.pkl": member}, zipfile.ZIP_DEFLATED))
    assert {"model.pickle-dangerous-import", "model.scan-incomplete"} <= blocking(found)


def test_too_many_members_still_scans_the_pickle(monkeypatch):
    monkeypatch.setattr(models, "MAX_ZIP_MEMBERS", 3)
    members = {f"junk/{i}": b"x" for i in range(10)}
    members["archive/data.pkl"] = fx.evil_pickle(2)
    found = models.scan("m.pt", zip_of(members))
    assert "model.pickle-dangerous-import" in rules(found)
    assert "model.scan-incomplete" in rules(found)


def test_total_decompression_budget_is_shared(monkeypatch):
    monkeypatch.setattr(models, "MAX_DECOMPRESSED", 200 * 1024)
    zeros = gzip.compress(b"\x00" * (150 * 1024))
    members = {f"part{i}.pkl.gz": zeros for i in range(5)}
    found = models.scan("m.zip", zip_of(members))
    assert "model.scan-incomplete" in rules(found)


def test_decompression_bomb_padding_before_payload(monkeypatch):
    monkeypatch.setattr(models, "MAX_DECOMPRESSED", 1024 * 1024)
    padded = A(P.PROTO, b"\x04", P.BINBYTES8, struct.pack("<Q", 4 * 1024 * 1024), b"\x00" * (4 * 1024 * 1024), P.POP)
    data = gzip.compress(padded + A(*CALL_SYSTEM, P.STOP))
    found = models.scan("m.joblib", data)
    incomplete = [f for f in found if f.rule_id == "model.scan-incomplete"]
    assert incomplete and incomplete[0].severity is Severity.HIGH


def test_corrupt_gzip_tail_keeps_what_decompressed():
    data = gzip.compress(fx.evil_pickle(4))[:-6]  # drop the CRC and size trailer
    assert {"model.pickle-dangerous-import", "model.archive-malformed"} <= rules(models.scan("m.joblib", data))


@pytest.mark.parametrize(
    "make",
    [
        lambda b: bz2.compress(fx.benign_pickle()) + bz2.compress(b),  # multi-stream bz2
        lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE),  # joblib .lzma
        lambda b: b"ZF" + b"0x%016x" % len(b) + zlib.compress(b),  # joblib < 0.10
    ],
)
def test_other_joblib_compressors(make):
    assert "model.pickle-dangerous-import" in rules(models.scan("m.joblib", make(fx.evil_pickle(4))))


def test_tar_gz_model_bundle():
    data = gzip.compress(tar_of({"code/inference.py": b"print(1)\n", "model.pth": fx.evil_pickle(2)}))
    assert models.is_candidate("model.tar.gz", data)
    crit = [f for f in models.scan("model.tar.gz", data) if f.rule_id == "model.pickle-dangerous-import"]
    assert crit and crit[0].path == "model.tar.gz!model.pth"


def test_tar_links_and_paths():
    bad = tar_of({"../evil.pth": b"x"}, links={"a/link": "../../etc/passwd", "abs": "/etc/shadow"})
    assert len([f for f in models.scan("m.tar", bad) if f.rule_id == "model.archive-path-traversal"]) == 3
    ok = tar_of({"a/b/model.bin": b"x"}, links={"a/b/latest": "../b/model.bin"})
    assert models.scan("m.tar", ok) == []


def test_windows_style_traversal_in_zip():
    found = models.scan("m.pt", zip_of({"..\\..\\startup\\x.bat": b"x", "C:/evil": b"y"}))
    assert len([f for f in found if f.rule_id == "model.archive-path-traversal"]) == 2


def test_pickle_that_is_also_a_zip():
    data = fx.benign_pickle() + fx.keras_zip(True)
    found = models.scan("model.keras", data)
    assert {"model.polyglot", "model.keras-lambda-layer"} <= blocking(found)
    assert "model.polyglot" not in rules(models.scan("m.pkl", fx.benign_pickle()))


# --- NumPy ---------------------------------------------------------------------


def _npy(arr, allow_pickle=False) -> bytes:
    buf = io.BytesIO()
    np.save(buf, arr, allow_pickle=allow_pickle)
    return buf.getvalue()


def test_npy_field_named_like_object_is_not_an_object_array():
    assert models.scan("x.npy", _npy(np.zeros(3, dtype=[("Offset", "f4"), ("Obj", "i2")]))) == []


def test_npy_object_field_in_structured_dtype():
    arr = np.zeros(1, dtype=[("w", "f4"), ("o", "O")])
    arr["o"][0] = fx._Reduce(os.system, ("id",))
    assert "model.pickle-dangerous-import" in rules(models.scan("x.npy", _npy(arr, allow_pickle=True)))


def test_npy_descr_spelled_object():
    payload = fx.evil_pickle(2)
    header = b"{'descr': 'object', 'fortran_order': False, 'shape': (1,), }"
    data = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + payload
    assert "model.pickle-dangerous-import" in rules(models.scan("x.npy", data))


def test_npz_with_object_member_and_numeric_member():
    arr = np.empty(1, dtype=object)
    arr[0] = fx._Reduce(os.system, ("id",))
    data = zip_of({"weights.npy": _npy(np.arange(5000.0)), "meta.npy": _npy(arr, allow_pickle=True)})
    found = models.scan("x.npz", data)
    assert [f.path for f in found if f.rule_id == "model.pickle-dangerous-import"] == ["x.npz!meta.npy"]


# --- safetensors and Keras ------------------------------------------------------


def _st(header: str, buffer: bytes = b"") -> bytes:
    raw = header.encode()
    return struct.pack("<Q", len(raw)) + raw + buffer


def test_safetensors_duplicate_tensor_names():
    spec = '{"dtype":"F32","shape":[1],"data_offsets":[0,4]}'
    found = models.scan("m.safetensors", _st('{"a":' + spec + ',"a":' + spec + "}", b"\x00" * 4))
    assert rules(found) == {"model.safetensors-invalid"} and "duplicate" in found[0].message


def test_safetensors_bool_shape_rejected():
    header = json.dumps({"a": {"dtype": "U8", "shape": [True], "data_offsets": [0, 1]}})
    assert rules(models.scan("m.safetensors", _st(header, b"\x00"))) == {"model.safetensors-invalid"}


def test_safetensors_sub_byte_and_new_dtypes_validate():
    header = {
        "scales": {"dtype": "F8_E8M0", "shape": [4], "data_offsets": [0, 4]},
        "blocks": {"dtype": "F4", "shape": [8], "data_offsets": [4, 8]},
    }
    assert models.scan("m.safetensors", _st(json.dumps(header), b"\x00" * 8)) == []


def test_deeply_nested_json_does_not_crash():
    deep = '{"a":' + "[" * 50_000 + "]" * 50_000 + "}"
    assert rules(models.scan("m.safetensors", _st(deep))) == {"model.safetensors-invalid"}
    keras = zip_of({"config.json": deep.encode(), "metadata.json": b"{}"})
    assert models.scan("m.keras", keras) == []


def test_scan_never_raises(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("bug")

    monkeypatch.setattr(models, "_pickle_findings", boom)
    assert rules(models.scan("m.pkl", fx.evil_pickle(4))) == {"model.scan-error"}


def test_text_that_happens_to_parse_is_not_a_pickle():
    # 'C' is SHORT_BINBYTES, 'R' its length, then DUP and STOP: valid opcodes, no import.
    text = b"CR" + b"ITICAL dep.known-malicious requirements.txt:5 torchtriton is a known bad release .." + b"2.\n"
    assert not models.is_candidate("docs/report.txt", text)


def test_random_storage_bytes_after_legacy_pickles_raise_nothing():
    # 0x29 (EMPTY_TUPLE) starts a pickle; STACK_GLOBAL and EXT bytes in raw
    # tensor data must not read as hidden imports.
    head = fx.legacy_torch(fx.torch_like_state_dict())[:-64]
    data = head + b")\x93\x82\x01" + bytes(range(256)) * 4
    assert rules(models.scan("old.pth", data)) == {"model.pickle-format"}
