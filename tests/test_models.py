import gzip
import io
import os
import pickle
import subprocess
import zlib

import numpy as np
import pytest

from chokepoint.detectors import models, pickle_analysis
from chokepoint.detectors.pickle_analysis import Global
from chokepoint.detectors.pickle_policy import classify
from chokepoint.findings import Severity
from tests import fixtures as fx


def rules(findings):
    return {f.rule_id for f in findings}


@pytest.mark.parametrize("protocol", [0, 1, 2, 3, 4, 5])
def test_os_system_every_protocol(protocol):
    found = models.scan("model.pkl", fx.evil_pickle(protocol))
    crit = [f for f in found if f.rule_id == "model.pickle-dangerous-import"]
    assert crit and crit[0].severity is Severity.CRITICAL
    assert "system" in crit[0].message and "called during load" in crit[0].message


@pytest.mark.parametrize(
    "func,args",
    [
        (eval, ("1+1",)),
        (exec, ("print(1)",)),
        (subprocess.Popen, (["id"],)),
        (getattr, ("abc", "upper")),
        (__import__, ("os",)),
    ],
)
def test_other_execution_gadgets(func, args):
    assert "model.pickle-dangerous-import" in rules(models.scan("m.pkl", fx.evil_pickle(4, func, args)))


def test_memoised_stack_global_is_resolved():
    data = fx.memo_obfuscated_pickle()
    assert b"posix\x94" not in data  # not adjacent: a byte grep for the pair fails
    report = pickle_analysis.analyse(data)
    assert Global("posix", "system") in report.imports
    assert Global("posix", "system") in report.calls


def test_dynamic_import_is_flagged():
    found = models.scan("m.pkl", fx.dynamic_import_pickle())
    assert "model.pickle-dynamic-import" in rules(found)


def test_benign_pickle_is_low_only():
    found = models.scan("m.pkl", fx.benign_pickle())
    assert rules(found) == {"model.pickle-format"}
    assert found[0].severity is Severity.LOW


def test_torch_state_dict_is_clean():
    report = pickle_analysis.analyse(fx.torch_like_state_dict())
    assert report.error is None
    assert {g.qualname for g in report.imports} == {
        "collections.OrderedDict",
        "torch._utils._rebuild_tensor_v2",
        "torch.FloatStorage",
    }
    found = models.scan("model.pt", fx.torch_zip(fx.torch_like_state_dict()))
    assert rules(found) == {"model.pickle-format"}


def test_torch_zip_with_payload():
    found = models.scan("model.pt", fx.torch_zip(fx.evil_pickle(2)))
    crit = [f for f in found if f.severity is Severity.CRITICAL]
    assert crit and crit[0].path == "model.pt!archive/data.pkl"


def test_legacy_torch_multi_pickle():
    found = models.scan("old.pth", fx.legacy_torch(fx.evil_pickle(2)))
    assert "model.pickle-dangerous-import" in rules(found)
    clean = models.scan("old.pth", fx.legacy_torch(fx.torch_like_state_dict()))
    assert rules(clean) == {"model.pickle-format"}


@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress])
def test_compressed_joblib_style(compress):
    found = models.scan("model.joblib", compress(fx.evil_pickle(4)))
    assert "model.pickle-dangerous-import" in rules(found)


def test_unknown_class_is_medium():
    class Custom:
        pass

    Custom.__module__ = "mycompany.models"
    Custom.__qualname__ = "Classifier"
    import sys
    import types

    mod = types.ModuleType("mycompany.models")
    mod.Classifier = Custom
    sys.modules["mycompany"] = types.ModuleType("mycompany")
    sys.modules["mycompany.models"] = mod
    try:
        data = pickle.dumps(Custom(), protocol=4)
    finally:
        del sys.modules["mycompany.models"], sys.modules["mycompany"]
    found = models.scan("clf.pkl", data)
    assert rules(found) == {"model.pickle-unknown-import"}
    assert "mycompany.models.Classifier" in found[0].message


def test_truncated_pickle():
    data = fx.evil_pickle(4)[:-10]
    assert "model.pickle-malformed" in rules(models.scan("m.pkl", data))


def test_npy_object_array_with_payload():
    arr = np.empty(1, dtype=object)
    arr[0] = fx._Reduce(os.system, ("id",))
    buf = io.BytesIO()
    np.save(buf, arr, allow_pickle=True)
    assert "model.pickle-dangerous-import" in rules(models.scan("x.npy", buf.getvalue()))


def test_numeric_npy_is_clean():
    buf = io.BytesIO()
    np.save(buf, np.arange(10, dtype=np.float32))
    assert models.scan("x.npy", buf.getvalue()) == []


def test_safetensors_valid_and_invalid():
    tensors = {"a": ("F32", [2, 3]), "b": ("F16", [4])}
    assert models.scan("m.safetensors", fx.safetensors(tensors)) == []
    assert rules(models.scan("m.safetensors", fx.safetensors(tensors, "offsets"))) == {"model.safetensors-invalid"}
    assert rules(models.scan("m.safetensors", fx.safetensors(tensors, "dtype"))) == {"model.safetensors-invalid"}


def test_pickle_disguised_as_safetensors():
    found = models.scan("model.safetensors", fx.evil_pickle(4))
    assert {"model.extension-mismatch", "model.pickle-dangerous-import"} <= rules(found)


def test_keras_lambda_layer():
    assert rules(models.scan("m.keras", fx.keras_zip(True))) == {"model.keras-lambda-layer"}
    assert models.scan("m.keras", fx.keras_zip(False)) == []


def test_lfs_pointer():
    assert rules(models.scan("big.safetensors", fx.LFS_POINTER)) == {"model.lfs-pointer"}


def test_zip_path_traversal():
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/cron.d/x", "boom")
    assert "model.archive-path-traversal" in rules(models.scan("m.pt", buf.getvalue()))


def test_sniff_by_magic_not_extension():
    assert models.is_candidate("weights.dat", fx.evil_pickle(4))
    assert not models.is_candidate("README.md", b"# hello\n")


@pytest.mark.parametrize(
    "qualname,expected",
    [
        ("posix.system", "dangerous"),
        ("builtins.eval", "dangerous"),
        ("pathlib.Path.write_text", "dangerous"),
        ("operator.methodcaller", "dangerous"),
        ("torch._utils._rebuild_tensor_v2", "safe"),
        ("torch.BFloat16Storage", "safe"),
        ("numpy.core.multiarray._reconstruct", "safe"),
        ("sklearn.linear_model._logistic.LogisticRegression", "library"),
        ("builtins.set", "safe"),
        ("builtins.memoryview", "unknown"),
        ("myapp.Model", "unknown"),
    ],
)
def test_policy(qualname, expected):
    module, _, name = qualname.rpartition(".")
    if qualname == "pathlib.Path.write_text":
        module, name = "pathlib", "Path.write_text"
    assert classify(Global(module, name)) == expected


def test_opcode_budget():
    # A long but valid pickle must not be cut short below the budget.
    data = pickle.dumps(list(range(50_000)), protocol=4)
    assert pickle_analysis.analyse(data).error is None
