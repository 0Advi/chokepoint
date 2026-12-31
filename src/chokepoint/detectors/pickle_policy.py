"""Which pickle imports are safe, dangerous, or unknown.

The policy is allowlist-first. A denylist alone (the approach of most early
scanners) misses gadgets nobody listed yet, such as ``operator.methodcaller``
chained into ``getattr``. So anything that is not known-safe is reported, and
the denylist only decides how loudly.
"""

from __future__ import annotations

from .pickle_analysis import Global

# Modules where every attribute can run code, touch the OS or the network.
DANGEROUS_MODULES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "_posixsubprocess",
    "sys",
    "runpy",
    "socket",
    "shutil",
    "pty",
    "webbrowser",
    "importlib",
    "imp",
    "zipimport",
    "ctypes",
    "marshal",
    "pickle",
    "_pickle",
    "dill",
    "cloudpickle",
    "code",
    "codeop",
    "commands",
    "multiprocessing",
    "pip",
    "setuptools",
    "distutils",
    "platform",
    "http",
    "urllib",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
    "telnetlib",
    "asyncio",
    "timeit",
    "pdb",
    "bdb",
    "cProfile",
    "profile",
    "trace",
    "doctest",
    "signal",
    "threading",
    "_thread",
    "tempfile",
    "linecache",
    "site",
    "sysconfig",
    "pydoc",
}
# Attribute names that run code or touch the filesystem wherever they live.
# Protocol 4 allows dotted names such as ``pathlib.Path.write_text``, so the
# last component is checked on its own as well.
DANGEROUS_ATTRS = {
    "system",
    "popen",
    "spawn",
    "spawnv",
    "execv",
    "execve",
    "execl",
    "exec",
    "eval",
    "check_output",
    "check_call",
    "Popen",
    "getstatusoutput",
    "write_text",
    "write_bytes",
    "unlink",
    "remove",
    "rmtree",
    "rmdir",
    "__import__",
    "urlopen",
    "loads",
    "load",
    "open",
    "fdopen",
    "__reduce__",
    "__reduce_ex__",
    "__getattribute__",
}
# Callables that are dangerous even though their module is otherwise fine.
DANGEROUS_QUALNAMES = {
    "builtins.eval",
    "builtins.exec",
    "builtins.compile",
    "builtins.open",
    "builtins.__import__",
    "builtins.getattr",
    "builtins.setattr",
    "builtins.delattr",
    "builtins.globals",
    "builtins.locals",
    "builtins.vars",
    "builtins.input",
    "builtins.breakpoint",
    "builtins.help",
    "builtins.exit",
    "builtins.quit",
    "__builtin__.eval",
    "__builtin__.execfile",
    "__builtin__.file",
    "__builtin__.open",
    "__builtin__.getattr",
    "__builtin__.__import__",
    "operator.attrgetter",
    "operator.methodcaller",
    "operator.itemgetter",
    "functools.partial",
    "functools.reduce",
    "types.CodeType",
    "types.FunctionType",
    "types.LambdaType",
    "copyreg._reconstructor_with_globals",
    "torch.storage._load_from_bytes",
    "torch.load",
    "torch.jit.load",
    "numpy.load",
    "numpy.testing._private.utils.runstring",
    "joblib.load",
    "torch._C._jit_load",
    "tensorflow.io.read_file",
}

SAFE_QUALNAMES = {
    "collections.OrderedDict",
    "collections.defaultdict",
    "collections.Counter",
    "collections.deque",
    "builtins.set",
    "builtins.frozenset",
    "builtins.slice",
    "builtins.range",
    "builtins.complex",
    "builtins.bytearray",
    "builtins.bytes",
    "builtins.int",
    "builtins.float",
    "builtins.str",
    "builtins.list",
    "builtins.dict",
    "builtins.tuple",
    "builtins.bool",
    "builtins.object",
    "__builtin__.set",
    "__builtin__.object",
    "__builtin__.frozenset",
    "__builtin__.slice",
    "copyreg._reconstructor",
    "copy_reg._reconstructor",
    "_codecs.encode",
    "datetime.datetime",
    "datetime.date",
    "datetime.time",
    "datetime.timedelta",
    "datetime.timezone",
    "decimal.Decimal",
    "fractions.Fraction",
    "numpy.dtype",
    "numpy.ndarray",
    "numpy.core.multiarray._reconstruct",
    "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar",
    "numpy._core.multiarray.scalar",
    "numpy.random._pickle.__randomstate_ctor",
    "torch._utils._rebuild_tensor",
    "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_tensor_v3",
    "torch._utils._rebuild_parameter",
    "torch._utils._rebuild_parameter_with_state",
    "torch._utils._rebuild_qtensor",
    "torch._utils._rebuild_sparse_tensor",
    "torch._utils._rebuild_device_tensor_from_numpy",
    "torch._utils._rebuild_meta_tensor_no_storage",
    "torch._utils._rebuild_wrapper_subclass",
    "torch._tensor._rebuild_from_type_v2",
    "torch.device",
    "torch.Size",
    "torch.dtype",
    "torch.serialization._get_layout",
    "torch._utils._rebuild_nested_tensor",
}
SAFE_PREFIXES = (
    "torch.storage.TypedStorage",
    "torch.storage.UntypedStorage",
)
# torch.FloatStorage, torch.HalfStorage, torch.bfloat16 and other dtypes/storages.
TORCH_SAFE_SUFFIXES = ("Storage",)
TORCH_DTYPES = {
    "float16",
    "float32",
    "float64",
    "bfloat16",
    "half",
    "float",
    "double",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint8",
    "bool",
    "complex64",
    "complex128",
    "long",
    "int",
    "float8_e4m3fn",
    "float8_e5m2",
    "qint8",
    "quint8",
    "qint32",
    "contiguous_format",
    "channels_last",
    "preserve_format",
    "strided",
    "sparse_coo",
}
# Classes from ML libraries. Loading them needs the library and trust in the
# file, but importing them is not itself an exploit primitive.
KNOWN_ML_PREFIXES = (
    "sklearn.",
    "xgboost.",
    "lightgbm.",
    "catboost.",
    "scipy.sparse.",
    "pandas.",
    "numpy.",
    "torch.nn.modules.",
    "transformers.",
    "tokenizers.",
)


def classify(g: Global) -> str:
    """Return 'dangerous', 'safe', 'library' or 'unknown'."""
    q = g.qualname
    top = g.module.split(".", 1)[0]
    if q in DANGEROUS_QUALNAMES:
        return "dangerous"
    if q in SAFE_QUALNAMES or g.module.startswith(SAFE_PREFIXES):
        return "safe"
    if g.module == "torch" and (g.name.endswith(TORCH_SAFE_SUFFIXES) or g.name in TORCH_DTYPES):
        return "safe"
    if top in DANGEROUS_MODULES or g.name.rsplit(".", 1)[-1] in DANGEROUS_ATTRS:
        return "dangerous"
    if g.module in {"builtins", "__builtin__"}:
        return "unknown"
    if q.startswith(KNOWN_ML_PREFIXES):
        return "library"
    return "unknown"
