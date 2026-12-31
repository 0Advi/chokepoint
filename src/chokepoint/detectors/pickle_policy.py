"""Which pickle imports are safe, dangerous, or unknown.

The policy is allowlist-first. A denylist alone (the approach of most early
scanners) misses gadgets nobody listed yet, such as ``operator.methodcaller``
chained into ``getattr``. So anything that is not known-safe is reported, and
the denylist only decides how loudly.
"""

from __future__ import annotations

from .pickle_analysis import Global

try:  # the table the unpickler itself uses to map Python 2 names (fix_imports)
    from _compat_pickle import IMPORT_MAPPING, NAME_MAPPING
except ImportError:  # pragma: no cover - present in every CPython 3
    IMPORT_MAPPING, NAME_MAPPING = {}, {}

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
    # resolve a dotted string to any callable, or reach the interpreter's internals
    "pkgutil",
    "_imp",
    "gc",
    "_ctypes",
    "cffi",
    "_sitebuiltins",
    "_osx_support",
    "_aix_support",
    "ensurepip",
    "venv",
    # Windows process and registry access
    "_winapi",
    "msvcrt",
    "winreg",
    "_winreg",
    # network clients and servers
    "socketserver",
    "xmlrpc",
    "imaplib",
    "poplib",
    "nntplib",
    "urllib3",
    "aiohttp",
    "paramiko",
    "pexpect",
    "psutil",
}
# Submodules of otherwise-ordinary packages that compile, fetch or load code.
DANGEROUS_MODULE_PREFIXES = (
    "logging.config",  # dictConfig instantiates any class named in its input
    "numpy.ctypeslib",
    "numpy.distutils",
    "numpy.f2py",
    "numpy.testing",
    "pandas.io.pickle",
    "torch.hub",
    "torch.package",
    "torch.utils.cpp_extension",
    "transformers.dynamic_module_utils",
)
# Module names that legitimate pickles never walk through. A protocol 4 name
# such as ``utils.os.system`` reaches ``os`` through any package that imported
# it, so these are checked in every component of the dotted name.
REEXPORT_NAMES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "_posixsubprocess",
    "sys",
    "builtins",
    "__builtin__",
    "importlib",
    "ctypes",
    "_ctypes",
    "pickle",
    "_pickle",
    "cPickle",
    "marshal",
    "runpy",
    "shutil",
    "socket",
    "pty",
    "webbrowser",
    "dill",
    "cloudpickle",
    "pdb",
    "pkgutil",
}
# Dunder names reached through attribute walking, like
# ``multiarray.__builtins__.get`` or ``f.__globals__``, are the classic sandbox
# escape. Only copyreg's two object constructors are dunders on purpose.
ALLOWED_DUNDERS = {"__newobj__", "__newobj_ex__"}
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
    "getattr",
    "setattr",
    "delattr",
    "execvp",
    "execvpe",
    "execlp",
    "execle",
    "execlpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
    "startfile",
    "getoutput",
    "run_path",
    "run_module",
    "run_code",
    # load another pickle, a shared library or compiled code
    "read_pickle",
    "read_array",
    "load_library",
    "load_inline",
    "get_class_from_dynamic_module",
    "get_class_in_module",
    # write files or fetch from the network
    "save",
    "savetxt",
    "savez",
    "savez_compressed",
    "tofile",
    "to_pickle",
    "dump",
    "urlretrieve",
    "download_url_to_file",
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
    "operator.call",
    "types.MethodType",
    "io.FileIO",  # opening for write truncates any file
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
    "torch.storage.TypedStorage",
    "torch.storage.UntypedStorage",
    # joblib's placeholder for an array whose bytes follow in the stream
    "joblib.numpy_pickle.NumpyArrayWrapper",
    "sklearn.externals.joblib.numpy_pickle.NumpyArrayWrapper",
}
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


RANK = {"safe": 0, "library": 1, "unknown": 2, "dangerous": 3}


def _is_dunder(part: str) -> bool:
    return len(part) > 4 and part.startswith("__") and part.endswith("__")


def _classify_one(module: str, name: str) -> str:
    q = f"{module}.{name}"
    parts = name.split(".")
    top = module.split(".", 1)[0]
    if q in DANGEROUS_QUALNAMES:
        return "dangerous"
    if any(_is_dunder(p) and p not in ALLOWED_DUNDERS for p in parts):
        return "dangerous"
    if any(p in REEXPORT_NAMES for p in parts):
        return "dangerous"
    if any(q == p or q.startswith(p + ".") for p in DANGEROUS_MODULE_PREFIXES):
        return "dangerous"
    if q in SAFE_QUALNAMES:
        return "safe"
    if module == "torch" and len(parts) == 1 and (name.endswith(TORCH_SAFE_SUFFIXES) or name in TORCH_DTYPES):
        return "safe"
    if top in DANGEROUS_MODULES or parts[-1] in DANGEROUS_ATTRS:
        return "dangerous"
    if module in {"builtins", "__builtin__"}:
        return "unknown"
    if q.startswith(KNOWN_ML_PREFIXES):
        return "library"
    return "unknown"


def _variants(g: Global) -> list[tuple[str, str]]:
    """The names a loader may really import: as written, and as fix_imports maps them."""
    out = [(g.module, g.name)]
    if (g.module, g.name) in NAME_MAPPING:
        out.append(NAME_MAPPING[(g.module, g.name)])
    elif g.module in IMPORT_MAPPING:
        out.append((IMPORT_MAPPING[g.module], g.name))
    # C accelerator modules export the same callables as their Python faces.
    for alias, real in (("_operator", "operator"), ("_functools", "functools"), ("_io", "io"), ("_collections", "collections")):
        if g.module == alias:
            out.append((real, g.name))
    return out


def classify(g: Global) -> str:
    """Return 'dangerous', 'safe', 'library' or 'unknown'.

    A name is dangerous when any spelling a loader could resolve is; otherwise
    it gets the most specific verdict among those spellings, so the Python 2
    ``__builtin__.unicode`` is as safe as ``builtins.str``.
    """
    verdicts = [_classify_one(m, n) for m, n in _variants(g)]
    if "dangerous" in verdicts:
        return "dangerous"
    return min(verdicts, key=RANK.__getitem__)
