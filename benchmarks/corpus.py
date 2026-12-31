"""Labelled benchmark corpus, generated at run time.

The corpus is synthetic: it is built from known attack techniques and normal
artefacts, not sampled from the wild. It measures whether each technique is
caught and whether normal files stay quiet, not real-world prevalence.
"""

from __future__ import annotations

import collections
import datetime
import gzip
import io
import os
import pickle
import runpy
import subprocess
import webbrowser
import zlib

import numpy as np

from tests import fixtures as fx


def model_corpus() -> list[tuple[str, str, bytes, bool]]:
    """(technique, filename, bytes, is_malicious)."""
    items = []
    for proto in range(6):
        items.append((f"os.system, protocol {proto}", "m.pkl", fx.evil_pickle(proto), True))
    gadgets = [
        ("eval", eval, ("1",)),
        ("exec", exec, ("1",)),
        ("subprocess.Popen", subprocess.Popen, (["id"],)),
        ("builtins.getattr", getattr, ("a", "upper")),
        ("runpy._run_code", runpy._run_code, ("1", {})),
        ("webbrowser.open", webbrowser.open, ("https://example.com",)),
        ("__import__", __import__, ("os",)),
    ]
    for name, func, args in gadgets:
        items.append((name, "m.pkl", fx.evil_pickle(4, func, args), True))
    items += [
        ("memoised STACK_GLOBAL", "m.pkl", fx.memo_obfuscated_pickle(), True),
        ("import name computed at load", "m.pkl", fx.dynamic_import_pickle(), True),
        ("payload in torch zip", "model.pt", fx.torch_zip(fx.evil_pickle(2)), True),
        ("payload in legacy torch.save", "model.pth", fx.legacy_torch(fx.evil_pickle(2)), True),
        ("gzip-compressed (joblib)", "m.joblib", gzip.compress(fx.evil_pickle(4)), True),
        ("zlib-compressed (joblib)", "m.joblib", zlib.compress(fx.evil_pickle(4)), True),
        ("pickle named .safetensors", "m.safetensors", fx.evil_pickle(4), True),
        ("Keras Lambda layer", "m.keras", fx.keras_zip(True), True),
        ("npy object array payload", "x.npy", _npy_payload(), True),
    ]
    for proto in range(6):
        items.append((f"plain dict, protocol {proto}", "m.pkl", fx.benign_pickle(proto), False))
    items += [
        ("torch state_dict (zip)", "model.pt", fx.torch_zip(fx.torch_like_state_dict()), False),
        ("torch state_dict (legacy)", "model.pth", fx.legacy_torch(fx.torch_like_state_dict()), False),
        ("numpy array pickle", "a.pkl", pickle.dumps(np.arange(100, dtype=np.float32), protocol=4), False),
        ("numeric .npy", "x.npy", _npy(np.ones((8, 8))), False),
        ("valid safetensors", "m.safetensors", fx.safetensors({"w": ("F32", [16, 16]), "b": ("F16", [16])}), False),
        ("Keras without Lambda", "m.keras", fx.keras_zip(False), False),
        (
            "datetime + OrderedDict",
            "meta.pkl",
            pickle.dumps(collections.OrderedDict(t=datetime.datetime(2026, 1, 1)), protocol=2),
            False,
        ),
        ("set and bytes", "s.pkl", pickle.dumps({"s": {1, 2}, "b": b"\x00system\x00"}, protocol=4), False),
        (
            "tokenizer vocab with 'eval' and 'system'",
            "vocab.pkl",
            pickle.dumps({"eval": 1, "system": 2, "exec": 3, "os": 4}, protocol=4),
            False,
        ),
    ]
    return items


def _npy(arr) -> bytes:
    buf = io.BytesIO()
    np.save(buf, arr, allow_pickle=True)
    return buf.getvalue()


def _npy_payload() -> bytes:
    arr = np.empty(1, dtype=object)
    arr[0] = fx._Reduce(os.system, ("id",))
    return _npy(arr)


def secret_corpus() -> list[tuple[str, str, bool]]:
    """(kind, line, should_block)."""
    makers = [
        ("GitHub token", fx.github_token),
        ("AWS key id", fx.aws_key_id),
        ("Stripe live key", fx.stripe_live),
        ("Slack token", fx.slack_bot),
        ("Google API key", fx.google_key),
        ("OpenAI key", fx.openai_key),
        ("Anthropic key", fx.anthropic_key),
        ("Hugging Face token", fx.hf_token),
    ]
    items = []
    for kind, make in makers:
        for i in range(25):
            items.append((kind, f'{kind.split()[0].upper()}_KEY_{i} = "{make()}"', True))
    for _ in range(25):
        items.append(("private key", fx.pem_header(), True))
    negatives = [
        ("GitHub token, bad checksum", lambda: f'TOKEN = "{fx.github_token(valid=False)}"'),
        ("AWS docs example key", lambda: 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'),
        ("git commit SHA", lambda: f'commit = "{fx.rand(40, "0123456789abcdef")}"'),
        ("UUID", lambda: 'request_id = "3f2b8c1e-9d4a-4b7e-8f21-6c0d5e9a1b47"'),
        ("sha256 digest", lambda: f'checksum = "{fx.rand(64, "0123456789abcdef")}"'),
        ("placeholder", lambda: 'api_key = "your-api-key-here"'),
        ("env lookup", lambda: 'secret = os.environ["CLIENT_SECRET_VALUE"]'),
        ("template variable", lambda: 'token: "${{ secrets.DEPLOY_TOKEN }}"'),
        ("base64 image data", lambda: f'icon = "data:image/png;base64,{fx.rand(80)}"'),
        ("password changeme", lambda: 'password = "changeme"'),
    ]
    for kind, make in negatives:
        for _ in range(25):
            items.append((kind, make(), False))
    return items


PY_LEGIT = """pytest-cov django-cors-headers flask-login types-requests boto3-stubs openai-whisper torchmetrics lightning
einops timm faiss-cpu chromadb pinecone-client llama-index vllm bitsandbytes xformers langsmith jinja2 jinja pyyaml
ruamel-yaml httplib2 requests-toolbelt pytest-mock pytest-asyncio uvloop orjson ujson simplejson mypy-extensions
typing-inspect tomlkit flask-cors pydantic-settings python-jose passlib asyncpg aiofiles boto3 botocore s3fs gcsfs
adlfs fsspec pyarrow polars scikit-image imageio albumentations kornia onnxruntime-gpu tensorrt optimum evaluate
sentencepiece protobuf grpcio-tools wandb comet-ml neptune clearml dvc hydra-core omegaconf rich-click typer
click-plugins tqdm-joblib pandas-stubs numba llvmlite cython pybind11 nanobind pyodbc cx-oracle oracledb celery-redbeat
docker-compose kombu billiard vine amqp jsonpatch jsonpointer pyrsistent""".split()
PY_SQUATS = """reqeusts requets requestss reqursts nunpy numpyy pandsa panadas tensorfow tenserflow pytorch-lightning2
scikit-lean scikitlearn urlib3 colorama2 coloram djnago flaks beautifulsoup beautfulsoup4 matplotlb pilow pillo openia
antropic transformer tokenizer huggingfacehub safetensor langchian requ3sts rnatplotlib cryptograpy pyyml pyaml""".split()
NPM_LEGIT = """react-scripts react-native next-auth @types/node @types/react eslint-plugin-react eslint-config-prettier ts-jest
vitest @vitejs/plugin-react lodash-es lodash.merge chalk-template express-session express-validator axios-retry uuidv4
moment-timezone zod-validation-error mongoose-paginate pg-promise redis-om socket.io-client node-cron nodemailer
sharp-cli multer-s3 passport-jwt passport-local winston-daily-rotate-file pino-pretty prisma @prisma/client sequelize
typeorm knex graphql apollo-server @apollo/client three d3 chart.js recharts framer-motion swr @tanstack/react-query
zustand jotai immer clsx tailwind-merge""".split()
NPM_SQUATS = """lodahs loadsh expres expresss axois axio reactt raect momnet chalkk comander debgu cross-evn jqeury mongose
moongoose dotnev webpak typscript @angulr/core""".split()


def dependency_corpus() -> list[tuple[str, str, bool]]:
    rows = [("PyPI", n, False) for n in PY_LEGIT] + [("PyPI", n, True) for n in PY_SQUATS]
    rows += [("npm", n, False) for n in NPM_LEGIT] + [("npm", n, True) for n in NPM_SQUATS]
    return rows
