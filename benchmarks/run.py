"""Benchmark Chokepoint against simpler approaches on the synthetic corpus.

Run from the repo root:  python -m benchmarks.run  (writes benchmarks/RESULTS.md)
"""

from __future__ import annotations

import io
import os
import pickletools
import platform
import re
import statistics
import sys
import time
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from benchmarks.corpus import dependency_corpus, model_corpus, secret_corpus  # noqa: E402
from chokepoint.detectors import deps, models, secrets  # noqa: E402
from chokepoint.detectors.pickle_policy import DANGEROUS_MODULES, DANGEROUS_QUALNAMES  # noqa: E402
from chokepoint.findings import Severity  # noqa: E402
from tests import fixtures as fx  # noqa: E402

BLOCK = Severity.HIGH


# --- baselines -------------------------------------------------------------

GREP_TERMS = [b"system", b"eval", b"exec", b"subprocess", b"popen", b"__import__", b"Lambda"]


def grep_baseline(_name: str, data: bytes) -> bool:
    """What a quick `grep -E 'system|eval|exec|...'` over the file would do."""
    low = data.lower()
    return any(t.lower() in low for t in GREP_TERMS)


def naive_opcode_baseline(name: str, data: bytes) -> bool:
    """Opcode walk with a denylist but no stack model: STACK_GLOBAL takes the two
    most recent string pushes. Same zip handling as Chokepoint, no decompression."""
    blobs = [data]
    if data[:2] == b"PK":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            blobs = [zf.read(n) for n in zf.namelist() if n.endswith(".pkl")]
        except zipfile.BadZipFile:
            return False
    for blob in blobs:
        strings: list[str] = []
        try:
            for op, arg, _ in pickletools.genops(io.BytesIO(blob)):
                if isinstance(arg, str) and "UNICODE" in op.name:
                    strings.append(arg)
                qual = None
                if op.name == "GLOBAL":
                    qual = arg.replace(" ", ".")
                elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
                    qual = f"{strings[-2]}.{strings[-1]}"
                if qual and (qual in DANGEROUS_QUALNAMES or qual.split(".")[0] in DANGEROUS_MODULES):
                    return True
        except Exception:
            continue
    return False


def chokepoint_model(name: str, data: bytes) -> bool:
    return any(f.severity >= BLOCK for f in models.scan(name, data))


NAIVE_SECRET_RES = [
    re.compile(p)
    for p in (
        r"gh[pousr]_[A-Za-z0-9]{36}",
        r"AKIA[A-Z0-9]{16}",
        r"sk_live_[A-Za-z0-9]{24,}",
        r"xox[abposr]-[A-Za-z0-9-]{10,}",
        r"AIza[0-9A-Za-z_\-]{35}",
        r"sk-[A-Za-z0-9_\-]{20,}",
        r"hf_[A-Za-z]{34}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    )
]


def regex_secret_baseline(line: str) -> bool:
    return any(r.search(line) for r in NAIVE_SECRET_RES)


def entropy_secret_baseline(line: str) -> bool:
    """truffleHog v2 style: any quoted string of 20+ chars with entropy above 4.5 bits/char."""
    for m in re.finditer(r"['\"]([^'\"]{20,})['\"]", line):
        if secrets.shannon_entropy(m.group(1)) > 4.5:
            return True
    return regex_secret_baseline(line)


def chokepoint_secret(line: str) -> bool:
    return any(f.severity >= BLOCK for f in secrets.scan_text("settings.py", line))


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def levenshtein_baseline(eco: str, name: str) -> bool:
    top = deps.popular(eco)
    n = deps.normalize(name, eco)
    return n not in top and any(levenshtein(n, t) <= 2 for t in top)


def chokepoint_dep(eco: str, name: str) -> bool:
    return deps.typosquat_target(name, eco) is not None


# --- scoring ---------------------------------------------------------------


def score(rows, predict):
    tp = fp = fn = tn = 0
    missed, false_alarms = [], []
    for label, args, truth in rows:
        got = predict(*args)
        if got and truth:
            tp += 1
        elif got and not truth:
            fp += 1
            false_alarms.append(label)
        elif truth:
            fn += 1
            missed.append(label)
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "missed": sorted(set(missed)),
        "false_alarms": sorted(set(false_alarms)),
    }


def table(title, results, n_pos, n_neg):
    lines = [
        f"### {title}",
        "",
        f"{n_pos} malicious and {n_neg} benign samples.",
        "",
        "| Approach | Precision | Recall | Missed | False alarms |",
        "|---|---|---|---|---|",
    ]
    for name, r in results.items():
        lines.append(f"| {name} | {r['precision']:.0%} | {r['recall']:.0%} | {r['fn']} | {r['fp']} |")
    lines.append("")
    for name, r in results.items():
        if r["missed"] or r["false_alarms"]:
            detail = []
            if r["missed"]:
                detail.append("misses " + "; ".join(r["missed"]))
            if r["false_alarms"]:
                detail.append("false alarms on " + "; ".join(r["false_alarms"]))
            lines.append(f"- **{name}** {', and '.join(detail)}.")
    lines.append("")
    return "\n".join(lines)


def timed(fn, *args, repeat=5):
    times = []
    for _ in range(repeat):
        start = time.perf_counter()
        fn(*args)
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def throughput() -> str:
    big = io.BytesIO()
    with zipfile.ZipFile(big, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("archive/data.pkl", fx.torch_like_state_dict())
        zf.writestr("archive/data/0", b"\x00" * (256 * 1024 * 1024))
    blob = big.getvalue()
    t_model = timed(models.scan, "model.pt", blob)
    t_grep = timed(grep_baseline, "model.pt", blob, repeat=3)

    source = "\n".join(f'def f{i}(x):\n    value = "{fx.rand(24)}"\n    return x * {i}  # comment' for i in range(60000))
    mb = len(source.encode()) / 1e6
    t_text = timed(secrets.scan_text, "big.py", source, repeat=3)
    return "\n".join(
        [
            "### Speed",
            "",
            "| Input | Chokepoint | Comparison |",
            "|---|---|---|",
            f"| 256 MB torch checkpoint (zip) | {t_model * 1000:.1f} ms | grep over the bytes: {t_grep * 1000:.0f} ms |",
            f"| {mb:.0f} MB of Python source, secret rules | {t_text:.2f} s ({mb / t_text:.1f} MB/s) | |",
            "",
            "Chokepoint parses the pickle and archive members of a checkpoint, never the tensor storage, "
            "so its cost tracks the size of `data.pkl`, not the size of the weights.",
            "",
        ]
    )


def main() -> None:
    mrows = [(label, (name, data), bad) for label, name, data, bad in model_corpus()]
    srows = [(label, (line,), bad) for label, line, bad in secret_corpus()]
    drows = [(name, (eco, name), bad) for eco, name, bad in dependency_corpus()]

    model_results = {
        "Chokepoint": score(mrows, chokepoint_model),
        "Opcode denylist, no stack model": score(mrows, naive_opcode_baseline),
        "Keyword grep": score(mrows, grep_baseline),
    }
    secret_results = {
        "Chokepoint": score(srows, chokepoint_secret),
        "Prefix regexes only": score(srows, regex_secret_baseline),
        "Regexes + entropy > 4.5": score(srows, entropy_secret_baseline),
    }
    dep_results = {"Chokepoint": score(drows, chokepoint_dep), "Levenshtein <= 2": score(drows, levenshtein_baseline)}

    def counts(rows):
        return sum(1 for r in rows if r[2]), sum(1 for r in rows if not r[2])

    out = [
        "# Benchmark results",
        "",
        f"Generated by `python -m benchmarks.run` on Python {platform.python_version()}, {platform.machine()}. "
        "A finding counts as a detection when it is HIGH or CRITICAL, the level that fails the check run.",
        "",
        "The corpus is synthetic (see `benchmarks/corpus.py`): each malicious sample is one known technique and each "
        "benign sample is a normal artefact that trips naive tools. It shows which techniques each approach handles, "
        "not how common they are in the wild.",
        "",
        table("Model files", model_results, *counts(mrows)),
        table("Secrets (one line per sample, severity HIGH+)", secret_results, *counts(srows)),
        table("Typosquatted dependency names", dep_results, *counts(drows)),
        throughput(),
    ]
    text = "\n".join(out)
    path = os.path.join(os.path.dirname(__file__), "RESULTS.md")
    with open(path, "w") as fh:
        fh.write(text)
    print(text)


if __name__ == "__main__":
    main()
