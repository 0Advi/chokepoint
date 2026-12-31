# Chokepoint

**A GitHub App that stops leaked secrets, risky dependencies and booby-trapped AI model files at the pull request, before they reach `main`.**

[![CI](https://github.com/0Advi/chokepoint/actions/workflows/ci.yml/badge.svg)](https://github.com/0Advi/chokepoint/actions/workflows/ci.yml)

ML repositories have a supply-chain problem that ordinary scanners were not built for. A `.pt` or `.pkl` checkpoint is a pickle, and loading a pickle runs code. A model downloaded from a hub, committed by a teammate and loaded in CI can open a shell on the runner, with access to every secret in the job. Chokepoint reads those files the way the Python loader would, without ever loading them, and puts the verdict on the pull request next to the more familiar problems: API keys in source and typosquatted packages.

```
⛔ Chokepoint found 13 blocking issue(s) in this pull request.
🟥 7 critical · 🟧 6 high · 🟨 2 medium · 🟦 1 low

🟥 models/sentiment.pt!archive/data.pkl   Pickle imports code-execution capable callables: posix.system (called during load)
🟥 app/settings.py:4                      GitHub token (checksum verified)   ghp_******** (40 chars)
🟥 requirements.txt:5                     torchtriton@2.0.0 is a known malicious release
🟧 models/tokenizer.safetensors           File is named .safetensors but its bytes are pickle
🟧 web/package.json:4                     'postinstall' script downloads or evaluates code at install time
```

The full comment, check-run annotations and SARIF from the demo pull request are in [`docs/samples/`](docs/samples/).

## What it catches

| Area | Checks |
|---|---|
| **Model files** | Pickle imports that can run code (`os.system`, `eval`, `subprocess`, `runpy`, `getattr` and `operator` gadgets, dotted names that reach `__builtins__`…), including ones hidden with memoised `STACK_GLOBAL`, imports computed at load time, calls on values built during load, `BUILD` on imported globals, and copyreg extension codes. Formats: raw pickle (any protocol header, or none), PyTorch zip and legacy `torch.save`, joblib (raw array bytes skipped exactly as joblib reads them; gzip, bz2, xz, lzma and zlib), NumPy `.npy`/`.npz` object arrays, tar and `model.tar.gz` bundles, nested and compressed archive members, pickle-plus-zip polyglots, safetensors header validation, Keras `Lambda` layers, archive path traversal, Git LFS pointers. Format is sniffed from bytes, so a pickle renamed to `.safetensors` is caught. Decompression and opcode budgets are enforced while reading, and a file that hits one is reported, never silently skipped. |
| **Secrets** | 26 rules: GitHub, GitLab, AWS, Stripe, Slack, Google, OpenAI, Anthropic, Hugging Face, Groq, Replicate, Weights & Biases, Databricks, npm, PyPI, Twilio, SendGrid, Discord, Telegram, private keys (including GCP service-account JSON), JWTs and passwords inside connection strings (`postgres://user:pass@host`), plus an entropy-gated generic rule for code, `.env`, YAML and properties files. GitHub and npm tokens are verified with their built-in CRC32 checksum, and Discord tokens by decoding their user id. Every rule runs in linear time, scans minified lines of any length, and shows only a token's public prefix as evidence. Fingerprints are salted PBKDF2, so they cannot be reversed into short passwords. |
| **Dependencies** | `requirements*.txt` (including pip-compile output with `--hash` and line continuations), `pyproject.toml` (PEP 621 and Poetry), `package.json` (including `npm:` aliases, checked under the real package name) and the lockfiles `package-lock.json`, `npm-shrinkwrap.json`, `poetry.lock` and `uv.lock`, so malicious transitive packages are seen too. Checks: known-malicious releases (including the 2025 npm hijacks of chalk, debug and nx), typosquats (edit distance with adjacent swaps, plus look-alike folding such as `requ3sts` and `rnatplotlib`), install hooks that download and run code, plain-http, `--trusted-host` and unpinned git sources, extra package indexes (the dependency-confusion setup), credentials embedded in index URLs (redacted in the report), and optional OSV.dev lookups for CVEs and `MAL-*` advisories, with paging and no caching of failed lookups. |

## Try it

```bash
pip install .                       # the scanner itself has no dependencies
chokepoint scan path/to/repo        # text report; exit code 1 on HIGH or worse
chokepoint scan . --diff main       # only what this branch adds
chokepoint scan . --format sarif -o results.sarif
chokepoint scan . --osv             # also query OSV.dev for pinned versions
chokepoint scan . --format json -o baseline.json
chokepoint scan . --baseline baseline.json   # fail only on findings that are new
```

See it on planted issues:

```bash
python demo/make_demo_repo.py /tmp/demo --git   # clean main + a branch with 16 planted issues
chokepoint scan /tmp/demo --diff main
```

Three ways to run it in a team:

1. **GitHub App** (this repo's main target): check run with inline annotations and one PR comment that updates on every push. Setup in [`docs/github-app-setup.md`](docs/github-app-setup.md).
2. **GitHub Action**: no hosting needed. Writes SARIF and a job summary.

   ```yaml
   - uses: actions/checkout@v4
     with: { fetch-depth: 0 }        # --diff needs the base commit
   - uses: 0Advi/chokepoint@main
     with: { fail-on: high }
   ```
3. **CLI** in any CI system or a pre-commit hook.

## Architecture

```mermaid
flowchart LR
    GH[GitHub] -- pull_request webhook --> W[Starlette webhook<br/>HMAC check, dedupe,<br/>202 within 10 s]
    W -- background task --> H[PR handler]
    H -- installation token<br/>JWT RS256 --> API[GitHub REST API]
    H -- changed files + added lines --> S[Scanner]
    S --> D1[secrets]
    S --> D2[dependencies] --> OSV[(OSV.dev, optional)]
    S --> D3[model files] --> P[pickle opcode<br/>analyser + policy]
    S --> R[Reporters: check run, PR comment,<br/>SARIF, JSON, text]
    R --> API
```

```
src/chokepoint/
  scanner.py          routes each file to detectors, dedupes, sorts
  detectors/
    pickle_analysis.py  symbolic replay of pickle opcodes (never unpickles)
    pickle_policy.py    safe / library / unknown / dangerous classification
    models.py           container formats: zip, legacy torch, npy, safetensors, keras, compression
    secrets.py          provider rules, checksum validation, entropy rule, redaction
    deps.py             manifest parsers, typosquat and source checks
    osv.py              batched OSV.dev client
  github/
    app.py              webhook server
    auth.py             app JWT and cached installation tokens
    client.py           small REST client with pagination and retries
    handler.py          PR → check run + comment
  report/render.py      text, JSON, SARIF 2.1.0, Markdown, annotations
```

## How the pickle analysis works

A pickle is a program for a small stack machine. Code runs on load when the program imports a callable (`GLOBAL`, `STACK_GLOBAL`, `INST`) and then calls it (`REDUCE`, `OBJ`, `NEWOBJ`). Chokepoint walks the opcodes with `pickletools.genops` and replays them on a symbolic stack and memo table, so it knows what each import actually resolves to.

That matters because protocol 4 and later write imports as `STACK_GLOBAL`, which takes the module and name from the stack, and those strings can be memoised early and fetched back later:

```
  2: SHORT_BINUNICODE 'posix'
  9: BINPUT     0          ← stored in the memo
 12: SHORT_BINUNICODE 'weights'
 22: SHORT_BINUNICODE 'system'
 30: BINPUT     1
 33: BINGET     0          ← fetched back
 35: BINGET     1
 37: STACK_GLOBAL          → posix.system
 43: REDUCE                → called during load
```

A scanner that takes "the last two strings it saw" resolves this to `weights.system` and moves on. Chokepoint resolves it to `posix.system`. When the operands come from a call made at load time, it cannot be resolved statically at all, and Chokepoint reports exactly that as HIGH.

The policy is **allowlist-first**. Tensor rebuild functions, storages, dtypes, `collections.OrderedDict` and NumPy reconstruction are safe. Known code-execution modules and attribute names are CRITICAL. Everything else is MEDIUM, "not on the safe list". A denylist alone misses the gadget nobody has listed yet; an allowlist alone would block every pickled scikit-learn model. Splitting the two keeps the check run red only for real execution primitives while still surfacing the unknown.

For PyTorch archives Chokepoint parses every pickle, array, archive and compressed member, but never the raw tensor storage, so a multi-gigabyte checkpoint costs a few kilobytes of parsing.

## Design decisions and trade-offs

- **Static analysis, never execution.** Loading a sample in a sandbox would catch more exotic payloads, but it needs the right library versions, takes seconds per file and turns the scanner itself into an attack surface. Static replay is deterministic, fast, and safe to run on untrusted input.
- **A stdlib-only scanner core.** The detectors and CLI have no third-party dependencies, so the tool installs anywhere and adds nothing to the supply chain it is guarding. Only the webhook server needs Starlette and PyJWT.
- **Diff-aware by default.** In a PR, text files are scanned only on added lines. Existing debt should not block an unrelated change. Binary files are scanned whole because a diff of a pickle means nothing.
- **A pull request cannot switch off its own scan.** `.chokepoint.toml` is read from the base branch, both by the App and by `--diff`. A PR that adds `ignore_paths = ["*"]` is still scanned under the old rules, and the report notes the config change.
- **Everything posted is escaped.** File names, package names and URLs come from the PR author but appear in a comment from a trusted bot, so they cannot add @-mentions, issue references, links, images, HTML or bidi tricks, or break the table.
- **Bounded work.** One scan per PR at a time, the newest push wins, results from a superseded scan are never posted, and the server answers 503 rather than queueing forever. Installation tokens are scoped to the one repository and the four permissions the App needs.
- **Validate before you alert.** The GitHub token checksum, safetensors header arithmetic (offsets in bounds, sizes matching shape × dtype, no gaps or overlaps) and the placeholder filter all exist to keep precision high. A security bot people learn to ignore is worse than none.
- **One comment, edited in place.** Every push updates the same comment, found by a hidden marker. Clean PRs get a green check and no comment.
- **Answer the webhook first.** GitHub gives up on a delivery after 10 seconds, so the server caps the body size, verifies the HMAC signature, drops redelivered events, replies 202 and scans in the background. Errors in a public check run show a reference id, never the exception text.
- **Fail soft on the network.** OSV is optional and batched; if it is unreachable the scan still completes and says so. Pagination never follows a `next` link off the API host, so a token cannot be sent elsewhere.
- **Honest severities.** CRITICAL means "this will run code or is a live credential". Unpinned versions are LOW. Ranges in `pyproject.toml` are not flagged, because libraries are supposed to declare ranges.

## Benchmarks

`python -m benchmarks.run` builds a labelled corpus at run time and compares Chokepoint with simpler approaches. A detection counts when the finding is HIGH or CRITICAL, the level that fails the check. Full output in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

**Model files** (27 malicious techniques, 15 benign artefacts)

| Approach | Precision | Recall |
|---|---|---|
| **Chokepoint** | **100%** | **100%** |
| Opcode denylist, no stack model | 100% | 63% |
| Keyword grep | 90% | 70% |

The denylist misses memoised `STACK_GLOBAL`, compressed joblib files, object arrays in `.npy`, legacy `torch.save`, tar bundles, pickles in oddly named or compressed archive members, library-prefix gadgets such as `pandas.read_pickle`, and Keras `Lambda` layers. Grep misses `getattr`, `runpy` and `webbrowser` gadgets and raises false alarms on a tokenizer vocabulary that contains the word "system".

**Secrets** (300 real-format credentials, 250 look-alikes)

| Approach | Precision | Recall |
|---|---|---|
| **Chokepoint** | **100%** | **100%** |
| Prefix regexes only | 83% | 83% |
| Regexes + entropy > 4.5 | 77% | 83% |

The regex baseline blocks GitHub tokens with a wrong checksum and the AWS documentation key, and misses GitLab tokens and passwords in database URLs; the entropy baseline also fires on inline base64 images.

**Typosquats** (55 squats, 138 legitimate packages)

| Approach | Precision | Recall |
|---|---|---|
| **Chokepoint** | **100%** | **98%** |
| Levenshtein ≤ 2 | 87% | 100% |

Plain Levenshtein flags real packages such as `jinja`, `tomlkit`, `jotai` and `knex`. Chokepoint's one miss is `axio`: four-letter names are not checked, because doing so would flag real packages such as `shap` and `args`.

**Speed**: a 256 MB PyTorch checkpoint scans in about 0.1 ms once in memory, because the tensor storage is never parsed (grep over the same bytes takes about a second). The secret rules run at about 25 MB/s of source, and every rule is linear time, so hostile input cannot stall a scan.

**Read these numbers with care.** The corpus was written alongside the scanner, one sample per known technique, so it works as a regression suite and a comparison of approaches, not as an independent measure of real-world detection rates. A fair next step is running it over a public model hub sample and an existing malicious-package dataset.

## Expert review

After the first release, five specialist reviewers each took one area (model-file security, secret detection, dependency security, the App server's own security, and core, CI and container hygiene), tried to break it, and fixed what they found with tests. Each evasion was shown to beat the first release before it was fixed. Measured on the expanded benchmark corpus, with the first release and the reviewed version scanning the same samples:

| Area | First release | After review |
|---|---|---|
| Model-file recall | 81% (missed 5 of 27 techniques) | 100% |
| Secret recall | 75% (missed minified keys, GitLab tokens, database URLs) | 100% |
| Typosquat precision / recall | 98% / 96% | 100% / 98% |
| Worst-case secret scan of one hostile 4,000-character line | 94 seconds | under 1 second |

Other fixes from the review that no benchmark shows: a PR could disable its own scan with a config file; `--diff` skipped files with non-ASCII names, so `modèle.pkl` passed with 0 findings; the PR comment could be made to @-mention users or link anywhere; any bot's comment carrying the marker could be edited over; OSV outages were cached as "no vulnerabilities"; index URLs printed their embedded credentials; redaction showed up to a quarter of short secrets; a crafted zip or deeply nested JSON could crash the scanner. Details are in the commit history.

## Testing

424 tests (`pytest -q`, under a second) cover every detector, every pickle protocol, each container format, the policy table, known evasions and resource-exhaustion inputs, the CLI including `--diff` on a real git repository with unusual file names, SARIF shape, Markdown escaping, and the full App flow against an in-memory GitHub API: signature rejection, check-run annotations batched 50 at a time, comment upsert across pushes, config files, pagination, retries, redelivery, and the JWT and installation-token cache.

No secret-shaped string or malicious file is committed. Fixtures are generated when the tests run: tokens with valid structure but never issued, and pickles that are assembled from opcodes or produced with `pickle.dumps` and never loaded. CI also runs Chokepoint over its own source.

## Limits

- Pickle analysis is static. A payload built only from allowed classes, for example through a custom `__setstate__` in a class that is already installed, will show up as MEDIUM "unknown import" at best.
- ONNX external data, GGUF and TensorFlow SavedModel are recognised but not deeply analysed. The `.h5` Lambda check is a byte search rather than an HDF5 parse.
- Secrets split across lines or built at runtime are not found. Text files over 2 MB (32 MB for lockfiles) are scanned up to that size and the cut is reported. Git history is out of scope; the App sees the PR diff.
- The typosquat lists hold about 280 PyPI and 150 npm names, bundled for offline use. `yarn.lock` and `pnpm-lock.yaml` are not parsed yet.
- Files over 100 MB cannot be fetched through the contents API, and LFS objects are reported rather than downloaded.
- The App keeps its delivery dedupe and scan queue in memory, so run one process per deployment.

## Roadmap

- Fetch LFS objects and Hugging Face references (`from_pretrained("org/model")`) and scan them too.
- Evaluate against public malicious-model and malicious-package datasets.

## License

MIT
