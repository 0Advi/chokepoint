<!-- chokepoint-report -->
⛔ **Chokepoint found 13 blocking issue(s) in this pull request.**

🟥 7 critical · 🟧 6 high · 🟨 2 medium · 🟦 1 low

### Secrets

| | Where | Finding |
|---|---|---|
| 🟥 | `app/llm.py:1` | OpenAI API key <br><sub>`sk-proj-******** (64 chars)`</sub> |
| 🟥 | `app/settings.py:4` | GitHub token (checksum verified) <br><sub>`ghp_******** (40 chars)`</sub> |
| 🟥 | `app/settings.py:6` | AWS secret access key <br><sub>`******** (40 chars)`</sub> |
| 🟧 | `app/settings.py:5` | AWS access key ID <br><sub>`AKIA******** (20 chars)`</sub> |

### Model files

| | Where | Finding |
|---|---|---|
| 🟥 | `models/legacy_classifier.pkl` | Pickle imports code-execution capable callables: posix.system (called during load: posix.system) |
| 🟥 | `models/sentiment.pt!archive/data.pkl` | Pickle imports code-execution capable callables: posix.system (called during load: posix.system) |
| 🟥 | `models/tokenizer.safetensors` | Pickle imports code-execution capable callables: posix.system (called during load: posix.system) |
| 🟧 | `models/augment.keras` | Keras model contains 1 Lambda layer(s), which store Python bytecode that runs on load when safe\_mode is off |
| 🟧 | `models/tokenizer.safetensors` | File is named .safetensors but its bytes are pickle, not safetensors |

### Dependencies

| | Where | Finding |
|---|---|---|
| 🟥 | `requirements.txt:5` | torchtriton@​2.0.0 is a known malicious or compromised release: dependency-confusion package served to PyTorch nightly installs (Dec 2022) |
| 🟧 | `requirements.txt:4` | 'reqeusts' looks like a typosquat of the popular package 'requests' |
| 🟧 | `web/package.json:4` | 'postinstall' script downloads or evaluates code at install time |
| 🟧 | `web/package.json:9` | 'lodahs' looks like a typosquat of the popular package 'lodash' |
| 🟨 | `requirements.txt:3` | Extra package index configured (pip); the installer can take a same-named public package over the private one, which is how dependency-confusion attacks land |
| 🟨 | `requirements.txt:7` | tokenizer-utils comes from a git ref that is not a commit hash, so its contents can change under you |
| 🟦 | `requirements.txt:6` | transformers is not pinned to an exact version (&gt;=4) |

<details><summary>How to fix</summary>

- `dep.known-malicious`: Remove it, rotate any credentials on machines that installed it, and check for persistence.
- `model.pickle-dangerous-import`: Do not load this file. Loading a pickle runs these calls with your privileges. Store weights as safetensors, or load with torch.load(..., weights\_only=True) and only from sources you trust.
- `secret.openai-api-key`, `secret.github-token`, `secret.aws-secret-access-key`, `secret.aws-access-key-id`: Revoke this credential at the provider now, then remove it from git history; deleting the line is not enough.
- `dep.typosquat`: Fix the name if it is a typo. Otherwise confirm the publisher before installing.
- `dep.install-script`: Install hooks run on every developer laptop and CI runner. Move this into an explicit build step.
- `model.keras-lambda-layer`: Replace Lambda layers with registered custom layers, and keep keras.models.load\_model(safe\_mode=True).
- `model.extension-mismatch`: Loaders that sniff content may treat this as a pickle. Regenerate the file with safetensors.
- `dep.extra-index`: Use a single index that proxies PyPI, pin hashes with --require-hashes, or (uv) keep the default first-index strategy.
- `dep.unpinned-vcs`: Pin to a full 40-character commit SHA.

</details>

<sub>Chokepoint 0.1.0 · scanned `c0ffeec` · 8 file(s) in 15 ms · suppress a line with `chokepoint:ignore`</sub>
