# Running Chokepoint as a GitHub App

The scanner runs anywhere Python 3.11+ runs. The App is the same scanner behind
a webhook: GitHub sends a `pull_request` event, Chokepoint fetches the changed
files at the PR head, scans them, and reports back with a check run and one PR
comment that it edits on every push.

## 1. Deploy the webhook server

Any host with a public HTTPS URL works. With Docker:

```bash
docker build -t chokepoint .
docker run -p 8000:8000 \
  -e CHOKEPOINT_APP_ID=123456 \
  -e CHOKEPOINT_WEBHOOK_SECRET="$(cat webhook-secret.txt)" \
  -e CHOKEPOINT_PRIVATE_KEY="$(cat chokepoint.private-key.pem)" \
  chokepoint
```

On Railway or Render, point a new service at the repo (the Dockerfile is picked
up automatically) and set the same three variables. A PEM pasted on one line
with literal `\n` sequences is accepted. `GET /healthz` should return
`{"status": "ok"}`.

| Variable | Required | Meaning |
|---|---|---|
| `CHOKEPOINT_APP_ID` | yes | The numeric App ID (not the client ID). |
| `CHOKEPOINT_PRIVATE_KEY` or `CHOKEPOINT_PRIVATE_KEY_PATH` | yes | The App's private key, as text or as a file path. |
| `CHOKEPOINT_WEBHOOK_SECRET` | yes | The webhook secret, at least 16 characters. The server refuses to start without it. |
| `CHOKEPOINT_MAX_CONCURRENT_SCANS` | no | Scans that run at once (default 4, 1 to 64). Each scan holds at most 400 MB of fetched file data, plus up to 512 MB while unpacking one compressed model file, so allow about 1 GB per concurrent scan or lower this value. |
| `CHOKEPOINT_MAX_QUEUED_PRS` | no | Pull requests that may be scanning or waiting at once (default 200). Beyond that the webhook answers 503 and the delivery can be redelivered from the App's settings. |

Run **one server process** (the default `CMD`). Duplicate-delivery detection and
the per-PR scan queue live in memory, so several uvicorn workers behind one URL
would each scan the same pull request.

For local development, forward webhooks to your laptop with
[smee.io](https://smee.io) and run `uvicorn chokepoint.github.app:app --reload`.

## 2. Register the App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**.

| Field | Value |
|---|---|
| Webhook URL | `https://<your-host>/webhook` |
| Webhook secret | a long random string (`python -c "import secrets; print(secrets.token_hex(32))"`) |
| Repository permissions | Checks: read & write · Contents: read · Pull requests: read & write · Metadata: read (nothing else: no Issues, no Workflows, no Administration) |
| Subscribe to events | Pull request |
| Where can it be installed | Only on this account |

`app.yml` in the repo root holds the same settings as a manifest.

After saving, note the **App ID** and generate a **private key** (a `.pem`
download). Never commit the key: `.gitignore` already excludes `*.pem`.

## 3. Install it and try the demo

1. Install the App on a test repository (Install App → choose the repository).
2. Build the demo branch and push it:

   ```bash
   python demo/make_demo_repo.py /tmp/chokepoint-demo --git
   cd /tmp/chokepoint-demo
   git remote add origin git@github.com:<you>/chokepoint-demo.git
   git push -u origin main feature/add-models
   ```

   The credentials in the demo are freshly generated fakes with valid formats.
   GitHub push protection may still stop the push because they look real; if
   it does, either allow them for this test repository or regenerate the demo
   without `app/settings.py`.
3. Open a pull request from `feature/add-models` into `main`. Within a few
   seconds the **Chokepoint supply-chain scan** check fails and the comment in
   `docs/samples/pr-comment.md` appears.

## Behaviour worth knowing

- Text files are scanned only on the lines the PR adds, so old debt does not
  block unrelated changes. Model files and other binaries are scanned whole.
- Clean PRs get a green check and no comment.
- A repository can add `.chokepoint.toml` (see `.chokepoint.example.toml`) to
  change the failing severity, ignore paths or switch rules off. **It is read
  from the PR's base commit, not its head.** Otherwise a pull request could add
  `ignore_paths = ["*"]` or `fail_on = "critical"` and pass its own check. A PR
  that changes the file gets a note that the new settings apply once it is
  merged. An invalid file (unknown keys, wrong types, unknown severity) is
  ignored and the defaults apply.
- Limits per PR: 300 files, 100 MB per file (the contents API limit), 400 MB in
  total. Once the budget is spent the remaining files are not downloaded at all.
  Anything skipped is listed in the comment.
- Fork PRs work the same way: files are read from the base repository at the
  head commit with the App's own token. Nothing from the PR is ever executed.

## Security model

- **Webhook intake.** The body is capped at 25 MB before it is read (from
  `Content-Length`, then while streaming). The `X-Hub-Signature-256` HMAC is
  checked in constant time over the raw bytes before anything is parsed. Only
  `pull_request` events with the `opened`, `synchronize`, `reopened` and
  `ready_for_review` actions start work. Redelivered events (same
  `X-GitHub-Delivery`) are dropped, unless the first attempt failed, so the
  **Redeliver** button retries a failed scan.
- **Bounded work.** Scans run on a fixed pool. Each pull request is scanned by
  at most one worker at a time; pushes that arrive meanwhile collapse into one
  waiting scan of the newest commit. Before the comment is posted the App reads
  the PR's current head, and a scan of a commit that is no longer the head
  completes its own check run but leaves the comment to the newer scan.
- **Least-privilege tokens.** Each installation token is requested for the
  single repository being scanned and only the four permissions above, even if
  the App registration is later granted more. Tokens are cached until two
  minutes before expiry and dropped early if GitHub answers 401.
- **API client.** Requests never leave `https://api.github.com` (pagination
  links included). File paths and refs are percent-encoded segment by segment.
  Rate limits (`Retry-After`, including HTTP dates, and `x-ratelimit-reset`)
  are honoured up to 30 seconds; longer waits fail the scan instead of holding
  a worker. Server errors and network failures are retried only for idempotent
  requests, so a comment is never posted twice. Responses over 101 MB are
  refused.
- **Its own comment only.** The comment is found by its hidden marker and by
  `performed_via_github_app.id` matching this App, so a comment from another
  bot carrying the marker is never edited or trusted.
- **Untrusted text in Markdown.** File names, archive members, package names and
  URLs come from the PR author. In the comment and check-run summary they are
  escaped: no HTML, links, images, math, `@` mentions or `#123` references, and
  control or bidi characters are shown as `\uXXXX`. Annotations keep the exact
  path so GitHub can place them.
- **Errors and logs.** A failed scan closes the check run as neutral with a
  reference id only; the exception type and stack frames (never the
  exception message, which can quote file contents) go to the server log under
  that id. Tokens, the private key and file contents are never logged.
