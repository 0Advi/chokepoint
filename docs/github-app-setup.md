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
up automatically) and set the same three variables. `GET /healthz` should
return `{"status": "ok"}`.

For local development, forward webhooks to your laptop with
[smee.io](https://smee.io) and run `uvicorn chokepoint.github.app:app --reload`.

## 2. Register the App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**.

| Field | Value |
|---|---|
| Webhook URL | `https://<your-host>/webhook` |
| Webhook secret | a long random string (`python -c "import secrets; print(secrets.token_hex(32))"`) |
| Repository permissions | Checks: read & write · Contents: read · Pull requests: read & write · Metadata: read |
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
  change the failing severity, ignore paths or switch rules off. It is read at
  the PR head.
- Limits per PR: 300 files, 100 MB per file (the contents API limit), 400 MB in
  total. Anything skipped is listed in the comment.
