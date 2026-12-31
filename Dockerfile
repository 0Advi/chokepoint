# Webhook server image: built in one stage, run from a slim non-root stage.
# For reproducible builds pin the base image by digest (python:3.12-slim@sha256:...).
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# Install into a separate prefix so build tooling never reaches the runtime image.
RUN pip install --prefix=/install ".[app]"

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 chokepoint \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin chokepoint
COPY --from=build /install /usr/local
# A numeric user lets Kubernetes verify runAsNonRoot. Installed files stay root-owned and read-only to it.
USER 10001:10001
WORKDIR /tmp
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]
CMD ["uvicorn", "chokepoint.github.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
