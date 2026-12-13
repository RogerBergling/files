# Pinned by digest (multi-arch index) so a rebuild cannot silently pick up a
# different base image. Dependabot proposes digest bumps.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

LABEL org.opencontainers.image.title="Files" \
      org.opencontainers.image.description="A read-only public file shelf with a separate local-network admin" \
      org.opencontainers.image.source="https://github.com/RogerBergling/files" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data

RUN useradd --create-home --uid 1000 appuser

WORKDIR /app

COPY requirements.txt .
# requirements.txt pins every package (including transitive dependencies) with
# hashes. pip is removed afterwards: it is not needed at runtime.
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
    && pip uninstall -y pip

COPY app ./app
COPY LICENSE ./LICENSE

RUN mkdir -p /data && chown -R appuser:appuser /data && chmod 750 /data

USER appuser

EXPOSE 8000 8001

# The Compose deployment overrides this command for the admin service.
CMD ["uvicorn", "app.serve_public:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1", "--no-server-header"]
