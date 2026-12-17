# Example files

The canonical production examples live at the repository root so `docker
compose` picks them up naturally:

- [`../.env.example`](../.env.example) — copy to `.env`, then set the admin
  password/hash and session secret.
- [`../docker-compose.yml`](../docker-compose.yml) — production layout with
  HAProxy on the host, public data mounted read-only and the admin bound to a
  LAN address.
- [`../deploy/haproxy-files.cfg.example`](../deploy/haproxy-files.cfg.example) —
  sample TLS frontend that proxies only the public app.

## Local two-service example

This file brings up both apps on loopback, builds from the current source, and
does not use HAProxy:

```bash
cp .env.example .env
chmod 600 .env
# Edit .env and set ADMIN_PASSWORD (or ADMIN_PASSWORD_HASH) and
# ADMIN_SESSION_SECRET. Generate the session secret with:
#   openssl rand -hex 32
# Optional: set PROTECTED_PASSWORD_HASH (from python -m app.passwords)
# to unlock folders marked Protected in the admin.

docker compose --env-file .env -f examples/docker-compose.local.yml up --build
```

Then open:

- public: <http://127.0.0.1:8000/>
- admin: <http://127.0.0.1:8081/login>

Stop with `Ctrl-C`, or use `docker compose --env-file .env -f
examples/docker-compose.local.yml down`. The local volume is
`examples_files_local_data`.

This example is for development and demos. For anything internet-facing use
the root `docker-compose.yml`, the HAProxy sample, a pinned image digest and
the hardening checklist in [SECURITY.md](../SECURITY.md).

The local network uses `FILES_LOCAL_SUBNET` (default `10.213.12.0/24`) so it
does not consume Docker's default address pool. If that range overlaps your
LAN or another Docker network, override it in `.env`.
