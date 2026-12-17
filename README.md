# Files

**Project facts:** version **0.4.0** · MIT licensed · FastAPI/Uvicorn · Python 3.12 · 80 tests · two-service Docker deployment · multi-arch GHCR image.

A deliberately small file shelf: a public page where anyone can download what
the operator has published, and a separate administration interface for
building folders, uploading files, adding notes, disabling access and deleting
files. The public file store is read-only, both in the application and in the
container mount; protected folders add a password gate without giving the
public app any file-write path. The admin side is bound to the local network
and is never routed by the public HAProxy frontend.

<img src="docs/files.svg" alt="Files icon" width="96" height="96">

## What it does

- **Public** `GET /` lists top-level **folders** and **enabled files** with
  names, sizes and public notes. `GET /folder/{id}` browses a nested folder;
  `GET /f/{id}` streams a file as an attachment. Folders marked **Protected**
  show a locked card and require the shared section password before their
  contents, file names, notes and download links are revealed.
- **Admin** is a second ASGI application on a second port. It has a password
  login, CSRF-protected forms, a multi-file and whole-directory upload form, a
  nested folder tree (create, rename, move, delete empty folders), per-folder
  Protected toggle, per-file notes, bulk file moves, a per-file public/disabled
  switch, delete, and an operator download link.
- **Folders** are display metadata. The admin library browses one active
  folder at a time: Root / folder / subfolder breadcrumbs, clickable subfolder
  cards, and only the active folder's files in the list. The upload form
  targets a folder (defaulting to the active one); a directory upload recreates
  the selected directory and its subfolders under that target. Files can be
  moved individually or in bulk, and folders can be moved to a new parent.
  Folder moves are cycle-checked and reject duplicate sibling names.
- **Notes** are plain-text public metadata, capped at 500 characters, shown
  under the filename on both the public page and the admin console.
- **Disabled** means hidden and undownloadable: the file disappears from the
  public page and `/f/{id}` returns 404 on the public app. The admin can still
  download it for verification, and can re-enable it.
- **Protected folders** inherit protection to subfolders and files. Locked
  folders show only their name; file names, notes and links stay hidden.
  Unlocking uses one shared password configured in the public app's `.env`
  (scrypt hash, signed session cookie, throttled attempts). This is a password
  gate, not encryption at rest.
- **No public file writes.** The public app has no upload, delete or admin
  routes. Its file routes are GET-only; the only public POST routes are
  `/unlock` and `/lock` for the signed protected-section session cookie.
- **No third-party requests, fonts, analytics or CDNs** on either interface.

## Screenshots

These are captures of the actual v0.4.0 interfaces with illustrative sample
files. The public app has no write path; the admin stays on the local network.

### User interface

**Public shelf** — folders, files, notes and download controls:

<p align="center">
  <img src="docs/screenshots/public.png" width="100%" alt="Public Files shelf showing folders and downloadable files" />
</p>

**Folder browsing** — breadcrumbs, nested folders and file notes:

<p align="center">
  <img src="docs/screenshots/folder.png" width="100%" alt="Public folder view with nested folders and notes" />
</p>

**Protected section** — locked folder card, then the password prompt; contents
stay hidden until unlocked:

<p align="center">
  <img src="docs/screenshots/protected.png" width="68%" alt="Password prompt for a protected public folder" />
</p>

### Admin interface

**Sign-in** — separate port, password plus session/CSRF protection:

<p align="center">
  <img src="docs/screenshots/login.png" width="68%" alt="Files admin sign-in page" />
</p>

**Operator console** — active-folder browsing, directory upload, folder tree,
notes, bulk moves and public/disabled controls:

<p align="center">
  <img src="docs/screenshots/admin.png" width="100%" alt="Files admin console browsing the active Remote Support folder, with breadcrumbs, subfolder cards, folder upload, Protected folder toggles, bulk move bar and file notes" />
</p>

## Architecture

```text
                    Internet
                       │  TLS (HAProxy terminates)
                       ▼
              ┌──────────────────┐
              │  HAProxy :443    │  only the public backend
              └────────┬─────────┘
                       │ 127.0.0.1:8000
                       ▼
              ┌──────────────────┐        ┌──────────────────────┐
              │ files-public     │        │ files-admin          │
              │ GET + unlock/lock│        │ login + POST only   │
              │ /data :ro        │        │ /data :rw            │
              └────────┬─────────┘        └──────────┬───────────┘
                       │                             │
                       └───────────┬─────────────────┘
                                   ▼
                         files_data volume
                  index.json (folders + files) + files/<id>
```

- **Public container:** non-root, read-only root filesystem, `files_data:/data:ro`.
- **Admin container:** non-root, read-only root filesystem, only `/data` is
  writable, admin port bound to a LAN address (loopback by default).
- **Same image, different entrypoint:** `app.serve_public:app` versus
  `app.serve_admin:app`.
- **Public is read-only below the app too.** Even if someone found a bug that
  tried to write, the container mount is read-only.

## Security model in one paragraph

The internet-facing app cannot mutate files or metadata: no upload, delete,
login or admin routes, and the data volume is mounted read-only. It can only set
a signed session cookie for protected folders; unlock attempts are CSRF-checked,
same-origin checked, scrypt-verified and rate-limited per IP. The admin app is a
separate listener bound to a LAN address, requires a password, uses a signed
`HttpOnly`/`SameSite=Strict` session cookie, checks a per-session CSRF token on
every state-changing form, rejects cross-site requests, rate-limits failed
logins, and checks the client address against an RFC1918 allowlist as defence in
depth. HAProxy is configured to proxy only the public port. Admin uploads are
stored under random object ids, never client-controlled paths; downloads are
always `application/octet-stream` with `Content-Disposition: attachment` and
`nosniff`, so an uploaded HTML/SVG/JS file cannot execute in the public origin.

This is **not** an encrypted file-sharing service. Enabled and protected files
are stored unencrypted on the data volume; protected folders are a password
gate, not encryption. Anyone with host/volume access, and the public container
itself, can read the bytes. Do not put secrets here. See
[SECURITY.md](SECURITY.md).

## Quick start (Docker)

On the deployment host:

```bash
git clone https://github.com/RogerBergling/files.git
cd files
cp .env.example .env
chmod 600 .env
```

Generate the required secrets (and optionally a protected-section password):

```bash
# 1. Pick a unique admin password (12+ chars), then generate a hash.
python3 -m app.passwords
# Paste the printed scrypt hash into ADMIN_PASSWORD_HASH.

# 2. Generate a session-signing secret.
openssl rand -hex 32
# Paste it into ADMIN_SESSION_SECRET.

# 3. Optional: protected folders share one password.
# Run the hash command again and paste the result into
# PROTECTED_PASSWORD_HASH. Leave it empty to keep protected folders
# locked with "protected access is not configured".
python3 -m app.passwords
```

Edit `.env`:

```dotenv
PUBLIC_BASE_URL=https://files.bergling.net
ADMIN_BIND_IP=192.168.1.50          # this host's LAN address
ADMIN_TRUSTED_HOSTS=192.168.1.50,localhost,127.0.0.1
# ADMIN_BASE_URL=http://192.168.1.50:8081   # optional explicit origin
```

Start:

```bash
docker compose pull
docker compose up -d
docker compose ps
```

If the GHCR package is not published yet (or you are testing a local change),
build instead:

```bash
docker compose up -d --build
```

Open the admin at `http://192.168.1.50:8081` from a LAN machine, sign in, create
a folder (for example `Remote support`, then `Windows` beneath it), upload a
file into it with a note, and leave **Publish immediately** checked. The public
page is then served by HAProxy from `127.0.0.1:8000`. A sample frontend lives in
[`deploy/haproxy-files.cfg.example`](deploy/haproxy-files.cfg.example).

The admin is **not** reachable through HAProxy. It is bound to
`ADMIN_BIND_IP`; the default `127.0.0.1` means this host only.

## Example files

- [`.env.example`](.env.example) — copy to `.env`, then set the admin
  password/hash and session secret. Never commit `.env`.
- [`docker-compose.yml`](docker-compose.yml) — production example: public and
  admin services, read-only public data, separate networks, LAN-bound admin.
- [`examples/docker-compose.local.yml`](examples/docker-compose.local.yml) —
  loopback-only two-service development stack with no HAProxy.
- [`deploy/haproxy-files.cfg.example`](deploy/haproxy-files.cfg.example) —
  TLS-terminating public frontend; the admin port is never proxied.
- [`examples/README.md`](examples/README.md) — commands for the local stack.

The root `.env.example` and `docker-compose.yml` are the canonical production
examples; the local Compose file is a convenience for trying the app without a
proxy.

## Configuration

### Public app

| Variable | Default | Purpose |
|---|---|---|
| `APP_THEME` | `dark` | First-visit theme: `dark`, `light` or `system`. A saved toggle choice wins. |
| `DATA_DIR` | `/data` | Read-only volume containing `index.json` and `files/`. |
| `PUBLIC_BASE_URL` | `https://files.bergling.net` | Canonical origin. Used for trusted-host derivation and HSTS. No trailing slash. |
| `TRUSTED_HOSTS` | derived | Comma-separated accepted `Host` values. Loopback is always added for health checks. Never `*`. |
| `PROTECTED_PASSWORD_HASH` | *(empty)* | Preferred. scrypt hash for the shared protected-section password. |
| `PROTECTED_PASSWORD` | *(empty)* | Fallback plaintext, 12+ characters, used only when no hash is set. |
| `PROTECTED_SESSION_HOURS` | `12` | How long a visitor remains unlocked. |
| `PROTECTED_MAX_ATTEMPTS` | `5` | Failed unlock attempts per IP inside the window. |
| `PROTECTED_WINDOW_SECONDS` | `900` | Failed-unlock window. |

### Admin app

| Variable | Default | Purpose |
|---|---|---|
| `APP_THEME` | `dark` | Same theme setting. |
| `DATA_DIR` | `/data` | Read-write data volume. |
| `ADMIN_PASSWORD_HASH` | *(empty)* | Preferred. scrypt hash in `scrypt:N:r:p:salt:hash` form. |
| `ADMIN_PASSWORD` | *(empty)* | Fallback plaintext password, 12+ characters. Used only when no hash is set. Prefer `ADMIN_PASSWORD_FILE`. |
| `ADMIN_SESSION_SECRET` | *(required)* | At least 32 random characters. Signs the session cookie. Rotating it signs everyone out. |
| `ADMIN_TRUSTED_HOSTS` | `localhost,127.0.0.1` | Accepted admin `Host` values. Add the LAN IP or hostname you use. |
| `ADMIN_BASE_URL` | *(empty)* | Optional explicit origin, e.g. `http://192.168.1.50:8081`, for same-origin checks. |
| `ADMIN_HTTPS` | `0` | Set to `1` when the admin is reached through TLS; makes the cookie `Secure` and uses `__Host-`. |
| `ADMIN_ALLOWED_NETWORKS` | loopback + RFC1918 | Comma-separated CIDRs allowed to reach the admin. `*` disables the in-app network guard. |
| `ADMIN_SESSION_HOURS` | `12` | Session lifetime. |
| `ADMIN_LOGIN_MAX_ATTEMPTS` | `5` | Failed attempts per IP inside the window. |
| `ADMIN_LOGIN_WINDOW_SECONDS` | `900` | Failed-login window. |
| `MAX_UPLOAD_BYTES` | `2147483648` | Total file bytes accepted per upload request (2 GiB). |
| `MAX_FILES_PER_UPLOAD` | `200` | Files per request, including directory imports. |

Every secret also supports a `_FILE` variant (`ADMIN_PASSWORD_FILE`,
`ADMIN_PASSWORD_HASH_FILE`, `ADMIN_SESSION_SECRET_FILE`,
`PROTECTED_PASSWORD_FILE`, `PROTECTED_PASSWORD_HASH_FILE`) for Docker secrets
or systemd credentials. The file variant is preferred in production because the
value does not appear in `docker inspect`.

### Compose-only variables

| Variable | Default | Purpose |
|---|---|---|
| `PUBLIC_BIND_IP` | `127.0.0.1` | Host address for the public port. Keep loopback when HAProxy is local. |
| `PUBLIC_PORT` | `8000` | Host port HAProxy connects to. |
| `ADMIN_BIND_IP` | `127.0.0.1` | Host address for the admin port. Set to the LAN IP for remote LAN access. |
| `ADMIN_PORT` | `8081` | Published admin port. |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Peers trusted for `X-Forwarded-*` on the public app. |
| `FILES_PUBLIC_SUBNET` | `10.213.10.0/24` | Explicit public bridge subnet. Change if it overlaps your LAN or Docker. |
| `FILES_ADMIN_SUBNET` | `10.213.11.0/24` | Explicit admin bridge subnet. |
| `FILES_LOCAL_SUBNET` | `10.213.12.0/24` | Subnet for `examples/docker-compose.local.yml` only. |
| `FILES_IMAGE` | `ghcr.io/rogerbergling/files:latest` | Full image reference (tag or digest). Pin a version on production hosts. |

If Docker reports `all predefined address pools have been fully subnetted`,
set three unused private `/24` ranges in `.env`:

```dotenv
FILES_PUBLIC_SUBNET=10.213.10.0/24
FILES_ADMIN_SUBNET=10.213.11.0/24
FILES_LOCAL_SUBNET=10.213.12.0/24
```

Check existing Docker subnets first:

```bash
docker network inspect $(docker network ls -q) \
  --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
```

## Visibility semantics

| State | Public list | Public download | Admin list | Admin download |
|---|---|---|---|---|
| Enabled | Listed | Works | Listed as Public | Works |
| Disabled | Hidden | 404 | Listed as Disabled | Works |
| Enabled in a Protected folder | Locked card / hidden contents until unlocked | 404 until unlocked, then works | Listed normally | Works |

Disabling is not secure erasure. The bytes remain on disk and in backups.
Delete the file if it must be removed. A browser or intermediary that already
downloaded a file may retain its own copy. Protected folders are a password
gate, not encryption; unlocking lasts for `PROTECTED_SESSION_HOURS` or until
the visitor uses **Lock protected sections**. Rotating the protected password invalidates
existing unlock sessions.

## HAProxy

Use [`deploy/haproxy-files.cfg.example`](deploy/haproxy-files.cfg.example) as a
starting point. The essential rules:

- Terminate TLS at HAProxy and forward to `127.0.0.1:8000`.
- Do **not** add the admin port to any frontend/backend.
- Send `X-Forwarded-Proto https` and `option forwardfor`.
- Deny `/admin`, `/login`, `/upload`, `/logout`, `/files` and `/folders` on the
  public frontend as defense in depth. (`/folder` singular is the public
  folder route.)

The app also sets HSTS when `PUBLIC_BASE_URL` is HTTPS, CSP, `nosniff`,
`X-Frame-Options: DENY`, a same-origin referrer policy and the usual
isolation headers.

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt

# Terminal 1: admin (creates the data layout)
DATA_DIR=./data \
ADMIN_PASSWORD='a-long-local-password' \
ADMIN_SESSION_SECRET="$(openssl rand -hex 32)" \
ADMIN_TRUSTED_HOSTS=127.0.0.1,localhost \
uvicorn app.serve_admin:app --host 127.0.0.1 --port 8001 --reload

# Terminal 2: public
DATA_DIR=./data uvicorn app.serve_public:app --host 127.0.0.1 --port 8000 --reload
```

Open <http://127.0.0.1:8001> for the admin and
<http://127.0.0.1:8000> for the public shelf.

Run the checks:

```bash
ruff check app tests
pytest -q
pip-audit -r requirements.txt
```

## Data, backup and restore

The named volume contains:

```text
/data/index.json       versioned metadata: folder tree, file names, sizes,
                       SHA-256, dates, enabled flag, folder id and notes
/data/files/<id>       file bytes, random id names
/data/tmp/             in-progress uploads
```

The index is version 2. Version 1 indexes are read transparently: files default
to the root folder with no note and are rewritten as version 2 on the next admin
change. Starlette spools multipart uploads under `/data/tmp` (the Compose file
sets `TMPDIR`); allow roughly 2x the maximum upload size in free space.

Stop the admin before a backup (a public read-only container can keep running,
but stopping both is simplest), then archive the volume:

```bash
docker compose stop files-admin files-public
docker run --rm \
  -v files_files_data:/data:ro \
  -v "$PWD":/backup \
  alpine:3.22 \
  tar -C /data -czf /backup/files-data-$(date +%F).tar.gz .
docker compose start files-public files-admin
```

Restore into a fresh volume with the same command in reverse (`tar -C /data
-xzf ...`) while the services are stopped. The container runs as UID/GID 1000;
a bind-mounted host directory must be owned by `1000:1000`.

## Publishing to GHCR

The image is published by `.github/workflows/ghcr.yml`:

```text
ghcr.io/rogerbergling/files
```

- push to `main` → `latest`, `main`, `sha-<commit>`;
- tag `vX.Y.Z` → `latest`, `vX.Y.Z`, `sha-<commit>`;
- manual dispatch on `main` or a tag.

Both `linux/amd64` and `linux/arm64` are built, with provenance and an SBOM.
The workflow uses `GITHUB_TOKEN` with `packages: write`; no extra secret is
needed.

Release procedure:

1. Bump `APP_VERSION` in `app/config.py` and `__version__` in `app/__init__.py`.
2. Commit and push `main`.
3. Tag and push: `git tag v0.4.0 && git push origin v0.4.0`.
4. Watch the workflow with `gh run watch` or the Actions tab.

If the package exists and the push is denied, open the package settings on
GitHub: **Packages → files → Package settings → Manage Actions access → add
`files` with Write**.

The package is private by default. A host pulling it needs a token with
`read:packages`:

```bash
echo "$CR_PAT" | docker login ghcr.io -u RogerBergling --password-stdin
```

Pin a digest on production hosts rather than running `latest` blindly:

```bash
docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/rogerbergling/files:v0.4.0
# set FILES_IMAGE=ghcr.io/rogerbergling/files@sha256:... in .env
```

## Routes

| App | Method | Path | Purpose |
|---|---|---|---|
| Public | GET | `/` | Root folders and enabled files, optional `?q=` filter |
| Public | GET | `/folder/{id}` | Nested folder contents |
| Public | GET | `/f/{id}` | Attachment download (404 while its folder is locked) |
| Public | POST | `/unlock` | Verify protected-section password and set session |
| Public | POST | `/lock` | Clear the protected-section session |
| Public | GET | `/healthz` | Container health |
| Public | GET | `/robots.txt` | Crawler hint |
| Admin | GET/POST | `/login` | Sign in |
| Admin | POST | `/logout` | Sign out |
| Admin | GET | `/` | Operator dashboard |
| Admin | POST | `/upload` | Multi-file upload into a folder |
| Admin | POST | `/folders` | Create a folder |
| Admin | POST | `/folders/{id}/rename` | Rename a folder |
| Admin | POST | `/folders/{id}/move` | Move a folder to a new parent |
| Admin | POST | `/folders/{id}/protection` | Toggle Protected on a folder |
| Admin | POST | `/folders/{id}/delete` | Delete an empty folder |
| Admin | POST | `/files/{id}/edit` | Change a file's note and folder |
| Admin | POST | `/files/bulk-move` | Move many selected files |
| Admin | POST | `/files/{id}/toggle` | Enable/disable public access |
| Admin | POST | `/files/{id}/delete` | Delete metadata and bytes |
| Admin | GET | `/f/{id}` | Operator download (works when disabled) |
| Admin | GET | `/healthz` | Container health |

FastAPI's generated docs are disabled (`/docs`, `/redoc`, `/openapi.json`).

## Project layout

```text
app/
  admin.py          admin ASGI factory
  public.py         public ASGI factory
  serve_admin.py    uvicorn entrypoint
  serve_public.py   uvicorn entrypoint
  config.py         environment parsing and fail-closed admin config
  passwords.py      stdlib scrypt hash/verify + CLI
  store.py          atomic index, object storage, filename sanitisation
  web.py            templates, security headers, origin checks, middleware
  templates/        Jinja2 templates (no inline scripts or styles)
  static/           CSS, small vanilla JS, favicon
tests/              80 pytest tests
deploy/             HAProxy example
examples/           local Compose and example-file guide
docs/               icon assets, screenshots and security review
```

## Known limits

- Files are stored **unencrypted**. This is a public download shelf, not a
  secret-sharing service. Protected folders are a password gate; they do not
  encrypt files or hide them from host/volume access or the public container.
- Protected folders use one shared password and one signed-session unlock (no
  per-user accounts). Unlock sessions are stateless; changing the password or
  protected-session config invalidates them, and a stolen cookie stays valid
  until expiry. Unlock attempts are throttled in memory only.
- The admin is plain HTTP on the LAN by default. On an untrusted LAN, use an SSH
  tunnel or put a TLS proxy in front and set `ADMIN_HTTPS=1`.
- No antivirus scanning. Uploads are trusted operator actions.
- No download rate limiting. Use HAProxy stick tables/rate limits if needed.
- One admin identity; no roles or audit log beyond application logs.
- Login throttling is in memory and resets on restart.
- Disabling a file does not erase it or invalidate copies already downloaded.
- Folder names and notes are public metadata. The folder tree is display-only;
  it is not a filesystem path and cannot be used for path traversal.
- Directory upload recreates folders from file paths only; empty directories are
  not represented. Directory imports are limited to 16 nested levels.

## Security review

The public-facing code path was reviewed on 2026-12-13, with a protected-folder
addendum on 2026-12-17. The report includes the request surface, controls,
residual risks and verification commands:

[`docs/security-review-2026-12-13.md`](docs/security-review-2026-12-13.md)

See [SECURITY.md](SECURITY.md) for the threat model, reporting process and
hardening checklist.

## License

MIT © 2026 Roger Bergling. See [LICENSE](LICENSE).
