# Security review — public application

**Date:** 2026-12-13
**Scope:** public FastAPI app, shared store/read path, templates, download
handling, Docker/Compose exposure and HAProxy example
**Reviewed revision:** `ec35582` plus the hardening changes in the review
commit; the public code path is unchanged by the later admin browsing feature
**Method:** manual threat modelling and line-by-line review; `ruff` security
rules; Bandit; pip-audit; Gitleaks; targeted adversarial tests; browser checks;
Dockerfile/Compose/action linting.

## Executive summary

No **Critical** or **High** severity code vulnerability was found in the
public application. The public request surface is deliberately small and
read-only, the data mount is read-only in the supplied deployment, and the
remaining issues are operational or require a prerequisite such as code
execution in the public container or write access to the data volume.

Two defence-in-depth gaps were fixed during the review:

1. `content_disposition()` now strips non-printable characters itself, rather
   than relying only on index validation, closing a potential header-injection
   path if a future caller passes an unsanitised name.
2. The request-body limiter now counts chunked bytes as they arrive. Previously
   only `Content-Length` was checked; an authenticated chunked upload could
   spool beyond the declared limit.

The project's stated model is **public files, no secrets**. Under that model
the residual risks below are acceptable. If disabled files ever contain
sensitive material, split the public and private data views (see
`PUBLIC-01`).

## Public request surface

| Method | Path | Behaviour | Main controls |
|---|---|---|---|
| GET | `/` | Lists enabled top-level folders/files | Read-only index, trusted Host, security headers |
| GET | `/folder/{id}` | Lists one enabled folder | Validated random id, read-only index |
| GET | `/f/{id}` | Streams one enabled file | Id regex, enabled/protection check, regular-file check, size check |
| POST | `/unlock` | Unlocks protected folders for this session | CSRF, origin check, scrypt, per-IP throttle, 64 KiB body cap |
| POST | `/lock` | Clears the protected-section session | CSRF, origin check |
| GET | `/healthz` | `{"status":"ok"}` or 503 | No metadata beyond status |
| GET | `/robots.txt` | Crawler hint | Static text |
| GET | `/static/*` | CSS/JS/favicon only | Starlette static root; no uploaded files |

No public route mutates files or metadata. The only public POST routes manage
the signed protected-section session cookie. There is no public upload, delete,
folder-management or admin route.

## Findings

| ID | Severity | Status | Finding |
|---|---|---|---|
| PUBLIC-01 | Medium if disabled/protected files are sensitive; Low for this project | Accepted / documented | The public container mounts the whole `/data` volume read-only. A remote-code-execution bug in the public app could read `index.json`, disabled objects and protected objects directly, bypassing app-level checks. |
| PUBLIC-02 | Low | Accepted | `verify_object()` checks a path with `lstat()` and `FileResponse` reopens it. A local writer could race a symlink between check and open. The public container cannot write; the admin container/host can. |
| PUBLIC-03 | Low | Accepted / operational | No application-level download rate limiting. Availability is delegated to HAProxy/network limits. |
| PUBLIC-04 | Low | Accepted / operational | The public container can make outbound connections. If it is compromised, enabled data could be exfiltrated. Restrict egress at the host/firewall if this matters. |
| PUBLIC-05 | Informational | Accepted | SHA-256 is recorded at upload time but not recomputed on every download. A host-level file swap or disk corruption would not be detected at serve time. |
| PUBLIC-06 | Informational | Accepted | `HEAD` is not implemented on public routes; only GET. This is not a security issue. |
| PUBLIC-07 | Informational | Accepted | Disabling/deleting does not erase copies already downloaded by browsers, proxies or backups. |
| ADMIN-01 | Low | Accepted / documented | The admin is plain HTTP on the LAN by default. Use a VPN/SSH tunnel or TLS proxy plus `ADMIN_HTTPS=1` on an untrusted LAN. |
| ADMIN-02 | Informational | Accepted | Sessions are stateless and the failed-login limiter is in memory. A stolen session remains valid until expiry; a restart clears lockout counters. |

## Fixes applied in this review

- **Header hardening:** `content_disposition()` filters non-printable ASCII from
  the quoted fallback and percent-encodes the full name in `filename*`.
- **Chunked-body limit:** `BodySizeLimitMiddleware` now raises a 413 while
  receiving bytes, not only when a truthful `Content-Length` is supplied.
- **Regression tests:** added tests for unknown Host, absent public cookies,
  absent admin routes, read-only store, symlink objects, unsafe index data,
  header injection, escaped folder names/notes/query, Range downloads and
  chunked body limits.
- **CI:** added `ruff --select S` and Bandit to the existing test/lint/audit
  job.

## Confirmed controls

### Public read-only boundary

- The public ASGI app's file routes are GET-only and use a `FileStore` created
  with `read_only=True`; the only POST routes manage the protected-section
  session cookie.
- The Compose public service mounts `files_data:/data:ro`.
- The public root filesystem is read-only, the process is non-root, all
  capabilities are dropped and `no-new-privileges` is set.
- The public and admin containers are on separate Docker bridge networks, so
  the public container cannot reach the admin service by container name.

### Download path safety

- File and folder ids are random and validated against a strict
  `[A-Za-z0-9_-]{20,64}` pattern.
- Uploaded bytes live under random ids, never client-controlled paths.
- The public app checks that the object is a regular, non-symlink file and that
  its size matches the index.
- Downloads are `application/octet-stream` with
  `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, so
  HTML/SVG/JS uploads do not execute in the public origin.
- Range requests keep the attachment and nosniff headers.
- Disabled files return 404 on the public app; the admin can still download
  them for verification.

### Browser and response hardening

- CSP without inline scripts/styles, `frame-ancestors 'none'`, `object-src
  'none'`, `base-uri 'none'` and `form-action 'self'`.
- `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  `Permissions-Policy` and `X-Permitted-Cross-Domain-Policies`.
- HSTS on HTTPS, `Cache-Control: no-store` on dynamic HTML/errors and
  `private, no-cache` on downloads.
- TrustedHost validation for the public hostname and loopback health checks.
- No public cookies during normal browsing (the protected-section unlock uses
  a signed `HttpOnly` session cookie), no CORS, no third-party requests, no
  analytics and no inline JavaScript.
- Jinja autoescaping covers filenames, folder names, notes and search queries;
  adversarial tests verify no raw HTML is rendered.

### Index and data integrity

- `index.json` is validated on read: ids, timestamps, names, controls, bidi
  overrides, folder references, duplicate ids/sibling names and cycles.
- Writes are fsynced and atomically replaced under a process/file lock.
- A malformed or manually tampered index makes the public app fail closed
  (empty/503), not serve arbitrary data.
- Formatting of folder names and notes is plain text.

### Supply chain and deployment

- Python runtime and dev dependencies are hash-pinned.
- Base image is digest-pinned; GitHub Actions are commit-pinned.
- GitHub Actions publishes multi-arch images with provenance and an SBOM.
- CI runs tests, Ruff, Bandit, pip-audit and a full-history Gitleaks scan.
- HAProxy sample proxies only the public backend and denies admin-looking
  paths; the admin is never added to the public frontend.
- `.env`, keys, local data and secrets are gitignored; `.env.example` contains
  no real values.

## Addendum — 2026-12-17: protected folders

A shared-password gate was added for folders marked **Protected** in the admin.
The public file store remains read-only; the only new public POST routes are
`/unlock` and `/lock`, which set or clear a signed session cookie.

### Controls reviewed

- **Password storage:** `PROTECTED_PASSWORD_HASH` is an scrypt hash validated at
  startup; `PROTECTED_PASSWORD` is a 12+ character fallback hashed at startup.
  The protected password is only passed to the public container, never admin.
- **Unlock verification:** constant-time scrypt (`run_in_threadpool`), per-IP
  failed-attempt throttling (5 per 15 minutes by default), generic error.
- **Unlock request integrity:** per-session CSRF token plus same-origin /
  `Sec-Fetch-Site` checks; 64 KiB request body limit on the public app.
- **Session:** signed `HttpOnly`, `SameSite=Lax` cookie; `Secure` and
  `__Host-` prefix when `PUBLIC_BASE_URL` is HTTPS. Signing key is derived from
  the password hash, so changing the password invalidates old sessions.
- **Hidden content before unlock:** protected folder cards show only the folder
  name and "Protected · password required". Child folder names, file names,
  notes, counts/sizes and download links are omitted. `/folder/{id}` renders
  only the password form; direct `/f/{id}` downloads return 404. Protected
  files are excluded from public hero totals and folder counts.
- **Inheritance and movement:** protection applies to a folder and every
  descendant; moving a child out of a protected ancestor removes inherited
  protection unless the child itself is Protected. Folder rename/move preserve
  the flag.
- **Fail closed:** if no protected password is configured, protected folders
  stay locked, the page says access is not configured, and `/unlock` returns
  503.
- **Lock:** `POST /lock` requires the session CSRF token and clears the session.

### Accepted residual risks

- The gate is **not encryption**: protected files, notes and the index remain
  unencrypted on `/data`, and the public container can read them if it is
  compromised. This matches the "no secret files" model.
- One shared password for all protected folders; no per-user accounts.
- Unlock sessions are stateless; a copied cookie remains valid until expiry or
  password/session-secret change. The Lock button only clears the browser's
  cookie.
- Unlock throttling is in-memory and per process.
- Folder names themselves are visible as locked cards; contents and file names
  are hidden.

## Residual risks and recommendations

1. **Do not store secrets here.** Enabled files are public by definition.
   Disabled and protected files are not encrypted at rest; protection is a
   password gate. This matches the project's stated use case.
2. If disabled or protected files become sensitive, split `/data` into a
   public view and a private store (or use separate UIDs/permissions) so the
   public container cannot read them even with RCE.
3. Restrict public-container egress at the host firewall if exfiltration
   resistance is required.
4. Put HAProxy download limits/connection limits in front of the public
   service.
5. Keep the admin on a LAN/VPN or TLS; rotate the admin password and session
   secret if a device is lost.
6. Pin a reviewed image tag/digest on the deployment host and take tested
   backups of the data volume.

## Verification run

```text
pytest -q                         80 passed
ruff check app tests              pass
ruff check app --select S         pass
bandit -q -r app -ll              no issues
pip-audit -r requirements.txt     no known vulnerabilities
gitleaks dir . --redact           no leaks
hadolint Dockerfile               pass
actionlint                        pass
docker compose config             pass
Playwright browser smoke test     no console errors
```

**Limitations:** this is a source/config review, not a penetration test of the
live host, HAProxy, Docker daemon or network. No Docker daemon was available
locally; the published image was built successfully by GitHub Actions.
