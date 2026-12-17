# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting / Security Advisories for
this repository. Do not open a public issue with an exploitable report, a real
password, a session cookie or file contents.

Include the affected version/commit, a minimal reproduction, and the impact.
This is a small personal service with no bug bounty.

## Review history

- **2026-12-13 — public application:** no Critical/High code findings; two
  defence-in-depth fixes and additional adversarial tests. Full report:
  [`docs/security-review-2026-12-13.md`](docs/security-review-2026-12-13.md).
- **2026-12-17 — protected folders:** reviewed the shared-password gate,
  unlock session, CSRF/origin checks, throttling, locked-card hiding and
  fail-closed behavior. Addendum in the same report.

## Threat model

### Assets

- The ability to upload, disable and delete published files.
- The integrity of the file index and stored objects.
- The confidentiality of the admin password and session-signing secret.
- The shared protected-section password, its scrypt hash, and the contents of
  protected folders before unlock.
- The availability of the public download service.

### Trusted

- The host, Docker daemon and data volume.
- The operator and the admin browser.
- The LAN, by default. The admin is plain HTTP unless `ADMIN_HTTPS=1`.
- HAProxy and its TLS configuration.

### Untrusted

- Anyone on the internet.
- Uploaded file contents and filenames.
- Requests, headers and form values from either side.

## Controls

- **Separate applications.** The public app has no admin, upload, login or
  delete routes. The admin app is a different listener and is not proxied. The
  public app's only POST routes are `/unlock`/`/lock`, which only set or clear a
  signed session cookie and never write files or metadata.
- **Read-only public mount.** The public container mounts `/data` read-only and
  runs with a read-only root filesystem.
- **Admin authentication.** Single password, scrypt-hashed at rest in the
  config, compared in constant time, with per-IP failed-login throttling and a
  generic error.
- **Session security.** Signed `HttpOnly`, `SameSite=Strict` cookie; `Secure`
  and `__Host-` when `ADMIN_HTTPS=1`; bounded lifetime; the session is cleared
  on login and logout, and invalidated when the password changes.
- **CSRF and origin checks.** Per-session token on every state-changing form;
  cross-site `Sec-Fetch-Site`/`Origin` requests are rejected. SameSite is a
  second layer.
- **LAN guard.** The admin rejects client addresses outside
  `ADMIN_ALLOWED_NETWORKS` (default: loopback and RFC1918). This is defence in
  depth on top of the Compose bind address.
- **Upload safety.** Random object ids, never client paths. Filenames are
  stripped of path components, control characters and bidi overrides. Folder
  names and file notes are sanitized plain text, validated on index reads, and
  rendered only through Jinja autoescaping. The request body is capped both
  from Content-Length and while chunked bytes arrive, and each file is counted
  while streaming. Writes go to a private temp file, are fsynced, then
  atomically moved.
- **Protected folders.** The admin marks a folder Protected; protection is
  inherited by subfolders/files. One shared password is configured on the
  public app as an scrypt hash (or a 12+ char fallback hashed at startup). The
  unlock form is CSRF-protected and same-origin checked, password verification
  is constant-time scrypt, failed attempts are throttled per IP, and success
  sets a signed `HttpOnly` `SameSite=Lax` session cookie (`Secure`/`__Host-`
  on HTTPS). Before unlock, only the folder name and a locked state are shown;
  child folder names, file names, notes, sizes/counts and download links are
  hidden, and `/f/{id}` returns 404. Without a configured password, protected
  folders fail closed. Changing the password invalidates old sessions because
  the signing key is derived from the password hash.
- **Folder tree integrity.** Folder parents and file folder references are
  validated, cycles and duplicate sibling names are rejected, and deletion is
  refused while a folder still has files or children. Folder moves are
  cycle-checked. Directory-upload paths are split into sanitized components;
  absolute paths, empty components and `.`/`..` are rejected, and nesting is
  capped at 16 levels.
- **Download safety.** `application/octet-stream`, `Content-Disposition:
  attachment`, `X-Content-Type-Options: nosniff`. Uploaded HTML/SVG/JS cannot
  execute in the public origin. Object files are checked to be regular,
  non-symlink files with the indexed size before they are served. The
  Content-Disposition builder strips non-printable characters itself as a
  final header-injection defence.
- **Index integrity.** The JSON index is validated on read and replaced
  atomically; writers serialize behind a file lock.
- **Browser hardening.** CSP without inline script/style, no frames, a
  same-origin referrer policy, permissions policy, COOP/CORP, HSTS on HTTPS and
  `no-store` on admin and dynamic pages.
- **Supply chain.** Hash-pinned runtime and dev requirements, pinned GitHub
  Actions, Ruff security rules, Bandit, dependency audit and secret scan in CI,
  multi-arch images with provenance and SBOM.

## Accepted risks and limits

- **Files are not encrypted at rest.** An enabled file is public by design.
  Disabled and protected files remain on disk, in the admin and in backups.
  Protected folders are a password gate, not encryption. This service must not
  hold secrets.
- **Disabling is not deletion.** Browsers, proxies and backups may retain copies
  of a file that was downloaded before it was disabled or deleted.
- **The admin is HTTP by default.** On an untrusted LAN, treat the password and
  session as observable. Use a VPN, SSH tunnel or a TLS reverse proxy plus
  `ADMIN_HTTPS=1`.
- **Stateless sessions.** A stolen admin or protected-section session cookie
  remains valid until expiry, password change or session-secret rotation. There
  is no per-session server revocation list. The protected **Lock protected sections**
  button clears the browser cookie; it cannot revoke a copied cookie.
- **In-memory login/unlock throttling.** It resets on restart and is
  per-process. Run one admin worker and one public worker (or move throttling
  to a shared store).
- **Shared protected password.** There are no per-user accounts or per-folder
  passwords. Anyone with the password can unlock every protected folder.
- **Public container can read protected files.** `/data` is mounted read-only
  but readable by the public container. An RCE there could read protected
  objects and `index.json` directly, bypassing the unlock gate. The project is
  intended for non-secret files; split the public/private views if protected
  files become sensitive.
- **Locked folder names are visible.** Protected folder names (and that they
  are protected) appear in listings; their contents, file names, notes and
  links are hidden until unlock.
- **No antivirus or content scanning.** Uploads are trusted operator actions.
- **No download rate limiting.** Protect availability at HAProxy or the network
  edge.
- **Single admin.** No roles, approval workflow or tamper-evident audit log
  beyond standard application/container logs.
- **Folder names are public metadata.** Notes and filenames inside public
  folders are public; notes and filenames inside protected folders are hidden
  until unlock but are not encrypted at rest. Do not put credentials in names
  or notes, and do not treat Protected as secret storage.
- **The public health endpoint** reveals only `{"status":"ok"}`. The footer
  shows the app version.
- **The reverse proxy can see URLs.** File links use random ids, but the public
  listing already exposes them. Do not treat an id as a secret.
- **Docker socket.** The supplied Compose file does not mount it. Do not add
  Watchtower or any container that needs the Docker socket unless you accept
  root-equivalent host access.
- **Disabled and protected files share the public data volume.** The public
  container mounts `/data` read-only, so an RCE in the public app could read
  disabled/protected objects and metadata directly, bypassing the app-level
  checks. The project is intended for non-secret files. If those files become
  sensitive, split the public and private data views.
- **Public egress is not restricted by the app.** If the public container is
  compromised, enabled data could be exfiltrated. Use a host firewall or an
  egress-controlled Docker network if that matters.
- **Check-then-open race.** The public download path checks a file with
  `lstat()` and then lets FileResponse open it. Exploiting the race requires
  write access to the data volume, which the public container does not have.

## Hardening checklist

- [ ] `ADMIN_PASSWORD_HASH` (or a file-backed secret) is set; no default
      password exists.
- [ ] `ADMIN_SESSION_SECRET` is 32+ random characters and unique to this host.
- [ ] `ADMIN_BIND_IP` is the LAN address, not `0.0.0.0`.
- [ ] `ADMIN_TRUSTED_HOSTS` lists only the addresses/hostnames actually used.
- [ ] `ADMIN_ALLOWED_NETWORKS` is as narrow as practical.
- [ ] HAProxy has no backend or ACL pointing at the admin port.
- [ ] The data volume is backed up and its host access is restricted.
- [ ] `FILES_IMAGE` is pinned to a reviewed tag or digest.
- [ ] TLS renews before expiry and HSTS is served on the public name.
- [ ] `PROTECTED_PASSWORD_HASH` (or `_FILE`) is set if any folder is marked
      Protected; no plaintext fallback password is used in production.
- [ ] Public access uses HTTPS so the protected-session cookie is `Secure`.
- [ ] No secret files are uploaded, and no note contains a secret.
- [ ] Folder names reflect public information only.
- [ ] Public-container egress is restricted if exfiltration resistance is needed.
- [ ] Disabled-file confidentiality is acceptable; otherwise split the public
      and private data views before deployment.
