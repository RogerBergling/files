# Deploying Files

This is the operational companion to the README. It assumes a Linux host with
Docker Engine + Compose v2 and HAProxy terminating TLS on the same machine. The
admin interface stays on the LAN; only HAProxy's HTTPS port is internet-facing.

## 1. Prerequisites

- Docker Engine 25+ with Compose v2 (`docker compose version`).
- HAProxy 2.6+ with a certificate for the public hostname.
- DNS for the public name (example: `files.bergling.net`) pointing at the host.
- A free LAN address for this host (example: `192.168.1.50`).
- UID/GID 1000 available for the container user. The named volume is initialized
  with that ownership; a bind mount must be `chown 1000:1000`.

## 2. Get the source and configure secrets

```bash
git clone https://github.com/RogerBergling/files.git
cd files
cp .env.example .env
chmod 600 .env
```

Generate a password hash:

```bash
python3 -m app.passwords
# Admin password: ********
# Repeat password: ********
# scrypt:32768:8:1:...:...
```

Put the printed value in `ADMIN_PASSWORD_HASH`. Then generate the session
secret:

```bash
openssl rand -hex 32
```

Set it as `ADMIN_SESSION_SECRET`. The admin refuses to start if either is
missing (or if `ADMIN_PASSWORD` is shorter than 12 characters).

If you plan to mark folders **Protected**, run `python3 -m app.passwords` again
for a separate shared section password and put the resulting scrypt hash in
`PROTECTED_PASSWORD_HASH`. This value is passed only to the public container.
Leave it empty to keep protected folders locked with "protected access is not
configured". `PROTECTED_PASSWORD_FILE` works for Docker secrets too.

For Docker secrets instead of `.env`:

```bash
mkdir -p secrets
printf '%s' 'the-admin-password' > secrets/admin_password
printf '%s' "$(openssl rand -hex 32)" > secrets/admin_session_secret
chmod 600 secrets/*
```

Then in `docker-compose.yml`, add a `secrets:` block and set
`ADMIN_PASSWORD_FILE=/run/secrets/admin_password` /
`ADMIN_SESSION_SECRET_FILE=/run/secrets/admin_session_secret` for the admin
service. File-backed values are read at startup and do not appear in
`docker inspect`.

## 3. Set the binding and host

Edit `.env`:

```dotenv
PUBLIC_BASE_URL=https://files.bergling.net
PUBLIC_BIND_IP=127.0.0.1
PUBLIC_PORT=8000

ADMIN_BIND_IP=192.168.1.50
ADMIN_PORT=8081
ADMIN_TRUSTED_HOSTS=192.168.1.50,localhost,127.0.0.1
# ADMIN_BASE_URL=http://192.168.1.50:8081
# PROTECTED_PASSWORD_HASH=scrypt:32768:8:1:...:...
```

`ADMIN_BIND_IP=127.0.0.1` (the default) means only this host can reach the
admin. Setting it to the LAN address publishes it on that interface only.
**Never use `0.0.0.0`**: Docker-published ports bypass host firewalls such as
ufw, so the bind address is the real boundary.

`ADMIN_TRUSTED_HOSTS` must include the exact address or hostname typed in the
browser, otherwise the TrustedHost middleware returns `400 Bad Request`.

## 4. Start the services

```bash
docker compose pull
docker compose up -d
docker compose ps
docker compose logs --tail=50 files-admin files-public
```

If the GHCR package does not exist yet, or you are deploying a local change:

```bash
docker compose up -d --build
```

The first admin startup creates `/data/index.json`, `/data/files/` and
`/data/tmp/` in the named volume.

## 5. HAProxy

Install the sample frontend and adjust hostname, certificate path and backend:

```bash
sudo cp deploy/haproxy-files.cfg.example /etc/haproxy/conf.d/files.cfg
sudo $EDITOR /etc/haproxy/conf.d/files.cfg
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
sudo systemctl reload haproxy
```

The sample:

- terminates TLS;
- forwards to `127.0.0.1:8000`;
- denies admin-looking paths as a second layer;
- adds `X-Forwarded-Proto https` and `option forwardfor`;
- health-checks `GET /healthz`.

Do not create a backend or ACL that points at `8081`/`8001`. The admin is meant
to be reached directly on the LAN, not through the public frontend. If you need
remote administration, use a VPN or SSH tunnel:

```bash
ssh -L 8081:192.168.1.50:8081 user@gateway
# browse http://127.0.0.1:8081
```

Then set `ADMIN_TRUSTED_HOSTS` to include `127.0.0.1` (the default already
does).

## 6. Firewall and exposure check

From outside the LAN, verify:

```bash
# Public HTTPS works
curl -I https://files.bergling.net/

# Admin is not reachable through the public name
curl -I https://files.bergling.net/login          # 404/403, never a login page
curl -I https://files.bergling.net/upload         # 404/403

# The admin port is not reachable from the internet
nc -vz files.bergling.net 8081                    # must time out / refuse
```

From the LAN:

```bash
curl -I http://192.168.1.50:8081/login            # 200
```

Check the published sockets on the host:

```bash
ss -lntp | grep -E ':(443|8000|8081)\b'
```

Expected: HAProxy on `:443`, Files public on `127.0.0.1:8000`, Files admin on
`192.168.1.50:8081`.

## 7. First use

1. Browse to `http://192.168.1.50:8081`.
2. Sign in with the admin password.
3. Create `Remote support`, then select it as the parent and create `Windows`.
4. Upload a test file into `Windows` with a note such as "Support tool for
   Windows", leaving **Publish immediately** checked. Try **Upload a
   directory** with a small nested folder and confirm the subfolders appear
   under the target. Then select files in the library and use **Move
   selected**, and move a folder with its **Move** control.
5. Open the public site, open `Remote support`, then `Windows`, and download it.
6. Toggle the file off; confirm it disappears and its public link returns 404.
7. In the admin Folders panel, toggle **Protected** on a folder. On the public
   site its card becomes "Protected · password required" and its files and
   subfolders are hidden. Open it, enter the protected-section password, and
   verify you can see and download its files; then use **Lock section** and
   confirm it locks again.
8. Re-enable, edit the note or move the file, then delete it when finished.

## 8. Backup

Stop the writer, archive the volume, restart:

```bash
docker compose stop files-admin files-public
docker run --rm \
  -v files_files_data:/data:ro \
  -v "$PWD":/backup \
  alpine:3.22 \
  tar -C /data -czf /backup/files-data-$(date +%F).tar.gz .
docker compose start files-public files-admin
```

Verify the archive is readable before relying on it:

```bash
tar -tzf files-data-$(date +%F).tar.gz | head
```

Restore while stopped:

```bash
docker compose stop files-admin files-public
docker run --rm \
  -v files_files_data:/data \
  -v "$PWD":/backup \
  alpine:3.22 \
  sh -c 'rm -rf /data/* && tar -C /data -xzf /backup/files-data-YYYY-MM-DD.tar.gz'
docker compose start files-public files-admin
```

The volume name is derived from the Compose project directory. Confirm it with
`docker volume ls`.

## 9. Upgrades and rollback

```bash
# set FILES_IMAGE=ghcr.io/rogerbergling/files:v0.4.0 (or a digest) in .env
docker compose pull
docker compose up -d
docker compose ps
```

Rollback is the same with the previous tag/digest. Schema versioning is simple:
the current index is version 1. A future version should be applied only after a
backup.

## 10. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Admin container exits immediately | `ADMIN_PASSWORD_HASH` / `ADMIN_PASSWORD` or `ADMIN_SESSION_SECRET` missing; check `docker compose logs files-admin`. |
| `400 Bad Request` on admin | The browser's host is not in `ADMIN_TRUSTED_HOSTS`. Add the LAN IP or hostname. |
| `403 Admin access is limited to the local network` | The source address is outside `ADMIN_ALLOWED_NETWORKS`. Add the LAN CIDR, or use an SSH tunnel. |
| Admin login says too many attempts | Wait for `ADMIN_LOGIN_WINDOW_SECONDS` or restart the admin (the limiter is in memory). |
| Public page is empty | No enabled files yet, or the admin has not run to create the index. Check `docker compose logs files-admin`. |
| `413 Request body too large` | Raise `MAX_UPLOAD_BYTES` (and the HAProxy body limit, if set). |
| Upload says the store could not be written | Volume ownership/permissions. The named volume should be UID 1000; a bind mount must be `chown 1000:1000`. |
| GHCR pull denied | Log in with a token that has `read:packages`, or make the package public. |
| `all predefined address pools have been fully subnetted` | Docker has exhausted its default bridge pool. The Compose file now uses explicit subnets. Pick three unused `/24` ranges in `.env` (`FILES_PUBLIC_SUBNET`, `FILES_ADMIN_SUBNET`, `FILES_LOCAL_SUBNET`), then `docker compose down && docker compose up -d`. Inspect current ranges with `docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'`. |
| HAProxy 503 | The public container is not healthy; `docker compose ps` and `curl 127.0.0.1:8000/healthz`. |

## 11. What not to do

- Do not expose `8081` through HAProxy, a router port-forward, or a public
  reverse proxy.
- Do not bind either app to `0.0.0.0` on the host.
- Do not put secrets in the repository or in the data volume. Files are stored
  unencrypted.
- Do not rely on disabling a file as deletion; remove it if it must be erased.
- Do not run multiple admin workers without adding cross-process locking beyond
  the supplied file lock and rethinking the in-memory login limiter.
