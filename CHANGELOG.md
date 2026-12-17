# Changelog

## 0.4.0 — 2026-12-17

- Add per-folder **Protected** toggle in the admin. Protection is inherited by
  subfolders and all files inside.
- Public site shows a locked folder card for protected folders and hides folder
  contents, file names, notes and download links until unlocked.
- Shared protected-section password configured in the public app's `.env` via
  `PROTECTED_PASSWORD_HASH` (preferred) or `PROTECTED_PASSWORD`; scrypt hash,
  per-IP unlock throttling, signed session cookie, CSRF and same-origin checks.
- Protected-file downloads return 404 until the section is unlocked.
- Add a Lock section button; changing the password invalidates existing unlock
  sessions.
- Add protected-folder tests and admin protection-toggle tests.
- Dropdowns in admin preserve the active folder after protection changes.

## 0.3.0 — 2026-12-13

- Admin library is now a folder browser with Root / folder / subfolder
  breadcrumbs and child-folder cards.
- The file list shows only the active folder's direct files instead of every
  file on the server.
- Upload target and new-folder parent default to the active folder.
- Toggle, delete, upload, bulk-move, file-edit and folder actions return to the
  relevant active folder.
- Folder management rows highlight the active folder and have an Open action.
- Added admin browsing and active-folder redirect tests.
- Give the Compose bridge networks explicit configurable subnets
  (`FILES_PUBLIC_SUBNET`, `FILES_ADMIN_SUBNET`, `FILES_LOCAL_SUBNET`) so a host
  with an exhausted Docker default address pool can still start the stack.
- Document the `all predefined address pools have been fully subnetted` failure
  and the inspection/override procedure.

## 0.2.1 — 2026-12-13

- Security review of the public application and deployment path. No Critical or
  High code findings; residual risks documented in
  `docs/security-review-2026-12-13.md`.
- Harden Content-Disposition generation against control-character/header
  injection.
- Enforce the request-body limit on chunked bodies, not only Content-Length.
- Add adversarial tests for host validation, symlink objects, unsafe indexes,
  XSS escaping, header injection, read-only writes and Range downloads.
- Add Ruff security rules and Bandit to CI.
- Add a loopback-only example Compose file, example-file guide and refreshed
  user/admin screenshots.

## 0.2.0 — 2026-12-13

- Upload a whole directory from the admin form. Subfolders are recreated under
  the selected target folder, with path validation and a 16-level depth limit.
- Multiple files and directory files can be uploaded in one request.
- Bulk-select files in the admin library and move them to any folder.
- Move folders to a new parent from the folder list, with cycle and
  duplicate-sibling protection.
- Raise the default per-request file count to 200 for directory imports.
- Add directory/bulk/move controls to the tests and refresh the screenshots.

## 0.1.0 — 2026-12-13

Initial release. MIT licensed.

- Public, GET-only download shelf with nested folder browsing, search,
  per-file notes, copy-link and light/dark theme toggle.
- Separate local-network admin app with password login, CSRF protection,
  per-IP login throttling, nested folder creation/rename/delete, multi-file
  upload into a chosen folder, per-file note editing and moving, enable/disable
  and delete.
- Read-only public data mount; admin-only writes.
- Versioned, atomic JSON index and random-id object storage with streaming size
  limits and v1 index migration.
- Hardened browser headers and attachment-only downloads.
- Docker/Compose deployment, HAProxy example, .env template, GHCR multi-arch
  release workflow, CI tests, lint, dependency audit and secret scan.
- Original Files icon set and favicon.
