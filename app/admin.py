"""Local-network administration application.

Serves the login page, upload form, visibility toggles, deletes and operator
downloads. It is a different ASGI app from the public site, listens on a
different port, and is never routed to by the supplied HAProxy example.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import os
import secrets
import tempfile
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartException
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import APP_NAME, APP_VERSION, AdminSettings, load_admin_settings
from app.passwords import verify_password
from app.store import (
    FileRecord,
    FileStore,
    FileTooLarge,
    FolderNotEmpty,
    InvalidName,
    NotFound,
    StoreError,
    format_bytes,
    new_id,
    sanitize_filename,
    sanitize_note,
    sanitize_relative_file_path,
    utc_now,
)
from app.web import (
    STATIC_DIR,
    AdminNetworkGuard,
    BodySizeLimitMiddleware,
    SameOriginMiddleware,
    SecurityHeadersMiddleware,
    content_disposition,
    render_error,
    template_context,
    templates,
)

logger = logging.getLogger("files.admin")

COOKIE_NAME_SECURE = "__Host-files_admin"
COOKIE_NAME_PLAIN = "files_admin_session"


class CsrfError(ValueError):
    pass


@dataclass
class StagedUpload:
    temp_path: Path
    name: str
    folder_parts: tuple[str, ...]
    size: int
    sha256: str


class LoginLimiter:
    """Small in-memory per-IP failed-login limiter.

    The admin port is LAN-only; this exists so a compromised LAN device cannot
    quietly brute-force a weak password. It resets on restart, which is
    acceptable because a restart also clears nothing else sensitive.
    """

    def __init__(self, *, max_attempts: int, window_seconds: int):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            attempts = self._failures.get(key)
            if not attempts:
                return 0
            cutoff = now - self.window_seconds
            while attempts and attempts[0] < cutoff:
                attempts.popleft()
            if not attempts:
                self._failures.pop(key, None)
                return 0
            if len(attempts) < self.max_attempts:
                return 0
            return max(1, math.ceil(attempts[0] + self.window_seconds - now))

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            attempts = self._failures.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while attempts and attempts[0] < cutoff:
                attempts.popleft()
            attempts.append(now)
            if len(self._failures) > 2048:
                for stale_key in [k for k, v in self._failures.items() if not v][:512]:
                    self._failures.pop(stale_key, None)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def create_app(settings: AdminSettings | None = None) -> FastAPI:
    settings = settings or load_admin_settings()
    store = FileStore(settings.data_dir)
    session_tag = hmac.new(
        settings.admin_session_secret.encode("utf-8"),
        f"files-admin:{settings.admin_password_hash}".encode(),
        hashlib.sha256,
    ).hexdigest()
    limiter = LoginLimiter(
        max_attempts=settings.login_max_attempts,
        window_seconds=settings.login_window_seconds,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        os.umask(0o027)
        store.ensure_layout()
        removed = store.cleanup_temp()
        if removed:
            logger.info("removed %s stale upload temp file(s)", removed)
        logger.info("admin started (data=%s)", settings.data_dir)
        yield

    app = FastAPI(
        title=f"{APP_NAME} — admin",
        version=APP_VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.store = store
    app.state.limiter = limiter

    # Added inner-to-outer; the network guard is outermost.
    if settings.admin_trusted_hosts:
        app.add_middleware(
            TrustedHostMiddleware, allowed_hosts=list(settings.admin_trusted_hosts)
        )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)
    app.add_middleware(
        SameOriginMiddleware, configured_base_url=settings.admin_base_url
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.admin_session_secret,
        session_cookie=COOKIE_NAME_SECURE if settings.admin_https else COOKIE_NAME_PLAIN,
        max_age=settings.session_hours * 3600,
        same_site="strict",
        https_only=settings.admin_https,
        path="/",
    )
    app.add_middleware(SecurityHeadersMiddleware, https=settings.admin_https, private=True)
    app.add_middleware(AdminNetworkGuard, networks=settings.admin_allowed_networks)

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def is_authenticated(request: Request) -> bool:
        if not request.session.get("auth"):
            return False
        tag = request.session.get("tag")
        return isinstance(tag, str) and hmac.compare_digest(tag, session_tag)

    def csrf_token(request: Request) -> str:
        token = request.session.get("csrf")
        if not isinstance(token, str) or len(token) < 32:
            token = secrets.token_urlsafe(32)
            request.session["csrf"] = token
        return token

    def require_csrf(request: Request, token: str | None) -> None:
        expected = request.session.get("csrf")
        if (
            not isinstance(expected, str)
            or not isinstance(token, str)
            or not token
            or not hmac.compare_digest(expected, token)
        ):
            raise CsrfError("invalid CSRF token")

    def require_admin(request: Request) -> None:
        if not is_authenticated(request):
            request.session.clear()
            raise HTTPException(status_code=303, headers={"location": "/login"})

    def client_key(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def admin_error(
        request: Request, *, title: str, message: str, status_code: int
    ):
        authed = is_authenticated(request)
        return render_error(
            request,
            title=title,
            message=message,
            status_code=status_code,
            theme=settings.theme,
            authenticated=authed,
            csrf=csrf_token(request) if authed else "",
            brand_subtitle="Local administration",
            is_admin=True,
        )

    def admin_response(request: Request, *, status_code: int = 200, **extra: object):
        context = template_context(
            request,
            theme=settings.theme,
            authenticated=True,
            brand_subtitle="Local administration",
            is_admin=True,
            csrf=csrf_token(request),
            max_upload_bytes=settings.max_upload_bytes,
            max_upload_human=format_bytes(settings.max_upload_bytes),
            max_files=settings.max_files_per_upload,
            **extra,
        )
        response = templates.TemplateResponse(
            request, "admin/index.html", context, status_code=status_code
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def notice_for(ok: str, err: str, count: int) -> tuple[str, str]:
        if ok == "uploaded":
            noun = "file" if count == 1 else "files"
            return (f"{count} {noun} uploaded and published." if count else "Upload complete.", "")
        if ok == "updated":
            return ("Visibility updated.", "")
        if ok == "deleted":
            return ("File deleted.", "")
        if ok == "file_updated":
            return ("Note and folder updated.", "")
        if ok == "folder_created":
            return ("Folder created.", "")
        if ok == "folder_renamed":
            return ("Folder renamed.", "")
        if ok == "folder_deleted":
            return ("Folder deleted.", "")
        if ok == "folder_moved":
            return ("Folder moved.", "")
        if ok == "folder_protection":
            return ("Folder protection updated.", "")
        if ok == "files_moved":
            return ("Selected files moved.", "")
        errors = {
            "empty": "Choose at least one file to upload.",
            "too_many": f"Too many files. The limit is {settings.max_files_per_upload} per upload.",
            "too_large": f"Upload is too large. The request limit is {format_bytes(settings.max_upload_bytes)}.",
            "store": "The file store could not be written. Check the data volume and permissions.",
            "upload": "The upload failed. No files from that request were published.",
            "folder_invalid": "Enter a folder name, and use a unique name under the selected parent.",
            "folder_missing": "That parent or target folder no longer exists.",
            "folder_not_empty": "Delete or move the folder's contents first.",
            "folder_move_invalid": "A folder cannot be moved into itself or a descendant, or beside a sibling with the same name.",
            "files_required": "Select at least one file to move.",
            "files_missing": "One or more selected files no longer exist.",
            "upload_invalid": "The directory upload contained an invalid or unsafe path.",
        }
        return ("", errors.get(err, ""))

    def admin_redirect(
        folder_id: str | None,
        *,
        ok: str = "",
        err: str = "",
        n: int = 0,
    ) -> RedirectResponse:
        """Redirect back into the active folder when it still exists."""
        target: str | None = None
        if folder_id:
            try:
                store.get_folder(folder_id)
                target = folder_id
            except (NotFound, StoreError):
                target = None
        params: dict[str, str] = {}
        if target:
            params["folder"] = target
        if ok:
            params["ok"] = ok
        if err:
            params["err"] = err
        if n:
            params["n"] = str(n)
        location = "/" + (f"?{urlencode(params)}" if params else "")
        return RedirectResponse(location, status_code=303)

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        if is_authenticated(request):
            return RedirectResponse("/", status_code=303)
        request.session.clear()
        response = templates.TemplateResponse(
            request,
            "admin/login.html",
            template_context(
                request,
                theme=settings.theme,
                csrf=csrf_token(request),
                authenticated=False,
                brand_subtitle="Local administration",
                is_admin=True,
            ),
        )
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.post("/login", response_class=HTMLResponse)
    async def login_submit(
        request: Request,
        password: str = Form(default="", max_length=1024),
        csrf: str = Form(default=""),
    ):
        if is_authenticated(request):
            return RedirectResponse("/", status_code=303)

        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The sign-in form expired. Reload the page and try again.",
                status_code=403,
            )

        key = client_key(request)
        retry_after = limiter.retry_after(key)
        if retry_after:
            response = templates.TemplateResponse(
                request,
                "admin/login.html",
                template_context(
                    request,
                    theme=settings.theme,
                    csrf=csrf_token(request),
                    authenticated=False,
                    brand_subtitle="Local administration",
                    is_admin=True,
                    error=f"Too many failed attempts. Try again in {retry_after} seconds.",
                ),
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            response.headers.setdefault("Cache-Control", "no-store")
            return response

        ok = await run_in_threadpool(
            verify_password, password, settings.admin_password_hash
        )
        if not ok:
            limiter.record_failure(key)
            logger.warning("admin login failed from %s", key)
            await run_in_threadpool(time.sleep, 0.25)
            response = templates.TemplateResponse(
                request,
                "admin/login.html",
                template_context(
                    request,
                    theme=settings.theme,
                    csrf=csrf_token(request),
                    authenticated=False,
                    brand_subtitle="Local administration",
                    is_admin=True,
                    error="Incorrect password.",
                ),
                status_code=401,
            )
            response.headers.setdefault("Cache-Control", "no-store")
            return response

        limiter.reset(key)
        request.session.clear()
        request.session["auth"] = True
        request.session["tag"] = session_tag
        csrf_token(request)
        logger.info("admin login succeeded from %s", key)
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    async def logout(
        request: Request,
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the page and try again.",
                status_code=403,
            )
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(
        request: Request,
        ok: str = "",
        err: str = "",
        n: int = 0,
        folder: str = "",
        _: None = Depends(require_admin),
    ):
        active_id = folder.strip() or None
        try:
            current_folder, child_folders, files = store.folder_contents(
                active_id, public_only=False
            )
            breadcrumbs = store.folder_path(active_id) if active_id else ()
            records = store.all_files(use_cache=False)
            stats = store.stats()
            folder_tree, folder_flat = store.folder_options(use_cache=False)
        except NotFound:
            return admin_error(
                request,
                title="Folder not found",
                message="That folder no longer exists. Return to the root library.",
                status_code=404,
            )
        except StoreError:
            logger.exception("admin could not read the file index")
            return admin_error(
                request,
                title="File store unavailable",
                message="The data volume is missing or the index is unreadable.",
                status_code=503,
            )
        folder_labels: dict[str | None, str] = {None: "Root"}
        folder_labels.update({folder.id: label for folder, _, label in folder_tree})
        folder_rows = []
        for folder_record, depth, label in folder_flat:
            direct = [
                record for record in records if record.folder_id == folder_record.id
            ]
            blocked = store.folder_descendant_ids(
                folder_record.id, include_self=True
            )
            move_tree = [
                option for option in folder_tree if option[0].id not in blocked
            ]
            folder_rows.append(
                {
                    "folder": folder_record,
                    "depth": depth,
                    "label": label,
                    "file_count": len(direct),
                    "enabled": sum(1 for record in direct if record.enabled),
                    "effective_protected": store.folder_is_protected(folder_record.id),
                    "move_tree": move_tree,
                }
            )
        notice, error = notice_for(ok, err, max(0, min(n, 10000)))
        return admin_response(
            request,
            files=files,
            current_folder=current_folder,
            breadcrumbs=breadcrumbs,
            child_folders=child_folders,
            active_folder_id=current_folder.id if current_folder else "",
            folder_tree=folder_tree,
            folder_rows=folder_rows,
            folder_labels=folder_labels,
            stats=stats,
            notice=notice,
            error=error,
        )

    @app.post("/upload")
    async def upload(
        request: Request,
        _: None = Depends(require_admin),
    ):
        staged: list[StagedUpload] = []
        current_temp: Path | None = None
        published: list[str] = []
        return_folder = ""
        form = None

        def cleanup_staged() -> None:
            if current_temp:
                _safe_unlink(current_temp)
            for item in staged:
                _safe_unlink(item.temp_path)
            for file_id in published:
                _safe_unlink(store.object_path(file_id))

        try:
            try:
                form = await request.form(
                    max_files=settings.max_files_per_upload + 1,
                    max_fields=8,
                    max_part_size=64 * 1024,
                )
            except (MultiPartException, StarletteHTTPException):
                logger.warning("multipart upload rejected from %s", client_key(request))
                return admin_redirect(None, err="too_many")
            except Exception:
                logger.exception("multipart parse failed")
                return admin_redirect(None, err="upload")

            try:
                require_csrf(request, form.get("csrf"))
            except CsrfError:
                return admin_error(
                    request,
                    title="Request rejected",
                    message="The upload form expired. Reload the admin page and try again.",
                    status_code=403,
                )
            raw_return = form.get("return_folder")
            return_folder = raw_return.strip() if isinstance(raw_return, str) else ""

            uploads = [
                (key, value)
                for key, value in form.multi_items()
                if key in {"files", "directory"}
                and isinstance(value, StarletteUploadFile)
                and (value.filename or "").strip()
            ]
            if not uploads:
                return admin_redirect(return_folder, err="empty")
            if len(uploads) > settings.max_files_per_upload:
                return admin_redirect(return_folder, err="too_many")

            raw_folder = form.get("folder_id")
            folder_id = raw_folder.strip() if isinstance(raw_folder, str) else ""
            target_folder = folder_id or None
            if target_folder is not None:
                try:
                    store.get_folder(target_folder)
                except NotFound:
                    return admin_redirect(return_folder, err="folder_missing")
            raw_note = form.get("note")
            note = sanitize_note(raw_note if isinstance(raw_note, str) else "")

            publish = "publish" in form
            total_bytes = 0

            for field_name, upload_file in uploads:
                try:
                    if field_name == "directory":
                        folder_parts, name = sanitize_relative_file_path(
                            upload_file.filename
                        )
                    else:
                        folder_parts, name = (), sanitize_filename(upload_file.filename)
                except InvalidName:
                    await upload_file.close()
                    raise
                fd, temp_name = tempfile.mkstemp(prefix="upload-", dir=store.tmp_dir)
                current_temp = Path(temp_name)
                digest = hashlib.sha256()
                size = 0
                try:
                    with os.fdopen(fd, "wb") as handle:
                        while True:
                            chunk = await upload_file.read(1024 * 1024)
                            if not chunk:
                                break
                            size += len(chunk)
                            total_bytes += len(chunk)
                            if total_bytes > settings.max_upload_bytes:
                                raise FileTooLarge("upload exceeds configured limit")
                            digest.update(chunk)
                            handle.write(chunk)
                        handle.flush()
                        os.fsync(handle.fileno())
                except FileTooLarge:
                    _safe_unlink(current_temp)
                    current_temp = None
                    raise
                except Exception:
                    _safe_unlink(current_temp)
                    current_temp = None
                    raise
                finally:
                    await upload_file.close()

                staged.append(
                    StagedUpload(
                        temp_path=current_temp,
                        name=name,
                        folder_parts=folder_parts,
                        size=size,
                        sha256=digest.hexdigest(),
                    )
                )
                current_temp = None

            folder_paths = {item.folder_parts for item in staged if item.folder_parts}
            folder_ids = store.ensure_folder_paths(target_folder, folder_paths)
            created_at = utc_now()
            records: list[tuple[Path, FileRecord]] = []
            for item in staged:
                folder = folder_ids.get(item.folder_parts, target_folder)
                records.append(
                    (
                        item.temp_path,
                        FileRecord(
                            id=new_id(),
                            name=item.name,
                            size=item.size,
                            sha256=item.sha256,
                            created_at=created_at,
                            enabled=publish,
                            folder_id=folder,
                            note=note,
                        ),
                    )
                )

            for temp_path, record in records:
                store.finalize_upload(temp_path, record.id)
                published.append(record.id)
            store.add_records([record for _, record in records])
            logger.info("admin uploaded %s file(s), published=%s", len(records), publish)
            return admin_redirect(
                target_folder, ok="uploaded", n=len(records)
            )
        except InvalidName:
            cleanup_staged()
            return admin_redirect(return_folder, err="upload_invalid")
        except FileTooLarge:
            cleanup_staged()
            return admin_redirect(return_folder, err="too_large")
        except (StoreError, OSError):
            logger.exception("upload failed")
            cleanup_staged()
            return admin_redirect(return_folder, err="store")
        except Exception:
            logger.exception("unexpected upload failure")
            cleanup_staged()
            return admin_redirect(return_folder, err="upload")
        finally:
            for item in staged:
                _safe_unlink(item.temp_path)
            if form is not None:
                try:
                    await form.close()
                except Exception:
                    logger.debug("could not close multipart form", exc_info=True)

    @app.post("/folders")
    async def create_folder(
        request: Request,
        name: str = Form(default="", max_length=200),
        parent_id: str = Form(default=""),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        parent = parent_id.strip() or None
        try:
            folder = store.create_folder(name, parent)
        except InvalidName:
            return admin_redirect(return_folder, err="folder_invalid")
        except NotFound:
            return admin_redirect(return_folder, err="folder_missing")
        except StoreError:
            logger.exception("could not create folder")
            return admin_redirect(return_folder, err="store")
        logger.info("admin created folder %s (%s)", folder.id, folder.name)
        return admin_redirect(parent, ok="folder_created")

    @app.post("/folders/{folder_id}/rename")
    async def rename_folder(
        request: Request,
        folder_id: str,
        name: str = Form(default="", max_length=200),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            folder = store.rename_folder(folder_id, name)
        except InvalidName:
            return admin_redirect(return_folder, err="folder_invalid")
        except NotFound:
            return admin_redirect(return_folder, err="folder_missing")
        except StoreError:
            logger.exception("could not rename folder")
            return admin_redirect(return_folder, err="store")
        logger.info("admin renamed folder %s (%s)", folder.id, folder.name)
        return admin_redirect(return_folder, ok="folder_renamed")

    @app.post("/folders/{folder_id}/move")
    async def move_folder(
        request: Request,
        folder_id: str,
        parent_id: str = Form(default=""),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            folder = store.move_folder(folder_id, parent_id.strip() or None)
        except InvalidName:
            return admin_redirect(return_folder, err="folder_move_invalid")
        except NotFound:
            return admin_redirect(return_folder, err="folder_missing")
        except StoreError:
            logger.exception("could not move folder")
            return admin_redirect(return_folder, err="store")
        logger.info("admin moved folder %s (%s)", folder.id, folder.name)
        return admin_redirect(return_folder, ok="folder_moved")

    @app.post("/folders/{folder_id}/protection")
    async def set_folder_protection(
        request: Request,
        folder_id: str,
        protected: str | None = Form(default=None),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            folder = store.set_folder_protected(folder_id, protected is not None)
        except NotFound:
            return admin_redirect(return_folder, err="folder_missing")
        except StoreError:
            logger.exception("could not update folder protection")
            return admin_redirect(return_folder, err="store")
        logger.info(
            "admin set folder %s (%s) protected=%s",
            folder.id,
            folder.name,
            folder.protected,
        )
        return admin_redirect(return_folder, ok="folder_protection")

    @app.post("/folders/{folder_id}/delete")
    async def delete_folder(
        request: Request,
        folder_id: str,
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            folder = store.delete_folder(folder_id)
        except FolderNotEmpty:
            return admin_redirect(return_folder, err="folder_not_empty")
        except NotFound:
            return admin_redirect(return_folder, err="folder_missing")
        except StoreError:
            logger.exception("could not delete folder")
            return admin_redirect(return_folder, err="store")
        logger.info("admin deleted folder %s (%s)", folder.id, folder.name)
        return admin_redirect(return_folder, ok="folder_deleted")

    @app.post("/files/{file_id}/edit")
    async def edit_file(
        request: Request,
        file_id: str,
        note: str = Form(default="", max_length=500),
        folder_id: str = Form(default=""),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        target_folder = folder_id.strip() or None
        try:
            record = store.update_file(
                file_id, folder_id=target_folder, note=note
            )
        except NotFound:
            return admin_error(
                request,
                title="File or folder not found",
                message="The file or the selected folder no longer exists. Return to the library.",
                status_code=404,
            )
        logger.info("admin updated file %s", record.id)
        return admin_redirect(target_folder, ok="file_updated")

    @app.post("/files/bulk-move")
    async def bulk_move_files(
        request: Request,
        _: None = Depends(require_admin),
    ):
        form = None
        try:
            form = await request.form(max_files=0, max_fields=300)
            try:
                require_csrf(request, form.get("csrf"))
            except CsrfError:
                return admin_error(
                    request,
                    title="Request rejected",
                    message="The form expired. Reload the admin page and try again.",
                    status_code=403,
                )
            raw_return = form.get("return_folder")
            return_folder = raw_return.strip() if isinstance(raw_return, str) else ""
            file_ids = [
                value
                for key, value in form.multi_items()
                if key == "file_ids" and isinstance(value, str)
            ]
            if not file_ids:
                return admin_redirect(return_folder, err="files_required")
            raw_folder = form.get("folder_id")
            target_folder = (
                raw_folder.strip() if isinstance(raw_folder, str) else ""
            ) or None
            if target_folder is not None:
                try:
                    store.get_folder(target_folder)
                except NotFound:
                    return admin_redirect(return_folder, err="folder_missing")
            try:
                moved = store.move_files(file_ids, target_folder)
            except NotFound:
                return admin_redirect(return_folder, err="files_missing")
            except InvalidName:
                return admin_redirect(return_folder, err="files_required")
            logger.info("admin moved %s file(s) to %s", len(moved), target_folder or "root")
            return admin_redirect(target_folder, ok="files_moved")
        finally:
            if form is not None:
                try:
                    await form.close()
                except Exception:
                    logger.debug("could not close bulk form", exc_info=True)

    @app.post("/files/{file_id}/toggle")
    async def toggle_visibility(
        request: Request,
        file_id: str,
        enabled: str | None = Form(default=None),
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            store.set_enabled(file_id, enabled is not None)
        except NotFound:
            return admin_error(
                request,
                title="File not found",
                message="That file no longer exists. Return to the library.",
                status_code=404,
            )
        return admin_redirect(return_folder, ok="updated")

    @app.post("/files/{file_id}/delete")
    async def delete_file(
        request: Request,
        file_id: str,
        return_folder: str = Form(default=""),
        csrf: str = Form(default=""),
        _: None = Depends(require_admin),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return admin_error(
                request,
                title="Request rejected",
                message="The form expired. Reload the admin page and try again.",
                status_code=403,
            )
        try:
            record = store.delete(file_id)
        except NotFound:
            return admin_error(
                request,
                title="File not found",
                message="That file no longer exists. Return to the library.",
                status_code=404,
            )
        logger.info("admin deleted file %s (%s)", record.id, record.name)
        return admin_redirect(return_folder, ok="deleted")

    @app.get("/f/{file_id}")
    async def admin_download(
        request: Request,
        file_id: str,
        _: None = Depends(require_admin),
    ):
        try:
            record = store.get(file_id, include_disabled=True)
            path = store.verify_object(record)
        except (NotFound, StoreError):
            return admin_error(
                request,
                title="File not found",
                message="The object is missing or does not match the index.",
                status_code=404,
            )
        headers = {
            "Content-Disposition": content_disposition(record.name),
            "Cache-Control": "private, no-store",
            "X-Robots-Tag": "noindex, nofollow",
        }
        return FileResponse(path, media_type="application/octet-stream", headers=headers)

    @app.get("/healthz")
    async def healthz():
        try:
            store.all_files(use_cache=False)
        except StoreError:
            return JSONResponse(
                {"status": "error", "version": APP_VERSION},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        writable = os.access(store.root, os.W_OK | os.X_OK)
        return JSONResponse(
            {"status": "ok" if writable else "read-only", "version": APP_VERSION},
            status_code=200 if writable else 503,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 303:
            return RedirectResponse("/login", status_code=303)
        return admin_error(
            request,
            title="Not found" if exc.status_code in {404, 405} else "Request failed",
            message="That page does not exist." if exc.status_code in {404, 405} else "The request could not be completed.",
            status_code=exc.status_code,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return admin_error(
            request,
            title="Invalid request",
            message="The request was not valid.",
            status_code=400,
        )

    @app.exception_handler(500)
    async def server_error(request: Request, exc: Exception):
        logger.exception("unhandled admin error")
        return admin_error(
            request,
            title="Something went wrong",
            message="The request could not be completed.",
            status_code=500,
        )

    return app
