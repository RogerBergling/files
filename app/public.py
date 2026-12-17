"""Public, internet-facing application.

This app lists enabled files, supports optional password-protected folders and
streams downloads. It has no upload, delete or admin routes, and its file store
is read-only. The only state it ever changes is the visitor's signed session
cookie for unlocking a protected folder.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import secrets
import threading
import time
from collections import deque

from fastapi import FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import APP_NAME, APP_VERSION, PublicSettings, load_public_settings
from app.passwords import verify_password
from app.store import FileStore, FolderRecord, NotFound, StoreError
from app.web import (
    STATIC_DIR,
    BodySizeLimitMiddleware,
    SameOriginMiddleware,
    SecurityHeadersMiddleware,
    content_disposition,
    render_error,
    template_context,
    templates,
)

logger = logging.getLogger("files.public")


class CsrfError(ValueError):
    pass


class UnlockLimiter:
    """In-memory per-IP failed-unlock limiter for the protected section."""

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


def _session_secret(password_hash: str) -> str:
    if not password_hash:
        # No password configured means no unlock is possible; a random secret
        # just keeps SessionMiddleware configured without a shared constant.
        return secrets.token_hex(32)
    return hmac.new(
        password_hash.encode("utf-8"),
        b"files-protected-session-v1",
        hashlib.sha256,
    ).hexdigest()


def create_app(settings: PublicSettings | None = None) -> FastAPI:
    settings = settings or load_public_settings()
    store = FileStore(settings.data_dir, read_only=True)
    protected_configured = bool(settings.protected_password_hash)
    limiter = UnlockLimiter(
        max_attempts=settings.protected_max_attempts,
        window_seconds=settings.protected_window_seconds,
    )
    session_cookie = "__Host-files_protected" if settings.https else "files_protected"

    app = FastAPI(
        title=f"{APP_NAME} — public",
        version=APP_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.store = store
    app.state.unlock_limiter = limiter

    # Middleware is added inner-to-outer. SecurityHeaders must be outermost so
    # even TrustedHost rejections carry the hardening headers.
    if settings.trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.trusted_hosts))
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=64 * 1024)
    app.add_middleware(
        SameOriginMiddleware, configured_base_url=settings.public_base_url
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=_session_secret(settings.protected_password_hash),
        session_cookie=session_cookie,
        max_age=settings.protected_session_hours * 3600,
        same_site="lax",
        https_only=settings.https,
        path="/",
    )
    app.add_middleware(SecurityHeadersMiddleware, https=settings.https)

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def cache_control(response):
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def is_unlocked(request: Request) -> bool:
        return protected_configured and request.session.get("protected_unlocked") is True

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

    def protected_target(folder_id: str | None) -> FolderRecord | None:
        if not folder_id:
            return None
        try:
            folder = store.get_folder(folder_id)
            return folder if store.folder_is_protected(folder.id) else None
        except (NotFound, StoreError):
            return None

    def render_protected(
        request: Request,
        folder: FolderRecord | None,
        *,
        error: str = "",
        status_code: int = 200,
        retry_after: int = 0,
    ):
        headers = {
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
        }
        if retry_after:
            headers["Retry-After"] = str(retry_after)
        response = templates.TemplateResponse(
            request,
            "public/protected.html",
            template_context(
                request,
                theme=settings.theme,
                brand_subtitle="Public downloads",
                current_folder=folder,
                csrf=csrf_token(request),
                password_configured=protected_configured,
                error=error,
            ),
            status_code=status_code,
            headers=headers,
        )
        return response

    def render_browse(request: Request, folder_id: str | None, q: str):
        unlocked = is_unlocked(request)
        try:
            current = store.get_folder(folder_id) if folder_id is not None else None
            current_protected = (
                store.folder_is_protected(folder_id) if folder_id is not None else False
            )
            if current_protected and not unlocked:
                return render_protected(request, current)

            current, folders, files = store.folder_contents(
                folder_id,
                public_only=True,
                exclude_protected=not unlocked,
            )
            all_records = store.public_files(use_cache=True)
            breadcrumbs = store.folder_path(folder_id) if folder_id else ()
            protected_ids = frozenset() if unlocked else store.protected_folder_ids()
        except NotFound:
            return render_error(
                request,
                title="Folder not found",
                message="That folder does not exist.",
                status_code=404,
                theme=settings.theme,
            )
        except StoreError:
            logger.exception("public index is unavailable")
            return render_error(
                request,
                title="The shelf is unavailable",
                message="The file index could not be read. Please try again shortly.",
                status_code=503,
                theme=settings.theme,
            )

        visible_all = tuple(
            record for record in all_records if record.folder_id not in protected_ids
        )
        if folder_id is None:
            total_count = len(visible_all)
            total_bytes = sum(record.size for record in visible_all)
            latest = visible_all[0].created_at if visible_all else ""
        else:
            subtree_files = tuple(
                record
                for record in store.files_in_subtree(folder_id, public_only=True)
                if record.folder_id not in protected_ids
            )
            total_count = len(subtree_files)
            total_bytes = sum(record.size for record in subtree_files)
            latest = subtree_files[0].created_at if subtree_files else ""

        folder_count = len(folders)
        query = q.strip()[:120]
        if query:
            needle = query.casefold()
            folders = tuple(
                summary
                for summary in folders
                if needle in summary.folder.name.casefold()
            )
            files = tuple(
                record
                for record in files
                if needle in record.name.casefold() or needle in record.note.casefold()
            )

        current_path = "/" if folder_id is None else f"/folder/{folder_id}"
        response = templates.TemplateResponse(
            request,
            "public/index.html",
            template_context(
                request,
                theme=settings.theme,
                brand_subtitle="Public downloads",
                current_folder=current,
                breadcrumbs=breadcrumbs,
                folders=folders,
                folder_count=folder_count,
                files=files,
                total_count=total_count,
                total_bytes=total_bytes,
                latest=latest,
                query=query,
                current_path=current_path,
                current_protected=current_protected,
                protected_unlocked=unlocked,
                csrf=csrf_token(request) if unlocked else "",
            ),
        )
        return cache_control(response)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request, q: str = ""):
        return render_browse(request, None, q)

    @app.get("/folder/{folder_id}", response_class=HTMLResponse)
    async def folder_view(request: Request, folder_id: str, q: str = ""):
        return render_browse(request, folder_id, q)

    @app.post("/unlock", response_class=HTMLResponse)
    async def unlock(
        request: Request,
        password: str = Form(default="", max_length=1024),
        csrf: str = Form(default=""),
        next_folder: str = Form(default=""),
    ):
        folder = protected_target(next_folder.strip())
        if not protected_configured:
            return render_protected(
                request,
                folder,
                error="Protected access is not configured by the operator.",
                status_code=503,
            )
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return render_error(
                request,
                title="Request rejected",
                message="The unlock form expired. Reload the protected folder and try again.",
                status_code=403,
                theme=settings.theme,
            )

        key = request.client.host if request.client else "unknown"
        retry_after = limiter.retry_after(key)
        if retry_after:
            return render_protected(
                request,
                folder,
                error=f"Too many failed attempts. Try again in {retry_after} seconds.",
                status_code=429,
                retry_after=retry_after,
            )

        ok = await run_in_threadpool(
            verify_password, password, settings.protected_password_hash
        )
        if not ok:
            limiter.record_failure(key)
            logger.warning("protected unlock failed from %s", key)
            return render_protected(
                request,
                folder,
                error="Incorrect password.",
                status_code=401,
            )

        limiter.reset(key)
        request.session.clear()
        request.session["protected_unlocked"] = True
        request.session["csrf"] = secrets.token_urlsafe(32)
        logger.info("protected section unlocked from %s", key)
        target = f"/folder/{folder.id}" if folder is not None else "/"
        return RedirectResponse(target, status_code=303)

    @app.post("/lock")
    async def lock(
        request: Request,
        csrf: str = Form(default=""),
        next_folder: str = Form(default=""),
    ):
        try:
            require_csrf(request, csrf)
        except CsrfError:
            return render_error(
                request,
                title="Request rejected",
                message="The lock form expired. Reload the page and try again.",
                status_code=403,
                theme=settings.theme,
            )
        folder = protected_target(next_folder.strip())
        request.session.clear()
        target = f"/folder/{folder.id}" if folder is not None else "/"
        return RedirectResponse(target, status_code=303)

    @app.get("/f/{file_id}")
    async def download(request: Request, file_id: str):
        try:
            record = store.get(file_id, include_disabled=False)
            if (
                record.folder_id is not None
                and store.folder_is_protected(record.folder_id)
                and not is_unlocked(request)
            ):
                raise NotFound("file is in a locked section")
            path = store.verify_object(record)
        except NotFound:
            return render_error(
                request,
                title="File not found",
                message="This file is not available. It may have been removed or disabled.",
                status_code=404,
                theme=settings.theme,
            )
        except StoreError:
            logger.exception("public file object failed verification")
            return render_error(
                request,
                title="File not found",
                message="This file is not available. It may have been removed or disabled.",
                status_code=404,
                theme=settings.theme,
            )

        headers = {
            "Content-Disposition": content_disposition(record.name),
            "Cache-Control": "private, no-cache",
            "X-Robots-Tag": "noindex, nofollow",
        }
        response = FileResponse(
            path,
            media_type="application/octet-stream",
            headers=headers,
        )
        # FileResponse sets the body length and range support. Never let a
        # browser render an uploaded HTML/SVG/JS file inline.
        response.headers["X-Content-Type-Options"] = "nosniff"
        return cache_control(response)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots():
        return PlainTextResponse(
            "User-agent: *\nAllow: /\nDisallow: /f/\nDisallow: /unlock\nDisallow: /lock\n",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @app.get("/healthz")
    async def healthz():
        try:
            store.public_files(use_cache=False)
        except StoreError:
            logger.exception("health check failed")
            return JSONResponse(
                {"status": "error"},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            {"status": "ok"},
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code in {404, 405}:
            return render_error(
                request,
                title="Not found",
                message="That page or file does not exist.",
                status_code=exc.status_code,
                theme=settings.theme,
            )
        return render_error(
            request,
            title="Request failed",
            message="The request could not be completed.",
            status_code=exc.status_code,
            theme=settings.theme,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return render_error(
            request,
            title="Invalid request",
            message="The request was not valid.",
            status_code=400,
            theme=settings.theme,
        )

    @app.exception_handler(500)
    async def server_error(request: Request, exc: Exception):
        logger.exception("unhandled public error")
        return render_error(
            request,
            title="Something went wrong",
            message="The request could not be completed.",
            status_code=500,
            theme=settings.theme,
        )

    return app
