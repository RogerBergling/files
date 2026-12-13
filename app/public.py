"""Public, internet-facing application.

This app has exactly one job: list enabled files and stream them for download.
It has no upload, delete, login or admin routes. In the supplied Compose
deployment its container also mounts ``/data`` read-only.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import APP_NAME, APP_VERSION, PublicSettings, load_public_settings
from app.store import FileStore, NotFound, StoreError
from app.web import (
    STATIC_DIR,
    SecurityHeadersMiddleware,
    content_disposition,
    render_error,
    template_context,
    templates,
)

logger = logging.getLogger("files.public")


def create_app(settings: PublicSettings | None = None) -> FastAPI:
    settings = settings or load_public_settings()
    store = FileStore(settings.data_dir, read_only=True)

    app = FastAPI(
        title=f"{APP_NAME} — public",
        version=APP_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.store = store

    # Middleware is added inner-to-outer. SecurityHeaders must be outermost so
    # even TrustedHost rejections carry the hardening headers.
    if settings.trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.trusted_hosts))
    app.add_middleware(SecurityHeadersMiddleware, https=settings.https)

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def cache_control(response):
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    def render_browse(request: Request, folder_id: str | None, q: str):
        try:
            current, folders, files = store.folder_contents(
                folder_id, public_only=True
            )
            all_records = store.public_files(use_cache=True)
            breadcrumbs = store.folder_path(folder_id) if folder_id else ()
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

        if folder_id is None:
            total_count = len(all_records)
            total_bytes = sum(record.size for record in all_records)
            latest = all_records[0].created_at if all_records else ""
        else:
            subtree_files = store.files_in_subtree(folder_id, public_only=True)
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
            ),
        )
        return cache_control(response)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request, q: str = ""):
        return render_browse(request, None, q)

    @app.get("/folder/{folder_id}", response_class=HTMLResponse)
    async def folder_view(request: Request, folder_id: str, q: str = ""):
        return render_browse(request, folder_id, q)

    @app.get("/f/{file_id}")
    async def download(request: Request, file_id: str):
        try:
            record = store.get(file_id, include_disabled=False)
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
            "User-agent: *\nAllow: /\nDisallow: /f/\n",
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
