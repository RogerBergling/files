"""Shared web helpers: templates, headers, origin checks and formatting."""

from __future__ import annotations

import ipaddress
import logging
import unicodedata
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import Request
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import APP_NAME, APP_TAGLINE, APP_VERSION
from app.store import format_bytes

logger = logging.getLogger("files")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.globals.update(
    app_name=APP_NAME,
    app_tagline=APP_TAGLINE,
    app_version=APP_VERSION,
)


def _format_date(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value)
    except (ValueError, AttributeError):
        return value
    return parsed.strftime("%d %b %Y, %H:%M UTC")


def _extension(value: str) -> str:
    suffix = Path(value).suffix.lstrip(".").upper()
    if not suffix:
        return "FILE"
    if len(suffix) > 6:
        return "FILE"
    if not all(character.isalnum() or character in "+-_" for character in suffix):
        return "FILE"
    return suffix


templates.env.filters["filesize"] = format_bytes
templates.env.filters["datefmt"] = _format_date
templates.env.filters["fileext"] = _extension


def template_context(request: Request, *, theme: str, **extra: object) -> dict[str, object]:
    context: dict[str, object] = {
        "request": request,
        "theme": theme,
        "current_year": datetime.now().year,
    }
    context.update(extra)
    return context


def security_headers(response: Response, *, https: bool) -> Response:
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "base-uri 'none'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "manifest-src 'self'; "
        "worker-src 'none'",
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    # same-origin, not no-referrer: Chromium sends Origin: null on form POSTs
    # under no-referrer, which makes a strict origin check reject genuine
    # same-origin submissions. same-origin still never leaks to another site.
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    if https:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000"
        )
    try:
        del response.headers["server"]
    except KeyError:
        pass
    return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, *, https: bool, private: bool = False):
        super().__init__(app)
        self.https = https
        self.private = private

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        security_headers(response, https=self.https)
        if self.private:
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
        return response


def normalize_origin(value: str) -> str:
    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    port = parsed.port
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    if default_port and netloc.endswith(f":{port}"):
        netloc = netloc[: -(len(str(port)) + 1)]
    return f"{scheme}://{netloc}".rstrip("/")


class SameOriginMiddleware(BaseHTTPMiddleware):
    """Reject obvious cross-site state changes.

    SameSite=Strict cookies and the per-session CSRF token are the primary
    controls; this is a cheap second layer. Requests without Origin
    (curl, health checks) are still required to carry the CSRF token.
    """

    def __init__(self, app: ASGIApp, *, configured_base_url: str = ""):
        super().__init__(app)
        self.configured_base_url = configured_base_url

    async def dispatch(self, request: Request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
                return PlainTextResponse("Cross-site request rejected.", status_code=403)
            origin = request.headers.get("origin")
            # Some browsers send "Origin: null" for legitimate same-origin
            # form posts (sandboxed contexts, legacy referrer policies). The
            # per-session CSRF token is still mandatory, so null is not a
            # bypass; every non-null origin is compared exactly.
            if origin and origin.lower() != "null":
                expected_origins: set[str] = set()
                if self.configured_base_url:
                    expected_origins.add(normalize_origin(self.configured_base_url))
                host = request.headers.get("host", "")
                if host:
                    expected_origins.add(
                        normalize_origin(f"{request.url.scheme}://{host}")
                    )
                if normalize_origin(origin) not in expected_origins:
                    return PlainTextResponse("Cross-site request rejected.", status_code=403)
        return await call_next(request)


class BodySizeLimitMiddleware:
    """Reject oversized request bodies, including chunked bodies.

    Content-Length gives a cheap early rejection. The wrapped ``receive``
    enforces the same ceiling while bytes arrive, so omitting or lying about
    Content-Length cannot spool an unbounded multipart body to disk. The
    inner Starlette exception middleware turns the raised 413 into a normal
    response for both JSON and HTML apps.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                length = int(raw_length)
            except ValueError:
                response = PlainTextResponse("Invalid Content-Length", status_code=400)
                await response(scope, receive, send)
                return
            if length > self.max_bytes:
                response = PlainTextResponse("Request body too large", status_code=413)
                await response(scope, receive, send)
                return

        received = 0

        async def limited_receive() -> dict:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise StarletteHTTPException(
                        status_code=413, detail="Request body too large"
                    )
            return message

        await self.app(scope, limited_receive, send)


class AdminNetworkGuard:
    """Defence in depth on top of the Compose LAN-only port binding."""

    def __init__(self, app: ASGIApp, *, networks):
        self.app = app
        self.networks = networks

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and self.networks:
            client = scope.get("client")
            host = client[0] if client else ""
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                # TestClient and unix-socket deployments have no IP. The
                # production bind is an IP socket, so this does not weaken the
                # deployed path.
                allowed = True
            else:
                allowed = any(address in network for network in self.networks)
            if not allowed:
                logger.warning("admin access denied for %s", host or "unknown")
                response = PlainTextResponse("Admin access is limited to the local network.", status_code=403)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def content_disposition(filename: str) -> str:
    """Build an attachment header safe for arbitrary display filenames.

    Index validation already rejects control characters, but this function is
    also the last line of defence: strip CR/LF and other non-printable ASCII
    from the quoted fallback, then percent-encode the full Unicode name in
    ``filename*``.
    """
    fallback = (
        unicodedata.normalize("NFKD", filename)
        .encode("ascii", "ignore")
        .decode("ascii")
    )
    fallback = "".join(
        character
        for character in fallback
        if 0x20 <= ord(character) < 0x7F
    )
    fallback = fallback.replace("\\", "_").replace('"', "_").replace(";", "_").strip()
    if not fallback:
        fallback = "download"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"


def render_error(
    request: Request,
    *,
    title: str,
    message: str,
    status_code: int,
    theme: str,
    authenticated: bool = False,
    csrf: str = "",
    brand_subtitle: str = "",
    is_admin: bool = False,
):
    response = templates.TemplateResponse(
        request,
        "error.html",
        template_context(
            request,
            theme=theme,
            title=title,
            message=message,
            status_code=status_code,
            authenticated=authenticated,
            csrf=csrf,
            brand_subtitle=brand_subtitle,
            is_admin=is_admin,
        ),
        status_code=status_code,
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response
