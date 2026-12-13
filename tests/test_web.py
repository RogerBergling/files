from __future__ import annotations

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from app.web import BodySizeLimitMiddleware, content_disposition


async def read_body(request: Request):
    await request.body()
    return PlainTextResponse("ok")


def limited_app(max_bytes: int = 10):
    return BodySizeLimitMiddleware(
        Starlette(routes=[Route("/", read_body, methods=["POST"])]),
        max_bytes=max_bytes,
    )


def test_body_limit_accepts_small_body():
    with TestClient(limited_app()) as client:
        assert client.post("/", content=b"12345").status_code == 200


def test_body_limit_rejects_declared_oversize():
    with TestClient(limited_app()) as client:
        assert client.post("/", content=b"x" * 20).status_code == 413


def test_body_limit_rejects_chunked_oversize():
    def chunks():
        yield b"x" * 8
        yield b"x" * 8

    with TestClient(limited_app()) as client:
        assert client.post("/", content=chunks()).status_code == 413


def test_content_disposition_header_is_stripped_of_controls():
    header = content_disposition('bad"\r\nX-Injected: yes;.txt')
    assert "\r" not in header
    assert "\n" not in header
    assert header.startswith("attachment;")
    assert "filename*=UTF-8''" in header


def test_content_disposition_handles_unicode_and_empty():
    unicode_header = content_disposition("résumé.pdf")
    assert "filename*=UTF-8''r%C3%A9sum%C3%A9.pdf" in unicode_header
    empty_header = content_disposition("")
    assert 'filename="download"' in empty_header
