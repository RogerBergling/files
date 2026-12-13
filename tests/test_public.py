from __future__ import annotations

import hashlib
from pathlib import Path

from starlette.testclient import TestClient

from app.config import PublicSettings
from app.public import create_app
from app.store import FileRecord, FileStore, new_id, utc_now


def seed_file(store: FileStore, name: str, body: bytes, *, enabled: bool = True) -> FileRecord:
    store.ensure_layout()
    record = FileRecord(
        id=new_id(),
        name=name,
        size=len(body),
        sha256=hashlib.sha256(body).hexdigest(),
        created_at=utc_now(),
        enabled=enabled,
    )
    (store.files_dir / record.id).write_bytes(body)
    store.add_records([record])
    return record


def test_empty_shelf(public_client: TestClient):
    response = public_client.get("/")
    assert response.status_code == 200
    assert "The shelf is empty" in response.text
    assert "Content-Security-Policy" in response.headers
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_public_lists_only_enabled_files(public_client: TestClient, data_dir: Path):
    store = FileStore(data_dir)
    visible = seed_file(store, "visible.txt", b"visible")
    seed_file(store, "hidden.txt", b"hidden", enabled=False)

    response = public_client.get("/")
    assert response.status_code == 200
    assert "visible.txt" in response.text
    assert "hidden.txt" not in response.text
    assert f"/f/{visible.id}" in response.text
    assert "1 shown" in response.text


def test_download_is_attachment_and_octet_stream(public_client: TestClient, data_dir: Path):
    store = FileStore(data_dir)
    record = seed_file(store, "../../report.html", b"<script>alert(1)</script>")

    response = public_client.get(f"/f/{record.id}")
    assert response.status_code == 200
    assert response.content == b"<script>alert(1)</script>"
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["content-disposition"].startswith("attachment;")
    assert "report.html" in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_disabled_file_link_is_404(public_client: TestClient, data_dir: Path):
    store = FileStore(data_dir)
    record = seed_file(store, "private.bin", b"secret", enabled=False)
    response = public_client.get(f"/f/{record.id}")
    assert response.status_code == 404


def test_public_app_is_get_only(public_client: TestClient):
    assert public_client.post("/").status_code == 405
    assert public_client.post("/upload").status_code in {404, 405}
    assert public_client.delete("/").status_code == 405


def test_invalid_id_and_health(public_client: TestClient):
    assert public_client.get("/f/not-an-id").status_code == 404
    health = public_client.get("/healthz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}


def test_public_store_is_read_only(public_client: TestClient):
    assert public_client.app.state.store.read_only is True
    assert public_client.get("/healthz").json()["status"] == "ok"


def test_search_query(public_client: TestClient, data_dir: Path):
    store = FileStore(data_dir)
    seed_file(store, "alpha.txt", b"a")
    seed_file(store, "beta.txt", b"b")
    response = public_client.get("/?q=alpha")
    assert "alpha.txt" in response.text
    assert "beta.txt" not in response.text


def test_public_renders_without_index(public_settings: PublicSettings):
    # No admin has ever started: /data may not exist yet. The public side must
    # fail soft with an empty shelf, not crash.
    with TestClient(create_app(public_settings)) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert "The shelf is empty" in response.text
