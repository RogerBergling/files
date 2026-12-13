from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.config import PublicSettings
from app.public import create_app
from app.store import FileRecord, FileStore, ReadOnlyStore, new_id, utc_now
from app.web import content_disposition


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


def test_unknown_host_is_rejected(public_client: TestClient):
    response = public_client.get("/", headers={"host": "evil.example"})
    assert response.status_code == 400


def test_public_sets_no_cookies(public_client: TestClient):
    assert "set-cookie" not in public_client.get("/").headers


def test_public_admin_routes_are_absent(public_client: TestClient):
    for path in ("/admin", "/login", "/upload", "/logout", "/folders"):
        assert public_client.get(path).status_code == 404
    assert public_client.post("/login").status_code in {404, 405}
    assert public_client.post("/upload").status_code in {404, 405}


def test_public_store_refuses_writes(public_client: TestClient):
    with pytest.raises(ReadOnlyStore):
        public_client.app.state.store.create_folder("should-not-exist", None)


def test_symlinked_object_is_not_served(
    public_client: TestClient, data_dir: Path, tmp_path: Path
):
    store = FileStore(data_dir)
    record = seed_file(store, "safe.txt", b"safe")
    object_path = store.files_dir / record.id
    object_path.unlink()
    os.symlink(tmp_path / "outside.txt", object_path)
    (tmp_path / "outside.txt").write_bytes(b"outside")
    assert public_client.get(f"/f/{record.id}").status_code == 404


def test_unsafe_index_fails_closed(public_client: TestClient, data_dir: Path):
    store = FileStore(data_dir)
    store.ensure_layout()
    file_id = new_id()
    payload = {
        "version": 2,
        "folders": [],
        "files": [
            {
                "id": file_id,
                "name": "bad\r\nX-Injected: yes.txt",
                "size": 1,
                "sha256": hashlib.sha256(b"x").hexdigest(),
                "created_at": utc_now(),
                "enabled": True,
                "folder_id": None,
                "note": "",
            }
        ],
    }
    store.index_path.write_text(json.dumps(payload), encoding="utf-8")
    response = public_client.get("/")
    assert response.status_code == 503
    assert "x-injected" not in response.headers
    assert "X-Injected" not in response.text


def test_content_disposition_cannot_inject_headers():
    header = content_disposition('bad"\r\nX-Injected: yes;.txt')
    assert "\r" not in header
    assert "\n" not in header
    assert header.startswith("attachment;")
    assert 'filename*=' in header


def test_public_escapes_folder_names_notes_and_query(
    public_client: TestClient, data_dir: Path
):
    store = FileStore(data_dir)
    store.ensure_layout()
    store.create_folder("<img src=x onerror=alert(1)>", None)
    seed_file(store, "<script>alert(1)<script>.txt", b"x")
    record = store.all_files()[0]
    store.update_file(record.id, folder_id=None, note="<b>not bold</b>")

    page = public_client.get("/")
    assert '<img src=x onerror=alert(1)>' not in page.text
    assert "<script>alert(1)<script>" not in page.text
    assert "&lt;img src=x onerror=alert(1)&gt;" in page.text
    assert "&lt;script&gt;alert(1)&lt;script&gt;.txt" in page.text
    assert "<b>not bold</b>" not in page.text
    assert "&lt;b&gt;not bold&lt;/b&gt;" in page.text

    query = public_client.get("/?q=<script>")
    assert query.status_code == 200
    assert "<script>alert(1)<script>" not in query.text
    assert "&lt;script&gt;" in query.text


def test_public_range_request_keeps_attachment_headers(
    public_client: TestClient, data_dir: Path
):
    store = FileStore(data_dir)
    record = seed_file(store, "range.bin", b"abcdef")
    response = public_client.get(
        f"/f/{record.id}", headers={"Range": "bytes=1-3"}
    )
    assert response.status_code == 206
    assert response.content == b"bcd"
    assert response.headers["content-disposition"].startswith("attachment;")
    assert response.headers["x-content-type-options"] == "nosniff"
