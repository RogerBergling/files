from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.config import PublicSettings
from app.passwords import hash_password
from app.public import create_app
from app.store import FileRecord, FileStore, ReadOnlyStore, new_id, utc_now
from app.web import content_disposition
from tests.conftest import csrf_from


def seed_file(
    store: FileStore,
    name: str,
    body: bytes,
    *,
    enabled: bool = True,
    folder_id: str | None = None,
    note: str = "",
) -> FileRecord:
    store.ensure_layout()
    record = FileRecord(
        id=new_id(),
        name=name,
        size=len(body),
        sha256=hashlib.sha256(body).hexdigest(),
        created_at=utc_now(),
        enabled=enabled,
        folder_id=folder_id,
        note=note,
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


def _unlock_settings(public_settings: PublicSettings, **overrides) -> PublicSettings:
    values = {
        "protected_password_hash": hash_password("protected test password"),
        "protected_max_attempts": 3,
        "protected_window_seconds": 60,
        "public_base_url": "http://testserver",
    }
    values.update(overrides)
    return dataclasses.replace(public_settings, **values)


def _seed_protected_tree(data_dir: Path):
    store = FileStore(data_dir)
    store.ensure_layout()
    folder = store.create_folder("Protected", None)
    child = store.create_folder("Child section", folder.id)
    store.set_folder_protected(folder.id, True)
    public_file = seed_file(store, "public.txt", b"public", note="Open note")
    locked_file = seed_file(
        store,
        "secret.txt",
        b"locked",
        folder_id=folder.id,
        note="Hidden locked note",
    )
    child_file = seed_file(
        store,
        "inside-child.txt",
        b"child",
        folder_id=child.id,
        note="Hidden child note",
    )
    return folder, child, public_file, locked_file, child_file


def test_protected_folder_locked_view_hides_files_and_downloads(
    public_settings: PublicSettings, data_dir: Path
):
    folder, child, _public_file, locked_file, _child_file = _seed_protected_tree(data_dir)
    settings = _unlock_settings(public_settings)
    with TestClient(
        create_app(settings), client=("127.0.0.1", 50000)
    ) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "public.txt" in root.text
        assert "Protected · password required" in root.text
        assert "Protected" in root.text
        assert "secret.txt" not in root.text
        assert "Hidden locked note" not in root.text
        assert "Child section" not in root.text
        assert f'href="/folder/{folder.id}"' in root.text

        locked = client.get(f"/folder/{folder.id}")
        assert locked.status_code == 200
        assert "Protected section" in locked.text
        assert "secret.txt" not in locked.text
        assert "Child section" not in locked.text
        assert "/unlock" in locked.text
        assert client.get(f"/f/{locked_file.id}").status_code == 404
        assert client.get(f"/folder/{child.id}").status_code == 200
        assert "inside-child.txt" not in client.get(f"/folder/{child.id}").text


def test_protected_folder_unlock_download_and_lock(
    public_settings: PublicSettings, data_dir: Path
):
    folder, child, _public_file, locked_file, child_file = _seed_protected_tree(data_dir)
    settings = _unlock_settings(public_settings)
    with TestClient(
        create_app(settings), client=("127.0.0.1", 50000)
    ) as client:
        locked = client.get(f"/folder/{folder.id}")
        token = csrf_from(locked.text)
        wrong = client.post(
            "/unlock",
            data={
                "csrf": token,
                "password": "wrong password",
                "next_folder": folder.id,
            },
            follow_redirects=False,
        )
        assert wrong.status_code == 401
        assert "Incorrect password." in wrong.text
        assert "secret.txt" not in wrong.text

        unlocked = client.post(
            "/unlock",
            data={
                "csrf": csrf_from(client.get(f"/folder/{folder.id}").text),
                "password": "protected test password",
                "next_folder": folder.id,
            },
            follow_redirects=False,
        )
        assert unlocked.status_code == 303
        assert unlocked.headers["location"] == f"/folder/{folder.id}"

        page = client.get(f"/folder/{folder.id}")
        assert "secret.txt" in page.text
        assert "Hidden locked note" in page.text
        assert "Child section" in page.text
        assert "Protected sections unlocked" in page.text
        assert "Lock protected sections" in page.text

        download = client.get(f"/f/{locked_file.id}")
        assert download.status_code == 200
        assert download.content == b"locked"

        child_page = client.get(f"/folder/{child.id}")
        assert "inside-child.txt" in child_page.text
        assert client.get(f"/f/{child_file.id}").status_code == 200
        assert "Lock protected sections" in client.get("/").text

        locked_again = client.post(
            "/lock",
            data={
                "csrf": csrf_from(page.text),
                "next_folder": folder.id,
            },
            follow_redirects=False,
        )
        assert locked_again.status_code == 303
        assert locked_again.headers["location"] == f"/folder/{folder.id}"
        assert "Protected section" in client.get(f"/folder/{folder.id}").text
        assert client.get(f"/f/{locked_file.id}").status_code == 404


def test_unlock_requires_csrf_and_rate_limits(
    public_settings: PublicSettings, data_dir: Path
):
    folder, *_ = _seed_protected_tree(data_dir)
    settings = _unlock_settings(
        public_settings,
        protected_max_attempts=2,
        protected_window_seconds=60,
    )
    with TestClient(
        create_app(settings), client=("127.0.0.1", 50000)
    ) as client:
        page = client.get(f"/folder/{folder.id}")
        token = csrf_from(page.text)
        missing = client.post(
            "/unlock",
            data={"password": "protected test password", "next_folder": folder.id},
            follow_redirects=False,
        )
        assert missing.status_code == 403

        for _ in range(2):
            failed = client.post(
                "/unlock",
                data={
                    "csrf": token,
                    "password": "wrong",
                    "next_folder": folder.id,
                },
                follow_redirects=False,
            )
            assert failed.status_code == 401
        limited = client.post(
            "/unlock",
            data={
                "csrf": token,
                "password": "protected test password",
                "next_folder": folder.id,
            },
            follow_redirects=False,
        )
        assert limited.status_code == 429
        assert "Retry-After" in limited.headers


def test_protected_folder_without_configured_password_fails_closed(
    public_settings: PublicSettings, data_dir: Path
):
    folder, *_ = _seed_protected_tree(data_dir)
    with TestClient(create_app(public_settings), client=("127.0.0.1", 50000)) as client:
        page = client.get(f"/folder/{folder.id}")
        assert page.status_code == 200
        assert "Protected access is not configured" in page.text
        assert "secret.txt" not in page.text
        response = client.post(
            "/unlock",
            data={
                "csrf": csrf_from(page.text),
                "password": "anything",
                "next_folder": folder.id,
            },
            follow_redirects=False,
        )
        assert response.status_code == 503
        assert "secret.txt" not in response.text
