from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
from pathlib import Path

from starlette.testclient import TestClient

from app.admin import create_app as create_admin_app
from app.config import AdminSettings, PublicSettings
from app.public import create_app as create_public_app
from app.store import FileStore
from tests.conftest import ADMIN_PASSWORD, csrf_from


def upload(
    client: TestClient,
    csrf: str,
    files: list[tuple[str, tuple[str, bytes, str]]],
    *,
    publish: bool = True,
    follow_redirects: bool = False,
):
    data = {"csrf": csrf}
    if publish:
        data["publish"] = "1"
    return client.post(
        "/upload",
        data=data,
        files=files,
        follow_redirects=follow_redirects,
    )


def test_unauthenticated_admin_redirects(admin_client: TestClient):
    response = admin_client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert "Administrator sign-in" in admin_client.get("/login").text


def test_login_rejects_wrong_password_and_rate_limits(admin_client: TestClient):
    page = admin_client.get("/login")
    token = csrf_from(page.text)
    for attempt in range(3):
        response = admin_client.post(
            "/login",
            data={"csrf": token, "password": "wrong" * 4},
            follow_redirects=False,
        )
        assert response.status_code == 401, attempt
    limited = admin_client.post(
        "/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers


def test_browser_style_same_origin_login(admin_client: TestClient):
    page = admin_client.get("/login")
    token = csrf_from(page.text)
    response = admin_client.post(
        "/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        headers={
            "Origin": "http://testserver",
            "Sec-Fetch-Site": "same-origin",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/"


def test_login_accepts_null_origin_with_csrf(admin_client: TestClient):
    page = admin_client.get("/login")
    token = csrf_from(page.text)
    response = admin_client.post(
        "/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        headers={
            "Origin": "null",
            "Sec-Fetch-Site": "same-origin",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303


def test_login_cookie_flags(admin_client: TestClient):
    page = admin_client.get("/login")
    token = csrf_from(page.text)
    response = admin_client.post(
        "/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    cookie = response.headers["set-cookie"]
    assert "httponly" in cookie.lower()
    assert "samesite=strict" in cookie.lower()


def test_upload_list_download_and_delete(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("hello.txt", b"hello world", "text/plain"))],
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/?ok=uploaded")

    store = FileStore(data_dir)
    records = store.all_files()
    assert len(records) == 1
    record = records[0]
    assert record.name == "hello.txt"
    assert record.enabled is True
    assert record.sha256 == hashlib.sha256(b"hello world").hexdigest()

    dashboard = logged_in_admin.get("/")
    assert "hello.txt" in dashboard.text
    assert "Public" in dashboard.text

    with TestClient(create_public_app(public_settings)) as public:
        listing = public.get("/")
        assert "hello.txt" in listing.text
        download = public.get(f"/f/{record.id}")
        assert download.content == b"hello world"

    delete = logged_in_admin.post(
        f"/files/{record.id}/delete",
        data={"csrf": csrf_from(logged_in_admin.get("/").text)},
        follow_redirects=False,
    )
    assert delete.status_code == 303
    assert store.all_files() == ()
    assert not (store.files_dir / record.id).exists()


def test_disabled_file_is_hidden_and_not_downloadable(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("toggle.txt", b"toggle", "text/plain"))],
    )
    assert response.status_code == 303
    record = FileStore(data_dir).all_files()[0]

    toggle = logged_in_admin.post(
        f"/files/{record.id}/toggle",
        data={"csrf": csrf_from(logged_in_admin.get("/").text)},
        follow_redirects=False,
    )
    assert toggle.status_code == 303
    assert FileStore(data_dir).get(record.id, include_disabled=True).enabled is False

    with TestClient(create_public_app(public_settings)) as public:
        assert "toggle.txt" not in public.get("/").text
        assert public.get(f"/f/{record.id}").status_code == 404

    # Admin can still download a disabled file for verification.
    assert logged_in_admin.get(f"/f/{record.id}").content == b"toggle"

    # Re-enable it.
    logged_in_admin.post(
        f"/files/{record.id}/toggle",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "enabled": "1"},
        follow_redirects=False,
    )
    assert FileStore(data_dir).get(record.id).enabled is True


def test_upload_without_publish_is_disabled(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("draft.txt", b"draft", "text/plain"))],
        publish=False,
    )
    assert response.status_code == 303
    assert FileStore(data_dir).all_files()[0].enabled is False


def test_upload_sanitizes_filename(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("../../evil.html", b"<html>", "text/html"))],
    )
    assert response.status_code == 303
    record = FileStore(data_dir).all_files()[0]
    assert record.name == "evil.html"


def test_nested_folders_upload_note_and_public_navigation(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    create_parent = logged_in_admin.post(
        "/folders",
        data={"csrf": admin_csrf, "name": "Remote support", "parent_id": ""},
        follow_redirects=False,
    )
    assert create_parent.status_code == 303
    assert create_parent.headers["location"] == "/?ok=folder_created"
    parent = next(
        folder for folder in FileStore(data_dir).all_folders() if folder.name == "Remote support"
    )

    create_child = logged_in_admin.post(
        "/folders",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "Windows", "parent_id": parent.id},
        follow_redirects=False,
    )
    assert create_child.status_code == 303
    child = next(
        folder for folder in FileStore(data_dir).all_folders() if folder.name == "Windows"
    )

    response = upload(
        logged_in_admin,
        csrf_from(logged_in_admin.get("/").text),
        [("files", ("support-tool.exe", b"binary", "application/octet-stream"))],
    )
    # The helper posts to root; do a second upload into the nested folder with
    # a note through the raw multipart form.
    token = csrf_from(logged_in_admin.get("/").text)
    nested_upload = logged_in_admin.post(
        "/upload",
        data={
            "csrf": token,
            "publish": "1",
            "folder_id": child.id,
            "note": "The support tool for Windows.",
        },
        files=[("files", ("run-me.exe", b"tool", "application/octet-stream"))],
        follow_redirects=False,
    )
    assert nested_upload.status_code == 303
    assert response.status_code == 303

    with TestClient(create_public_app(public_settings)) as public:
        root = public.get("/")
        assert "Remote support" in root.text
        assert "run-me.exe" not in root.text

        parent_page = public.get(f"/folder/{parent.id}")
        assert "Windows" in parent_page.text
        assert "run-me.exe" not in parent_page.text

        child_page = public.get(f"/folder/{child.id}")
        assert "run-me.exe" in child_page.text
        assert "The support tool for Windows." in child_page.text

        filtered = public.get(f"/folder/{child.id}?q=support")
        assert "run-me.exe" in filtered.text

        invalid = public.get("/folder/does-not-exist")
        assert invalid.status_code == 404


def test_directory_upload_preserves_tree(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    created = logged_in_admin.post(
        "/folders",
        data={"csrf": admin_csrf, "name": "Incoming", "parent_id": ""},
        follow_redirects=False,
    )
    assert created.status_code == 303
    target = FileStore(data_dir).all_folders()[0]

    token = csrf_from(logged_in_admin.get("/").text)
    response = logged_in_admin.post(
        "/upload",
        data={
            "csrf": token,
            "publish": "1",
            "folder_id": target.id,
            "note": "Imported from a directory.",
        },
        files=[
            ("directory", ("Bundle/Windows/tool.exe", b"tool", "application/octet-stream")),
            ("directory", ("Bundle/Windows/readme.txt", b"readme", "text/plain")),
            ("files", ("loose.txt", b"loose", "text/plain")),
        ],
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "ok=uploaded" in response.headers["location"]
    assert f"folder={target.id}" in response.headers["location"]

    store = FileStore(data_dir)
    folders = {folder.name: folder for folder in store.all_folders()}
    assert {"Incoming", "Bundle", "Windows"} <= set(folders)
    assert folders["Bundle"].parent_id == target.id
    assert folders["Windows"].parent_id == folders["Bundle"].id
    records = {record.name: record for record in store.all_files()}
    assert records["tool.exe"].folder_id == folders["Windows"].id
    assert records["readme.txt"].folder_id == folders["Windows"].id
    assert records["loose.txt"].folder_id == target.id
    assert records["tool.exe"].note == "Imported from a directory."

    with TestClient(create_public_app(public_settings)) as public:
        incoming = public.get(f"/folder/{target.id}")
        assert "Bundle" in incoming.text
        windows = public.get(f"/folder/{folders['Windows'].id}")
        assert "tool.exe" in windows.text
        assert "Imported from a directory." in windows.text


def test_directory_upload_rejects_unsafe_path(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    token = csrf_from(logged_in_admin.get("/").text)
    response = logged_in_admin.post(
        "/upload",
        data={"csrf": token, "publish": "1"},
        files=[("directory", ("../escape.txt", b"escape", "text/plain"))],
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/?err=upload_invalid"
    assert FileStore(data_dir).all_files() == ()


def test_bulk_move_selected_files(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    token = csrf_from(logged_in_admin.get("/").text)
    response = logged_in_admin.post(
        "/upload",
        data={"csrf": token, "publish": "1", "note": "Bulk move"},
        files=[
            ("files", ("one.txt", b"one", "text/plain")),
            ("files", ("two.txt", b"two", "text/plain")),
        ],
        follow_redirects=False,
    )
    assert response.status_code == 303
    folder = logged_in_admin.post(
        "/folders",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "Bulk target", "parent_id": ""},
        follow_redirects=False,
    )
    assert folder.status_code == 303
    target = FileStore(data_dir).all_folders()[0]
    ids = [record.id for record in FileStore(data_dir).all_files()]

    moved = logged_in_admin.post(
        "/files/bulk-move",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "folder_id": target.id,
            "file_ids": ids,
        },
        follow_redirects=False,
    )
    assert moved.status_code == 303
    assert "ok=files_moved" in moved.headers["location"]
    assert f"folder={target.id}" in moved.headers["location"]
    assert all(record.folder_id == target.id for record in FileStore(data_dir).all_files())

    with TestClient(create_public_app(public_settings)) as public:
        page = public.get(f"/folder/{target.id}")
        assert "one.txt" in page.text
        assert "two.txt" in page.text


def test_bulk_move_requires_a_selection(logged_in_admin: TestClient, admin_csrf: str):
    response = logged_in_admin.post(
        "/files/bulk-move",
        data={"csrf": admin_csrf},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/?err=files_required"


def test_admin_toggles_folder_protection(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    created = logged_in_admin.post(
        "/folders",
        data={"csrf": admin_csrf, "name": "Protected Area", "parent_id": ""},
        follow_redirects=False,
    )
    assert created.status_code == 303
    folder = FileStore(data_dir).all_folders()[0]
    csrf = csrf_from(logged_in_admin.get(f"/?folder={folder.id}").text)
    enabled = logged_in_admin.post(
        f"/folders/{folder.id}/protection",
        data={"csrf": csrf, "protected": "1", "return_folder": folder.id},
        follow_redirects=False,
    )
    assert enabled.status_code == 303
    assert f"folder={folder.id}" in enabled.headers["location"]
    assert "ok=folder_protection" in enabled.headers["location"]
    assert FileStore(data_dir).get_folder(folder.id).protected is True
    page = logged_in_admin.get(f"/?folder={folder.id}")
    assert 'name="protected" value="1" checked' in page.text

    disabled = logged_in_admin.post(
        f"/folders/{folder.id}/protection",
        data={"csrf": csrf_from(page.text), "return_folder": folder.id},
        follow_redirects=False,
    )
    assert disabled.status_code == 303
    assert FileStore(data_dir).get_folder(folder.id).protected is False


def test_folder_move_and_cycle_rejection(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    token = csrf_from(logged_in_admin.get("/").text)
    a = logged_in_admin.post(
        "/folders", data={"csrf": token, "name": "A", "parent_id": ""}, follow_redirects=False
    )
    b = logged_in_admin.post(
        "/folders",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "B", "parent_id": ""},
        follow_redirects=False,
    )
    assert a.status_code == 303 and b.status_code == 303
    folders = {folder.name: folder for folder in FileStore(data_dir).all_folders()}
    c = logged_in_admin.post(
        "/folders",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "name": "C",
            "parent_id": folders["A"].id,
        },
        follow_redirects=False,
    )
    assert c.status_code == 303
    c_folder = next(folder for folder in FileStore(data_dir).all_folders() if folder.name == "C")

    moved = logged_in_admin.post(
        f"/folders/{c_folder.id}/move",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "parent_id": folders["B"].id},
        follow_redirects=False,
    )
    assert moved.status_code == 303
    assert moved.headers["location"] == "/?ok=folder_moved"
    assert FileStore(data_dir).get_folder(c_folder.id).parent_id == folders["B"].id

    blocked = logged_in_admin.post(
        f"/folders/{folders['B'].id}/move",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "parent_id": c_folder.id},
        follow_redirects=False,
    )
    assert blocked.status_code == 303
    assert blocked.headers["location"] == "/?err=folder_move_invalid"


def test_admin_renders_directory_and_bulk_controls(
    logged_in_admin: TestClient, admin_csrf: str
):
    upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("rendered.txt", b"x", "text/plain"))],
    )
    page = logged_in_admin.get("/")
    assert "Upload a directory" in page.text
    assert "webkitdirectory" in page.text
    assert 'id="bulk-move-form"' in page.text
    assert "Move selected" in page.text


def test_file_note_edit_and_move(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    created = logged_in_admin.post(
        "/folders",
        data={"csrf": admin_csrf, "name": "Archive", "parent_id": ""},
        follow_redirects=False,
    )
    assert created.status_code == 303
    folder = FileStore(data_dir).all_folders()[0]

    upload_response = upload(
        logged_in_admin,
        csrf_from(logged_in_admin.get("/").text),
        [("files", ("notes.txt", b"notes", "text/plain"))],
    )
    assert upload_response.status_code == 303
    record = FileStore(data_dir).all_files()[0]

    edit = logged_in_admin.post(
        f"/files/{record.id}/edit",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "folder_id": folder.id,
            "note": "Line one\nLine two & <b>safe</b>",
        },
        follow_redirects=False,
    )
    assert edit.status_code == 303
    updated = FileStore(data_dir).get(record.id)
    assert updated.folder_id == folder.id
    assert "Line one\nLine two" in updated.note

    with TestClient(create_public_app(public_settings)) as public:
        page = public.get(f"/folder/{folder.id}")
        assert "Line one" in page.text
        assert "&lt;b&gt;safe&lt;/b&gt;" in page.text

    rename = logged_in_admin.post(
        f"/folders/{folder.id}/rename",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "Cold storage"},
        follow_redirects=False,
    )
    assert rename.status_code == 303
    assert FileStore(data_dir).get_folder(folder.id).name == "Cold storage"

    # The non-empty folder refuses deletion.
    blocked = logged_in_admin.post(
        f"/folders/{folder.id}/delete",
        data={"csrf": csrf_from(logged_in_admin.get("/").text)},
        follow_redirects=False,
    )
    assert blocked.status_code == 303
    assert blocked.headers["location"] == "/?err=folder_not_empty"

    # Moving the file back to root leaves the folder empty, so it can go.
    logged_in_admin.post(
        f"/files/{record.id}/edit",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "folder_id": "", "note": ""},
        follow_redirects=False,
    )
    deleted = logged_in_admin.post(
        f"/folders/{folder.id}/delete",
        data={"csrf": csrf_from(logged_in_admin.get("/").text)},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert deleted.headers["location"] == "/?ok=folder_deleted"
    assert FileStore(data_dir).all_folders() == ()


def test_duplicate_folder_name_is_rejected(
    logged_in_admin: TestClient, admin_csrf: str, data_dir: Path
):
    first = logged_in_admin.post(
        "/folders",
        data={"csrf": admin_csrf, "name": "Windows", "parent_id": ""},
        follow_redirects=False,
    )
    assert first.status_code == 303
    second = logged_in_admin.post(
        "/folders",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "windows", "parent_id": ""},
        follow_redirects=False,
    )
    assert second.status_code == 303
    assert second.headers["location"] == "/?err=folder_invalid"
    assert len(FileStore(data_dir).all_folders()) == 1


def test_admin_browses_folders_instead_of_all_files(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
):
    token = csrf_from(logged_in_admin.get("/").text)
    root_upload = logged_in_admin.post(
        "/upload",
        data={"csrf": token, "publish": "1"},
        files=[("files", ("root.txt", b"root", "text/plain"))],
        follow_redirects=False,
    )
    assert root_upload.status_code == 303
    folder = logged_in_admin.post(
        "/folders",
        data={"csrf": csrf_from(logged_in_admin.get("/").text), "name": "Remote Support", "parent_id": ""},
        follow_redirects=False,
    )
    assert folder.status_code == 303
    target = FileStore(data_dir).all_folders()[0]
    nested = logged_in_admin.post(
        "/upload",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "publish": "1",
            "folder_id": target.id,
            "return_folder": target.id,
        },
        files=[("files", ("nested.txt", b"nested", "text/plain"))],
        follow_redirects=False,
    )
    assert nested.status_code == 303
    assert "ok=uploaded" in nested.headers["location"]
    assert f"folder={target.id}" in nested.headers["location"]

    root_page = logged_in_admin.get("/")
    assert "root.txt" in root_page.text
    assert "nested.txt" not in root_page.text
    assert "Remote Support" in root_page.text
    assert f'href="/?folder={target.id}"' in root_page.text

    folder_page = logged_in_admin.get(f"/?folder={target.id}")
    assert folder_page.status_code == 200
    assert "nested.txt" in folder_page.text
    assert "root.txt" not in folder_page.text
    assert "Root" in folder_page.text
    assert "Remote Support" in folder_page.text
    assert "No files directly" not in folder_page.text

    invalid = logged_in_admin.get("/?folder=does-not-exist")
    assert invalid.status_code == 404


def test_admin_file_actions_return_to_active_folder(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
):
    token = csrf_from(logged_in_admin.get("/").text)
    created = logged_in_admin.post(
        "/folders",
        data={"csrf": token, "name": "Active", "parent_id": ""},
        follow_redirects=False,
    )
    assert created.status_code == 303
    folder = FileStore(data_dir).all_folders()[0]
    uploaded = logged_in_admin.post(
        "/upload",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "publish": "1",
            "folder_id": folder.id,
            "return_folder": folder.id,
        },
        files=[("files", ("active.txt", b"active", "text/plain"))],
        follow_redirects=False,
    )
    assert uploaded.status_code == 303
    record = FileStore(data_dir).all_files()[0]

    toggled = logged_in_admin.post(
        f"/files/{record.id}/toggle",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "return_folder": folder.id,
        },
        follow_redirects=False,
    )
    assert toggled.status_code == 303
    assert f"folder={folder.id}" in toggled.headers["location"]
    assert "ok=updated" in toggled.headers["location"]

    deleted = logged_in_admin.post(
        f"/files/{record.id}/delete",
        data={
            "csrf": csrf_from(logged_in_admin.get("/").text),
            "return_folder": folder.id,
        },
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert f"folder={folder.id}" in deleted.headers["location"]
    assert "ok=deleted" in deleted.headers["location"]


def test_unauthenticated_upload_does_not_write(admin_client: TestClient, data_dir: Path):
    response = admin_client.post(
        "/upload",
        files=[("files", ("nope.txt", b"nope", "text/plain"))],
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert FileStore(data_dir).all_files() == ()


def test_html_filename_is_escaped_in_public_listing(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("<script>alert(1)<script>.txt", b"x", "text/plain"))],
    )
    assert response.status_code == 303
    with TestClient(create_public_app(public_settings)) as public:
        page = public.get("/")
        assert "<script>alert(1)<script>" not in page.text
        assert "&lt;script&gt;alert(1)&lt;script&gt;.txt" in page.text


def test_unicode_filename_content_disposition(
    logged_in_admin: TestClient,
    admin_csrf: str,
    data_dir: Path,
    public_settings: PublicSettings,
):
    response = upload(
        logged_in_admin,
        admin_csrf,
        [("files", ("résumé.pdf", b"%PDF", "application/pdf"))],
    )
    assert response.status_code == 303
    record = FileStore(data_dir).all_files()[0]
    with TestClient(create_public_app(public_settings)) as public:
        download = public.get(f"/f/{record.id}")
        disposition = download.headers["content-disposition"]
        assert "filename*=UTF-8''r%C3%A9sum%C3%A9.pdf" in disposition


def test_upload_requires_csrf(logged_in_admin: TestClient):
    response = upload(
        logged_in_admin,
        "wrong-token",
        [("files", ("no.txt", b"no", "text/plain"))],
    )
    assert response.status_code == 403


def test_cross_site_post_is_rejected(logged_in_admin: TestClient):
    response = logged_in_admin.post(
        "/upload",
        data={"csrf": "anything"},
        headers={"Sec-Fetch-Site": "cross-site"},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert "Cross-site" in response.text


def test_upload_requires_files(logged_in_admin: TestClient, admin_csrf: str):
    response = logged_in_admin.post(
        "/upload",
        data={"csrf": admin_csrf, "publish": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/?err=empty"


def test_upload_file_count_limit(
    logged_in_admin: TestClient, admin_csrf: str
):
    files = [
        ("files", (f"file{i}.txt", b"x", "text/plain")) for i in range(4)
    ]
    response = upload(logged_in_admin, admin_csrf, files)
    assert response.status_code == 303
    assert response.headers["location"] == "/?err=too_many"


def test_upload_size_limit(admin_settings: AdminSettings, data_dir: Path):
    settings = dataclasses.replace(admin_settings, max_upload_bytes=1024)
    with TestClient(
        create_admin_app(settings), client=("127.0.0.1", 50000)
    ) as client:
        page = client.get("/login")
        token = csrf_from(page.text)
        client.post(
            "/login",
            data={"csrf": token, "password": ADMIN_PASSWORD},
            follow_redirects=False,
        )
        dashboard = client.get("/")
        token = csrf_from(dashboard.text)
        response = client.post(
            "/upload",
            data={"csrf": token, "publish": "1"},
            files=[("files", ("big.bin", b"x" * 2048, "application/octet-stream"))],
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == "/?err=too_large"
        assert FileStore(data_dir).all_files() == ()


def test_https_admin_uses_host_cookie_and_secure(
    admin_settings: AdminSettings,
):
    settings = dataclasses.replace(
        admin_settings,
        admin_https=True,
        admin_base_url="https://testserver",
        admin_trusted_hosts=("testserver",),
    )
    with TestClient(
        create_admin_app(settings),
        base_url="https://testserver",
        client=("127.0.0.1", 50000),
    ) as client:
        page = client.get("/login")
        token = csrf_from(page.text)
        response = client.post(
            "/login",
            data={"csrf": token, "password": ADMIN_PASSWORD},
            follow_redirects=False,
        )
        cookie = response.headers["set-cookie"]
        assert cookie.startswith("__Host-files_admin=")
        assert "secure" in cookie.lower()


def test_admin_network_guard(admin_settings: AdminSettings):
    settings = dataclasses.replace(
        admin_settings,
        admin_allowed_networks=(ipaddress.ip_network("192.168.0.0/16"),),
    )
    with TestClient(
        create_admin_app(settings), client=("203.0.113.10", 50000)
    ) as client:
        response = client.get("/login")
        assert response.status_code == 403
        assert "local network" in response.text


def test_health_requires_no_auth(admin_client: TestClient):
    response = admin_client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
