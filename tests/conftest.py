from __future__ import annotations

import ipaddress
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app.admin import create_app as create_admin_app
from app.config import AdminSettings, PublicSettings
from app.passwords import hash_password
from app.public import create_app as create_public_app

ADMIN_PASSWORD = "correct horse battery staple"
SESSION_SECRET = "test-session-secret-0123456789abcdef0123456789abcdef"


def csrf_from(html: str) -> str:
    match = re.search(r'name="csrf" value="([^"]+)"', html)
    assert match, "no CSRF token in response"
    return match.group(1)


@pytest.fixture(scope="session")
def admin_password_hash() -> str:
    return hash_password(ADMIN_PASSWORD)


@pytest.fixture()
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "data"


@pytest.fixture()
def admin_settings(data_dir: Path, admin_password_hash: str) -> AdminSettings:
    return AdminSettings(
        data_dir=data_dir,
        admin_password_hash=admin_password_hash,
        admin_session_secret=SESSION_SECRET,
        theme="dark",
        admin_trusted_hosts=("testserver", "127.0.0.1", "localhost"),
        admin_allowed_networks=(ipaddress.ip_network("127.0.0.1/32"),),
        max_upload_bytes=1024 * 1024,
        max_files_per_upload=3,
        login_max_attempts=3,
        login_window_seconds=60,
    )


@pytest.fixture()
def public_settings(data_dir: Path) -> PublicSettings:
    return PublicSettings(
        data_dir=data_dir,
        theme="dark",
        public_base_url="https://files.example.test",
        trusted_hosts=("testserver", "127.0.0.1", "localhost"),
    )


@pytest.fixture()
def admin_client(admin_settings: AdminSettings):
    with TestClient(
        create_admin_app(admin_settings), client=("127.0.0.1", 50000)
    ) as client:
        yield client


@pytest.fixture()
def public_client(public_settings: PublicSettings):
    with TestClient(
        create_public_app(public_settings), client=("127.0.0.1", 50000)
    ) as client:
        yield client


@pytest.fixture()
def logged_in_admin(admin_client: TestClient) -> TestClient:
    page = admin_client.get("/login")
    token = csrf_from(page.text)
    response = admin_client.post(
        "/login",
        data={"csrf": token, "password": ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    return admin_client


@pytest.fixture()
def admin_csrf(logged_in_admin: TestClient) -> str:
    page = logged_in_admin.get("/")
    return csrf_from(page.text)
