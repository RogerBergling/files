"""Configuration for the public and admin applications.

The two applications are deliberately configured separately. The public
container never receives the admin password or session secret, and the admin
container is never exposed through the public reverse proxy.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from app.passwords import hash_password, validate_password_hash

APP_NAME = "Files"
APP_VERSION = "0.4.0"
APP_TAGLINE = "Read-only downloads"

DEFAULT_THEME = "dark"
DEFAULT_DATA_DIR = Path("/data")
DEFAULT_PUBLIC_BASE_URL = "https://files.bergling.net"
DEFAULT_MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB per request
DEFAULT_MAX_FILES = 200
DEFAULT_SESSION_HOURS = 12
DEFAULT_PRIVATE_NETWORKS = (
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
)

# Multipart framing overhead allowed on top of the file bytes. The request
# body limit is a fast rejection path; the upload route also enforces the file
# byte budget while streaming.
REQUEST_OVERHEAD_BYTES = 8 * 1024 * 1024


class ConfigError(RuntimeError):
    """Raised when production-required configuration is missing or invalid."""


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    return value


def _secret_env(name: str) -> str:
    """Read NAME_FILE when present, otherwise NAME.

    Docker secrets and systemd credentials are files; preferring the file
    keeps the value out of the container environment and ``docker inspect``.
    """
    path = os.environ.get(name + "_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigError(f"cannot read {name}_FILE: {exc}") from exc
    return os.environ.get(name, "").strip()


def _theme() -> str:
    value = _env("APP_THEME", DEFAULT_THEME).lower()
    value = {"auto": "system", "white": "light"}.get(value, value)
    return value if value in {"dark", "light", "system"} else DEFAULT_THEME


def _base_url(value: str, name: str) -> str:
    value = value.strip().rstrip("/")
    if not value:
        return ""
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{name} must be an http:// or https:// URL")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ConfigError(f"{name} must contain only scheme and host")
    return value


def _csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip().lower() for part in value.split(",") if part.strip())


def _trusted_hosts(configured: str, base_url: str) -> tuple[str, ...]:
    hosts = list(_csv(configured))
    if not hosts and base_url:
        host = urlparse(base_url).hostname
        if host:
            hosts.append(host)
    for loopback in ("127.0.0.1", "localhost", "::1"):
        if loopback not in hosts:
            hosts.append(loopback)
    return tuple(dict.fromkeys(hosts))


def _networks(configured: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = configured if configured.strip() else DEFAULT_PRIVATE_NETWORKS
    if raw.strip() in {"*", "any", "all"}:
        return ()
    networks = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise ConfigError(f"ADMIN_ALLOWED_NETWORKS contains an invalid network: {part}") from exc
    if not networks:
        raise ConfigError("ADMIN_ALLOWED_NETWORKS must contain at least one network or '*'")
    return tuple(networks)


@dataclass(frozen=True)
class PublicSettings:
    data_dir: Path = DEFAULT_DATA_DIR
    theme: str = DEFAULT_THEME
    public_base_url: str = DEFAULT_PUBLIC_BASE_URL
    trusted_hosts: tuple[str, ...] = field(default_factory=tuple)
    protected_password_hash: str = ""
    protected_session_hours: int = 12
    protected_max_attempts: int = 5
    protected_window_seconds: int = 15 * 60
    app_name: str = APP_NAME
    app_version: str = APP_VERSION

    @property
    def https(self) -> bool:
        return self.public_base_url.startswith("https://")


@dataclass(frozen=True)
class AdminSettings:
    data_dir: Path
    admin_password_hash: str
    admin_session_secret: str
    theme: str = DEFAULT_THEME
    admin_base_url: str = ""
    admin_https: bool = False
    admin_allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default_factory=tuple
    )
    admin_trusted_hosts: tuple[str, ...] = field(default_factory=tuple)
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    max_files_per_upload: int = DEFAULT_MAX_FILES
    session_hours: int = DEFAULT_SESSION_HOURS
    login_max_attempts: int = 5
    login_window_seconds: int = 15 * 60
    app_name: str = APP_NAME
    app_version: str = APP_VERSION

    @property
    def max_request_bytes(self) -> int:
        return self.max_upload_bytes + REQUEST_OVERHEAD_BYTES


def _protected_password_hash() -> str:
    password_hash = _secret_env("PROTECTED_PASSWORD_HASH")
    if password_hash:
        validate_password_hash(password_hash)
        return password_hash
    password = _secret_env("PROTECTED_PASSWORD")
    if not password:
        return ""
    if len(password) < 12:
        raise ConfigError("PROTECTED_PASSWORD must be at least 12 characters")
    return hash_password(password)


def load_public_settings() -> PublicSettings:
    base_url = _base_url(_env("PUBLIC_BASE_URL", DEFAULT_PUBLIC_BASE_URL), "PUBLIC_BASE_URL")
    return PublicSettings(
        data_dir=Path(_env("DATA_DIR", str(DEFAULT_DATA_DIR))),
        theme=_theme(),
        public_base_url=base_url,
        trusted_hosts=_trusted_hosts(_env("TRUSTED_HOSTS"), base_url),
        protected_password_hash=_protected_password_hash(),
        protected_session_hours=_env_int("PROTECTED_SESSION_HOURS", 12),
        protected_max_attempts=_env_int("PROTECTED_MAX_ATTEMPTS", 5),
        protected_window_seconds=_env_int("PROTECTED_WINDOW_SECONDS", 15 * 60),
    )


def load_admin_settings() -> AdminSettings:
    password_hash = _secret_env("ADMIN_PASSWORD_HASH")
    if password_hash:
        validate_password_hash(password_hash)
    else:
        password = _secret_env("ADMIN_PASSWORD")
        if not password:
            raise ConfigError(
                "ADMIN_PASSWORD or ADMIN_PASSWORD_HASH is required (use _FILE variants "
                "for Docker secrets)"
            )
        if len(password) < 12:
            raise ConfigError("ADMIN_PASSWORD must be at least 12 characters")
        password_hash = hash_password(password)

    session_secret = _secret_env("ADMIN_SESSION_SECRET")
    if len(session_secret) < 32:
        raise ConfigError("ADMIN_SESSION_SECRET must be at least 32 characters")

    trusted_hosts = list(_csv(_env("ADMIN_TRUSTED_HOSTS")))
    for loopback in ("127.0.0.1", "localhost", "::1"):
        if loopback not in trusted_hosts:
            trusted_hosts.append(loopback)

    return AdminSettings(
        data_dir=Path(_env("DATA_DIR", str(DEFAULT_DATA_DIR))),
        admin_password_hash=password_hash,
        admin_session_secret=session_secret,
        theme=_theme(),
        admin_base_url=_base_url(_env("ADMIN_BASE_URL"), "ADMIN_BASE_URL"),
        admin_https=_env_bool("ADMIN_HTTPS"),
        admin_allowed_networks=_networks(_env("ADMIN_ALLOWED_NETWORKS")),
        admin_trusted_hosts=tuple(dict.fromkeys(trusted_hosts)),
        max_upload_bytes=_env_int("MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES),
        max_files_per_upload=_env_int("MAX_FILES_PER_UPLOAD", DEFAULT_MAX_FILES),
        session_hours=_env_int("ADMIN_SESSION_HOURS", DEFAULT_SESSION_HOURS),
        login_max_attempts=_env_int("ADMIN_LOGIN_MAX_ATTEMPTS", 5),
        login_window_seconds=_env_int("ADMIN_LOGIN_WINDOW_SECONDS", 15 * 60),
    )
