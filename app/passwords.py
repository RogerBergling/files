"""Stdlib-only scrypt password hashing for the admin password.

Format: ``scrypt:N:r:p:<base64 salt>:<base64 hash>``

Colons (not ``$``) keep the value safe in ``.env`` files, Docker Compose
interpolation and shell environment blocks.

The hash is safe to put in ``.env`` (or a Docker secret) and avoids keeping the
plaintext password in the container environment. Use ``python -m app.passwords``
to generate one.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import secrets
import sys

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
KEY_BYTES = 32
# 32 MiB of memory for N=32768, r=8, plus headroom.
MAXMEM = 64 * 1024 * 1024

PREFIX = "scrypt"


class InvalidHash(ValueError):
    """The stored password hash is malformed or uses unsafe parameters."""


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("password must not be empty")
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=KEY_BYTES,
        maxmem=MAXMEM,
    )
    return f"{PREFIX}:{SCRYPT_N}:{SCRYPT_R}:{SCRYPT_P}:{_b64(salt)}:{_b64(digest)}"


def _parse(encoded: str) -> tuple[int, int, int, bytes, bytes]:
    try:
        prefix, n_raw, r_raw, p_raw, salt_raw, digest_raw = encoded.split(":")
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
    except (ValueError, AttributeError) as exc:
        raise InvalidHash("malformed password hash") from exc
    if prefix != PREFIX:
        raise InvalidHash("unsupported password hash")
    # Bound the parameters so a corrupted config cannot exhaust memory.
    if not (2**14 <= n <= 2**18) or not (1 <= r <= 16) or not (1 <= p <= 4):
        raise InvalidHash("unsafe scrypt parameters")
    try:
        salt, digest = _unb64(salt_raw), _unb64(digest_raw)
    except (ValueError, TypeError) as exc:
        raise InvalidHash("malformed password hash encoding") from exc
    if len(salt) < 8 or len(digest) < 16:
        raise InvalidHash("password hash is too short")
    return n, r, p, salt, digest


def validate_password_hash(encoded: str) -> None:
    _parse(encoded)


def verify_password(password: str, encoded: str) -> bool:
    try:
        n, r, p, salt, expected = _parse(encoded)
    except InvalidHash:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] in {"-h", "--help"}:
        print("Usage: python -m app.passwords\n\nPrompts twice and prints an ADMIN_PASSWORD_HASH value.", file=sys.stderr)
        return 0
    first = getpass.getpass("Admin password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    if len(first) < 12:
        print("Use at least 12 characters.", file=sys.stderr)
        return 1
    print(hash_password(first))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
