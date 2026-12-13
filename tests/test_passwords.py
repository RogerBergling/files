from __future__ import annotations

from app.passwords import hash_password, validate_password_hash, verify_password


def test_round_trip():
    encoded = hash_password("a long enough password")
    assert encoded.startswith("scrypt:")
    validate_password_hash(encoded)
    assert verify_password("a long enough password", encoded)
    assert not verify_password("wrong password", encoded)


def test_hashes_are_salted():
    assert hash_password("same password") != hash_password("same password")


def test_malformed_hash_is_rejected():
    assert not verify_password("anything", "not-a-hash")
    assert not verify_password("anything", "scrypt:1:1:1:abc:def")


def test_unsafe_parameters_are_rejected():
    encoded = hash_password("a long enough password")
    parts = encoded.split(":")
    parts[1] = "999999999"
    assert not verify_password("a long enough password", ":".join(parts))
