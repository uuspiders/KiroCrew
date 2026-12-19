"""Password hashing and the password and username rules for member accounts.

A hash is ``scrypt$<n>$<r>$<p>$<salt>$<digest>`` (salt and digest base64url), so the
parameters travel with it and can be raised later without breaking stored hashes.
Every comparison is constant time, and checking a password for a username that
does not exist costs the same as checking a real one (:func:`burn`).

Hashing is CPU-bound and takes tens of milliseconds: call it off the event loop.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

#: scrypt cost. ``n=2**14, r=8`` needs 16 MiB, under OpenSSL's 32 MiB default ceiling.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
_SALT_BYTES = 16
_DIGEST_BYTES = 32
_MAXMEM = 64 * 1024 * 1024
#: Parameter ceilings a stored hash may name, so a planted hash cannot make a check
#: allocate or spin without bound.
_MAX_N = 2**17
_MAX_R = 16
_MAX_P = 4

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_CHARS = 256

#: A username: lowercase, starts with a letter or digit, 3 to 32 characters.
USERNAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{2,31}\Z")

#: Passwords refused whatever their length: the commonest long ones, compared
#: case-insensitively.
_COMMON = frozenset(
    {
        "123456789012",
        "1234567890123",
        "12345678901234",
        "password1234",
        "password12345",
        "password123456",
        "passwordpassword",
        "qwertyuiopas",
        "qwerty123456",
        "qwertyuiop123",
        "iloveyou1234",
        "letmein12345",
        "welcome12345",
        "administrator",
        "changeme1234",
        "abcdefghijkl",
        "abc123abc123",
        "aaaaaaaaaaaa",
        "111111111111",
        "000000000000",
    }
)

CODE_USERNAME_INVALID = "username_invalid"
CODE_PASSWORD_TOO_SHORT = "password_too_short"
CODE_PASSWORD_TOO_LONG = "password_too_long"
CODE_PASSWORD_WEAK = "password_weak"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM, dklen=_DIGEST_BYTES
    )


def hash_password(password: str) -> str:
    """A new salted hash of *password*. Blocking."""
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: object, stored: object) -> bool:
    """Whether *password* matches *stored*. A malformed hash matches nothing. Blocking."""
    if not isinstance(password, str) or not isinstance(stored, str):
        burn()
        return False
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        burn()
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, digest = _unb64(parts[4]), _unb64(parts[5])
    except (ValueError, TypeError):
        burn()
        return False
    if not (2 <= n <= _MAX_N and n & (n - 1) == 0 and 1 <= r <= _MAX_R and 1 <= p <= _MAX_P):
        burn()
        return False
    if len(password) > MAX_PASSWORD_CHARS or not salt or len(digest) != _DIGEST_BYTES:
        burn()
        return False
    try:
        candidate = _scrypt(password, salt, n, r, p)
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(candidate, digest)


def burn() -> None:
    """Spend what one check costs, so a missing account answers as slowly as a wrong password."""
    _scrypt("x", b"\0" * _SALT_BYTES, SCRYPT_N, SCRYPT_R, SCRYPT_P)


def normalize_username(raw: object) -> str:
    """*raw* stripped and lowercased; empty for anything that is not text."""
    return raw.strip().lower() if isinstance(raw, str) else ""


def username_problem(username: str) -> str:
    """The error code for an unusable *username* (already normalized), else ``""``."""
    return "" if USERNAME_RE.fullmatch(username) else CODE_USERNAME_INVALID


def password_problem(password: object, username: str = "") -> str:
    """The error code for an unusable *password*, else ``""``."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_CHARS:
        return CODE_PASSWORD_TOO_SHORT
    if len(password) > MAX_PASSWORD_CHARS:
        return CODE_PASSWORD_TOO_LONG
    folded = password.lower()
    if folded in _COMMON or len(set(password)) < 4:
        return CODE_PASSWORD_WEAK
    if username and username in folded:
        return CODE_PASSWORD_WEAK
    return ""


__all__ = [
    "CODE_PASSWORD_TOO_LONG",
    "CODE_PASSWORD_TOO_SHORT",
    "CODE_PASSWORD_WEAK",
    "CODE_USERNAME_INVALID",
    "MAX_PASSWORD_CHARS",
    "MIN_PASSWORD_CHARS",
    "burn",
    "hash_password",
    "normalize_username",
    "password_problem",
    "username_problem",
    "verify_password",
]
