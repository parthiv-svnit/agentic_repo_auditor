"""Password hashing with scrypt (Python standard library, no extra dependency).

scrypt is memory-hard: every guess costs an attacker ~16 MB of RAM as well as
CPU time, which makes GPU and ASIC cracking of a leaked database expensive.

Stored format: ``scrypt$<n>$<r>$<p>$<salt b64>$<hash b64>``. The cost
parameters travel with each hash, so they can be raised later and old hashes
upgraded at the next successful login (``needs_rehash``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

N, R, P = 2**14, 8, 1  # ~16 MB and ~50 ms per hash on a typical server core
DKLEN = 32
MIN_LENGTH, MAX_LENGTH = 8, 128  # the cap stops multi-megabyte "passwords" being hashed

# Verifying against this when the account does not exist keeps response timing
# the same, so timing cannot reveal which emails are registered.
_DUMMY = None


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=DKLEN, maxmem=64 * 1024 * 1024)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${N}${R}${P}${_b64(salt)}${_b64(_derive(password, salt, N, R, P))}"


def verify_password(password: str, stored: str | None) -> bool:
    global _DUMMY
    if not stored:
        _DUMMY = _DUMMY or hash_password(secrets.token_urlsafe(16))
        verify_password(password, _DUMMY)  # same work as a real check
        return False
    try:
        scheme, n, r, p, salt, expected = stored.split("$")
        if scheme != "scrypt":
            return False
        actual = _derive(password, base64.b64decode(salt), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, base64.b64decode(expected))


def needs_rehash(stored: str) -> bool:
    return not stored.startswith(f"scrypt${N}${R}${P}$")


def password_problem(password: str, email: str = "") -> str | None:
    """A user-facing reason the password is unacceptable, or None."""
    if len(password) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters."
    if len(password) > MAX_LENGTH:
        return f"Use at most {MAX_LENGTH} characters."
    if len(set(password)) < 4:
        return "That password is too repetitive."
    if email and password.lower() in {email.lower(), email.split("@")[0].lower()}:
        return "Don't use your email address as your password."
    if password.lower() in _COMMON:
        return "That password is too common."
    return None


EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$")
_COMMON = frozenset({
    "password", "password1", "password123", "12345678", "123456789", "1234567890", "qwertyuiop",
    "qwerty123", "iloveyou", "11111111", "abc12345", "letmein1", "welcome1", "admin123", "passw0rd",
    "sunshine", "princess", "football", "baseball", "superman", "trustno1", "1q2w3e4r",
})


def normalise_email(email: str) -> str | None:
    value = email.strip().lower()
    return value if len(value) <= 254 and EMAIL.match(value) else None
