"""Password fingerprinting. Plaintext passwords are never stored or reported."""

from __future__ import annotations

import hashlib
import secrets


class PasswordHasher:
    """Truncated salted SHA-256.

    The salt is random per run (unless given, e.g. in tests), so digests cannot
    be matched against precomputed tables and are not comparable across runs.
    The digest only answers "same password or different password?".
    """

    def __init__(self, salt: bytes | None = None, length: int = 12) -> None:
        self._salt = salt if salt is not None else secrets.token_bytes(16)
        self._length = length

    def digest(self, password: bytes) -> str:
        return hashlib.sha256(self._salt + password).hexdigest()[: self._length]
