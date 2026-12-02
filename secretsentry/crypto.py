"""Encrypt stored third-party credentials at rest.

Connection tokens (a user's Slack token, a registry password) are the one place
SecretSentry holds a live secret, so they are never written in the clear. Fernet
(AES-128-CBC + HMAC-SHA256, authenticated) is used with a key from
SECRETSENTRY_SECRET_KEY (a urlsafe-base64 32-byte key). If that is unset, a key is
generated once and persisted next to the database in secretsentry.key (gitignored,
0600), so the app works out of the box while the tokens stay unreadable on disk.

This protects data at rest; it is not a substitute for filesystem permissions.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet


@lru_cache(maxsize=1)
def _fernet() -> Fernet:
    key = os.environ.get("SECRETSENTRY_SECRET_KEY")
    if not key:
        path = Path(os.environ.get("SECRETSENTRY_KEY_FILE", "secretsentry.key"))
        if path.exists():
            key = path.read_text(encoding="utf-8").strip()
        else:
            key = Fernet.generate_key().decode()
            path.write_text(key, encoding="utf-8")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()
