"""Cryptographic utilities for evidence encryption, hashing, and secret redaction."""
from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
from cryptography.fernet import Fernet


def derive_fernet_key(secret: str) -> bytes:
    """Derive a URL-safe base64-encoded 32-byte Fernet key from a configuration secret."""
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_bytes(data: bytes, secret: str) -> bytes:
    """Encrypt evidence bytes at rest using Fernet (AES-128-CBC + HMAC-SHA256)."""
    f = Fernet(derive_fernet_key(secret))
    return f.encrypt(data)


def decrypt_bytes(token: bytes, secret: str) -> bytes:
    """Decrypt evidence bytes."""
    f = Fernet(derive_fernet_key(secret))
    return f.decrypt(token)


def sha256_bytes(data: bytes) -> str:
    """Compute hex SHA-256 digest of in-memory bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a file in 64 KiB chunks."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def redact_secret(value: str, salt: str) -> str:
    """Never log plaintext passwords or tokens; return a salted HMAC-SHA256 redaction tag."""
    if not value:
        return ""
    mac = hmac.new(salt.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"[REDACTED:hmac:{mac}]"


def redact_headers(headers: dict[str, str], salt: str) -> dict[str, str]:
    """Redact sensitive HTTP headers (Authorization, Cookie, X-API-Key, etc.) safely."""
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "proxy-authorization"}
    cleaned: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in sensitive:
            cleaned[k] = redact_secret(v, salt)
        else:
            cleaned[k] = v[:512]
    return cleaned

