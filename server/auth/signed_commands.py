"""Ed25519 signed command channel with allowlist, nonce, expiry, and protected-package guard."""

from __future__ import annotations

import base64
import re
import secrets
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALLOWED_ACTIONS = frozenset(
    {
        "OBSERVE",
        "CONTAIN_SUSPEND",
        "CONTAIN_REVOKE_PERMS",
        "EVICT_UNINSTALL",
    }
)

PROTECTED_PACKAGE_PREFIXES = (
    "android",
    "com.android.",
    "com.google.android.",
    "com.d3c0ix.guard",
)

PACKAGE_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")


@dataclass(frozen=True)
class SignedCommand:
    action: str
    target_package: str
    response_mode: str
    nonce: str
    exp_ts: int
    signature_b64: str

    def canonical_bytes(self) -> bytes:
        msg = f"{self.action}|{self.target_package}|{self.response_mode}|{self.nonce}|{self.exp_ts}"
        return msg.encode("utf-8")


def validate_target_package(package_name: str) -> None:
    if not PACKAGE_NAME_RE.match(package_name):
        raise ValueError(f"Invalid Android package name: {package_name!r}")
    for prefix in PROTECTED_PACKAGE_PREFIXES:
        if package_name == prefix or package_name.startswith(prefix):
            raise ValueError(f"Refusing to target protected package: {package_name!r}")


class SignedCommandAuthority:
    """Signs and verifies Ed25519 cloud-to-device commands."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._seen_nonces: set[str] = set()

    def public_key_spki_b64(self) -> str:
        der = self._public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(der).decode("ascii")

    def sign_command(
        self,
        *,
        action: str,
        target_package: str,
        response_mode: str = "CONTAIN",
        ttl_seconds: int = 120,
    ) -> SignedCommand:
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"Action {action!r} is not in ALLOWED_ACTIONS")
        validate_target_package(target_package)
        nonce = secrets.token_hex(16)
        exp_ts = int(time.time()) + max(1, ttl_seconds)
        unsigned = SignedCommand(
            action=action,
            target_package=target_package,
            response_mode=response_mode,
            nonce=nonce,
            exp_ts=exp_ts,
            signature_b64="",
        )
        sig = self._private_key.sign(unsigned.canonical_bytes())
        return SignedCommand(
            action=action,
            target_package=target_package,
            response_mode=response_mode,
            nonce=nonce,
            exp_ts=exp_ts,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )

    def verify_command(self, cmd: SignedCommand, *, now_ts: int | None = None) -> tuple[bool, str]:
        if cmd.action not in ALLOWED_ACTIONS:
            return False, "action_not_allowlisted"
        try:
            validate_target_package(cmd.target_package)
        except ValueError as exc:
            return False, str(exc)

        now = int(time.time()) if now_ts is None else now_ts
        if cmd.exp_ts < now:
            return False, "command_expired"
        if cmd.nonce in self._seen_nonces:
            return False, "nonce_replayed"

        try:
            sig = base64.b64decode(cmd.signature_b64)
            self._public_key.verify(sig, cmd.canonical_bytes())
        except (InvalidSignature, ValueError):
            return False, "invalid_signature"

        self._seen_nonces.add(cmd.nonce)
        return True, "ok"

