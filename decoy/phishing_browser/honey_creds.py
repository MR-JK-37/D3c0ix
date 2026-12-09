"""Unique per-link honey-credential generator and reuse alarm detector."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class HoneyCredential:
    """Unique decoy identity minted for one isolated phishing browser session."""

    session_id: str
    username: str
    email: str
    password: str
    token: str
    created_ts_ns: int


class HoneyIdentityProvider:
    """Mints unique honey credentials per link and detects reuse across sessions."""

    def __init__(self) -> None:
        self._by_session: dict[str, HoneyCredential] = {}
        self._by_username: dict[str, HoneyCredential] = {}
        self._by_token: dict[str, HoneyCredential] = {}

    def mint_for_session(self, session_id: str) -> HoneyCredential:
        if session_id in self._by_session:
            return self._by_session[session_id]
        suffix = secrets.token_hex(4)
        username = f"honey_{suffix}"
        cred = HoneyCredential(
            session_id=session_id,
            username=username,
            email=f"{username}@decoy.invalid",
            password=f"Dec0y!{secrets.token_hex(6)}",
            token=f"htk_{secrets.token_hex(12)}",
            created_ts_ns=time.time_ns(),
        )
        self._by_session[session_id] = cred
        self._by_username[cred.username] = cred
        self._by_username[cred.email] = cred
        self._by_token[cred.token] = cred
        return cred

    def check_reuse(
        self,
        *,
        username: str | None = None,
        token: str | None = None,
        current_session_id: str | None = None,
    ) -> HoneyCredential | None:
        """Return the minted HoneyCredential if a honey username/email/token is seen.

        When `current_session_id` is provided and differs from the original
        minted session, this indicates cross-session credential reuse.
        """
        matched: HoneyCredential | None = None
        if username and username in self._by_username:
            matched = self._by_username[username]
        elif token and token in self._by_token:
            matched = self._by_token[token]

        if matched is None:
            return None
        if current_session_id is not None and matched.session_id == current_session_id:
            return None
        return matched

