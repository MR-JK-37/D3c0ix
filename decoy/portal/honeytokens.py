"""Honey accounts and canary tokens for the decoy portal.

None of these credentials or tokens are real. They exist purely so that
any attempted use of them (login attempts, API calls presenting them as
bearer tokens, etc.) can be tagged for later analysis. The portal ALWAYS
returns a generic failure response regardless of whether a submitted
credential matches one of these honey accounts — matching is only used
to set `labels["honeytoken_used"] = "true"` on the logged Event.
"""

from __future__ import annotations

# username -> password. Deliberately weak/plausible-looking so they are
# attractive targets for credential stuffing / brute force attempts.
HONEY_ACCOUNTS: dict[str, str] = {
    "admin": "Summer2024!",
    "svc_backup": "B@ckup123",
    "root": "toor",
}

# Fake canary API keys/tokens that look real but grant no access anywhere.
# Returned verbatim nowhere in normal traffic; exist so that if an
# attacker exfiltrates and later tries to *use* one of these (e.g. as a
# bearer token against this or another decoy endpoint), that use can be
# flagged as a honeytoken interaction.
CANARY_API_KEYS: tuple[str, ...] = (
    "sk_live_decoy_4f3a9c2b8e1d47b6a90c5f2e1b3d8a7c",
    "ghp_decoyDEADBEEFCAFEBABE1234567890abcd",
    "aws_decoy_AKIA00000000DEC0Y1EXAMPLE",
)


def is_honey_account(username: str) -> bool:
    return username in HONEY_ACCOUNTS


def is_canary_token(token: str) -> bool:
    return token in CANARY_API_KEYS
