"""Honeypot adapter registry."""
from __future__ import annotations

from honeypot.adapters.base import HoneypotAdapter
from honeypot.adapters.cowrie import CowrieAdapter
from honeypot.adapters.dionaea import DionaeaAdapter
from honeypot.adapters.opencanary import OpenCanaryAdapter

ADAPTERS: dict[str, HoneypotAdapter] = {
    "cowrie": CowrieAdapter(),
    "opencanary": OpenCanaryAdapter(),
    "dionaea": DionaeaAdapter(),
}

