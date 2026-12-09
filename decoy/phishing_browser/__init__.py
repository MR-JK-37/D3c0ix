"""Isolated phishing browser decoy and honey-credential identity provider."""

from decoy.phishing_browser.honey_creds import HoneyCredential, HoneyIdentityProvider
from decoy.phishing_browser.service import PhishingBrowserService

__all__ = [
    "HoneyCredential",
    "HoneyIdentityProvider",
    "PhishingBrowserService",
]

