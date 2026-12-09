"""Realistic fake user-data profile and real-device property spoofing for honey_phone."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FakePhoneProfile:
    """Synthetic persona populated into each fresh Redroid container."""

    device_props: dict[str, str] = field(
        default_factory=lambda: {
            "ro.product.manufacturer": "Google",
            "ro.product.brand": "google",
            "ro.product.model": "Pixel 7",
            "ro.product.device": "panther",
            "ro.build.fingerprint": "google/panther/panther:13/TQ3A.230901.001/10750268:user/release-keys",
            "ro.hardware": "panther",
        }
    )
    contacts: list[dict[str, str]] = field(
        default_factory=lambda: [
            {"name": "Aarav Mehta", "phone": "+919820011223"},
            {"name": "Priya Nair", "phone": "+919820044556"},
            {"name": "HDFC Alerts", "phone": "5676712"},
        ]
    )
    sms_messages: list[dict[str, str]] = field(
        default_factory=lambda: [
            {"sender": "HDFC-BANK", "body": "Your A/C XX4912 credited INR 24,500.00."},
            {"sender": "+919820011223", "body": "Did you reach office?"},
        ]
    )
    call_logs: list[dict[str, str]] = field(
        default_factory=lambda: [
            {"number": "+919820011223", "type": "incoming", "duration_s": "42"},
            {"number": "+919820044556", "type": "outgoing", "duration_s": "118"},
        ]
    )
    documents: list[str] = field(
        default_factory=lambda: [
            "/sdcard/Documents/tax_statement_2025.pdf",
            "/sdcard/Pictures/receipt_01.jpg",
        ]
    )


def build_fake_phone_profile() -> FakePhoneProfile:
    return FakePhoneProfile()

