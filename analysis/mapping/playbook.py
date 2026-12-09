"""Origin tracing and per-finding removal & recovery playbooks."""

from __future__ import annotations

from dataclasses import dataclass, field

from analysis.static.apk_analyzer import StaticApkReport


@dataclass(frozen=True)
class OriginTrace:
    install_source: str
    signature_chain_sha256: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass(frozen=True)
class RemovalPlaybook:
    package_or_target: str
    severity: str
    steps: list[str]
    factory_reset_recommended: bool
    factory_reset_criteria: str


def build_origin_trace(
    *,
    source: str,
    static_report: StaticApkReport | None = None,
    redirect_chain: list[str] | None = None,
) -> OriginTrace:
    certs = static_report.certificates_sha256 if static_report else []
    redirects = list(redirect_chain or [])
    notes = (
        "APK signing certificate SHA-256 extracted from META-INF; "
        "Android stock PackageManager provides initiatingPackageName where available."
    )
    return OriginTrace(
        install_source=source,
        signature_chain_sha256=certs,
        redirect_chain=redirects,
        notes=notes,
    )


def build_removal_playbook(
    *,
    target: str,
    severity: str,
    static_report: StaticApkReport | None = None,
    honeytoken_or_exfil_observed: bool = False,
) -> RemovalPlaybook:
    steps: list[str] = []
    if static_report is not None and static_report.accessibility_abuse:
        steps.append("Revoke Accessibility Service permission in Settings -> Accessibility before uninstalling.")
    if static_report is not None and static_report.device_admin_bind:
        steps.append("Deactivate Device Admin app in Settings -> Security -> Device admin apps.")

    steps.append(f"Uninstall or block '{target}' via D3c0ix Guard Tier 0 Guided Uninstall (or higher tier).")

    if honeytoken_or_exfil_observed:
        steps.append("Rotate passwords and revoke active sessions for any accounts accessed on this device.")
        steps.append("Notify your bank/financial provider if banking credentials or OTPs were entered.")

    if static_report is not None and static_report.sms_api:
        steps.append("Check SMS/call forwarding USSD status (*#21#) and disable unknown forwarding (##002#).")

    steps.append("Verify Play Protect scan is clean after removal.")

    factory_reset = bool(
        severity == "critical"
        and static_report is not None
        and (static_report.device_admin_bind or static_report.dynamic_code_loading)
    )
    criteria = (
        "Recommended when Device Admin persistence + runtime code loading are combined or uninstall is blocked."
    )
    return RemovalPlaybook(
        package_or_target=target,
        severity=severity,
        steps=steps,
        factory_reset_recommended=factory_reset,
        factory_reset_criteria=criteria,
    )

