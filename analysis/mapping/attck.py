"""ATT&CK Mobile technique mapper with concrete evidence links."""

from __future__ import annotations

from dataclasses import dataclass, field

from analysis.static.apk_analyzer import StaticApkReport


@dataclass(frozen=True)
class AttckMapping:
    technique_id: str
    technique_name: str
    tactic: str
    evidence: list[str] = field(default_factory=list)


def map_to_attck_mobile(
    *,
    static_report: StaticApkReport | None = None,
    event_actions: list[str] | None = None,
    attack_category: str | None = None,
) -> list[AttckMapping]:
    """Map static APK findings, dynamic/decoy event actions, and category to ATT&CK Mobile."""
    mappings: dict[str, AttckMapping] = {}
    actions = set(event_actions or [])

    def _add(tid: str, name: str, tactic: str, ev: str) -> None:
        if tid in mappings:
            mappings[tid].evidence.append(ev)
        else:
            mappings[tid] = AttckMapping(
                technique_id=tid,
                technique_name=name,
                tactic=tactic,
                evidence=[ev],
            )

    if static_report is not None:
        if static_report.accessibility_abuse:
            _add("T1453", "Abuse Accessibility Features", "Privilege Escalation", "AXML/DEX AccessibilityService indicator")
        if static_report.dynamic_code_loading:
            _add("T1407", "Download New Code at Runtime", "Defense Evasion", "DexClassLoader / PathClassLoader detected")
        if static_report.sms_api or "android.permission.READ_SMS" in static_report.permissions:
            _add("T1582", "SMS Control", "Collection", "SmsManager API or READ_SMS permission")
        if static_report.runtime_exec:
            _add("T1623", "Command and Scripting Interpreter", "Execution", "Runtime.exec / ProcessBuilder usage")
        if static_report.urls or static_report.ips:
            _add("T1437", "Application Layer Protocol", "Command and Control", f"Embedded C2 URLs/IPs ({len(static_report.urls) + len(static_report.ips)})")
        if "android.permission.READ_CONTACTS" in static_report.permissions:
            _add("T1636", "Protected User Data", "Collection", "READ_CONTACTS permission requested")

    if any(a.startswith("phishing_") for a in actions) or attack_category == "phishing":
        _add("T1660", "Phishing", "Initial Access", "Phishing browser decoy interaction")
    if "phishing_exfil_attempt" in actions or "phishing_login_form_detected" in actions:
        _add("T1417", "Input Capture", "Credential Access", "Credential harvesting form / exfil attempt observed")
    if any(a.startswith("c2_") for a in actions):
        _add("T1437", "Application Layer Protocol", "Command and Control", "C2 emulator beacon/command exchange observed")
    if "frida_sms_send" in actions:
        _add("T1582", "SMS Control", "Collection", "Dynamic Frida hook observed SmsManager.sendTextMessage")
    if "frida_dex_class_loader" in actions:
        _add("T1407", "Download New Code at Runtime", "Defense Evasion", "Dynamic Frida hook observed DexClassLoader")

    return list(mappings.values())

