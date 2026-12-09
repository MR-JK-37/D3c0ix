"""Justified MITRE ATT&CK technique mapping (only when evidence supports a technique)."""
from __future__ import annotations

from shared.schemas import AttackCategory

CATEGORY_TO_MITRE: dict[AttackCategory, list[str]] = {
    AttackCategory.PORT_SCANNING: ["T1046 (Network Service Discovery)"],
    AttackCategory.SERVICE_ENUMERATION: ["T1046 (Network Service Discovery)", "T1592 (Gather Victim Host Information)"],
    AttackCategory.BRUTE_FORCE: ["T1110.001 (Password Guessing)"],
    AttackCategory.PASSWORD_SPRAYING: ["T1110.003 (Password Spraying)"],
    AttackCategory.WEB_EXPLOITATION: ["T1190 (Exploit Public-Facing Application)"],
    AttackCategory.COMMAND_INJECTION: ["T1059 (Command and Scripting Interpreter)"],
    AttackCategory.SQL_INJECTION: ["T1190 (Exploit Public-Facing Application)"],
    AttackCategory.PATH_TRAVERSAL: ["T1083 (File and Directory Discovery)"],
    AttackCategory.RCE_ATTEMPT: ["T1190 (Exploit Public-Facing Application)", "T1059 (Command and Scripting Interpreter)"],
    AttackCategory.MALWARE_DELIVERY: ["T1105 (Ingress Tool Transfer)"],
    AttackCategory.SUSPICIOUS_UPLOAD: ["T1105 (Ingress Tool Transfer)"],
    AttackCategory.C2_COMMUNICATION: ["T1071 (Application Layer Protocol)"],
    AttackCategory.LATERAL_MOVEMENT: ["T1021 (Remote Services)"],
    # Note: Reconnaissance, API abuse, Bot activity, Unknown behaviour are NOT forced into MITRE
}


def map_mitre_techniques(category: AttackCategory, evidence: list[str]) -> list[str]:
    """Return justified MITRE ATT&CK techniques if evidence is non-empty."""
    if not evidence:
        return []
    return list(CATEGORY_TO_MITRE.get(category, []))

