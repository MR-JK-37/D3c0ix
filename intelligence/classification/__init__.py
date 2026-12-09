"""Attack classification engine (PAVE-04) with evidence and confidence."""
from __future__ import annotations

from intelligence.behavioural import SessionFeatures
from intelligence.mitre_mapping import map_mitre_techniques
from shared.schemas import AttackCategory, ClassificationResult


def classify_session(features: SessionFeatures, is_novel: bool = False) -> ClassificationResult:
    """Classify a session's behaviour into PAVE-04 categories with evidence and confidence."""
    if features.benign_crawler_only:
        return ClassificationResult(
            category=AttackCategory.BENIGN,
            confidence=0.9,
            evidence=["Only standard crawler/health endpoints accessed with zero exploit or auth indicators"],
            mitre_techniques=[],
        )

    evidence = list(features.signals)

    # Priority order: highest-impact concrete exploit/payload indicators first
    if features.rce_hits > 0:
        cat = AttackCategory.RCE_ATTEMPT
        conf = min(0.95, 0.75 + 0.08 * features.rce_hits)
    elif features.cmdi_hits > 0:
        cat = AttackCategory.COMMAND_INJECTION
        conf = min(0.95, 0.75 + 0.08 * features.cmdi_hits)
    elif features.sqli_hits > 0:
        cat = AttackCategory.SQL_INJECTION
        conf = min(0.95, 0.75 + 0.08 * features.sqli_hits)
    elif features.traversal_hits > 0:
        cat = AttackCategory.PATH_TRAVERSAL
        conf = min(0.92, 0.72 + 0.08 * features.traversal_hits)
    elif features.payload_count > 0:
        cat = AttackCategory.MALWARE_DELIVERY
        conf = min(0.90, 0.70 + 0.08 * features.payload_count)
    elif features.auth_bypass_hits > 0:
        cat = AttackCategory.AUTH_BYPASS
        conf = min(0.90, 0.72 + 0.08 * features.auth_bypass_hits)
    elif features.auth_failures >= 4 and features.username_diversity >= 4:
        cat = AttackCategory.PASSWORD_SPRAYING
        conf = min(0.92, 0.72 + 0.03 * features.username_diversity)
    elif features.auth_failures >= 5:
        cat = AttackCategory.BRUTE_FORCE
        conf = min(0.94, 0.70 + 0.03 * features.auth_failures)
    elif features.enum_hits >= 2 or (features.endpoint_diversity >= 6 and features.error_response_count >= 4):
        cat = AttackCategory.SERVICE_ENUMERATION
        conf = min(0.88, 0.65 + 0.03 * features.endpoint_diversity)
    elif features.command_count > 0:
        cat = AttackCategory.WEB_EXPLOITATION if features.method_diversity > 0 else AttackCategory.C2_COMMUNICATION
        conf = 0.68
        evidence.append(f"Shell/command activity observed ({features.command_count} commands)")
    elif features.request_frequency > 5.0 and features.event_count >= 10:
        cat = AttackCategory.BOT_ACTIVITY
        conf = 0.72
    elif is_novel:
        # PAVE-06: New patterns must be classified as unknown until investigated
        cat = AttackCategory.UNKNOWN_BEHAVIOUR
        conf = 0.60
        evidence.append("Behavioural feature vector deviates from baseline without matching known rules")
    elif features.auth_failures >= 1:
        cat = AttackCategory.RECONNAISSANCE
        conf = 0.55
        evidence.append(f"Low-volume authentication probing ({features.auth_failures} failures)")
    else:
        cat = AttackCategory.RECONNAISSANCE
        conf = 0.45
        if not evidence:
            evidence.append("Initial unauthenticated service interaction")

    return ClassificationResult(
        category=cat,
        confidence=round(conf, 3),
        evidence=evidence,
        mitre_techniques=map_mitre_techniques(cat, evidence),
    )

