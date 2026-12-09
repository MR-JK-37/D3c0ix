"""Explainable session risk scoring (PAVE-07).

Separates risk_score (0-100), severity, confidence, and novelty_score.
"""
from __future__ import annotations

from intelligence.behavioural import SessionFeatures
from shared.schemas import AttackCategory, ClassificationResult, RiskFactor, RiskScoreBreakdown, SeverityLevel

CATEGORY_BASE_RISK: dict[AttackCategory, float] = {
    AttackCategory.BENIGN: 0.0,
    AttackCategory.RECONNAISSANCE: 12.0,
    AttackCategory.PORT_SCANNING: 18.0,
    AttackCategory.SERVICE_ENUMERATION: 25.0,
    AttackCategory.BOT_ACTIVITY: 22.0,
    AttackCategory.BRUTE_FORCE: 42.0,
    AttackCategory.PASSWORD_SPRAYING: 48.0,
    AttackCategory.API_ABUSE: 45.0,
    AttackCategory.PATH_TRAVERSAL: 58.0,
    AttackCategory.AUTH_BYPASS: 65.0,
    AttackCategory.SQL_INJECTION: 68.0,
    AttackCategory.WEB_EXPLOITATION: 65.0,
    AttackCategory.COMMAND_INJECTION: 75.0,
    AttackCategory.RCE_ATTEMPT: 82.0,
    AttackCategory.SUSPICIOUS_UPLOAD: 70.0,
    AttackCategory.MALWARE_DELIVERY: 85.0,
    AttackCategory.C2_COMMUNICATION: 80.0,
    AttackCategory.LATERAL_MOVEMENT: 78.0,
    AttackCategory.UNKNOWN_BEHAVIOUR: 40.0,
}


def compute_risk_score(
    features: SessionFeatures,
    classification: ClassificationResult,
    novelty_score: float = 0.0,
    correlation_confidence: float = 0.0,
    threat_intel_match: bool = False,
) -> RiskScoreBreakdown:
    factors: list[RiskFactor] = []

    base = CATEGORY_BASE_RISK.get(classification.category, 20.0)
    factors.append(RiskFactor(
        name="Attack Category",
        contribution=base,
        detail=f"{classification.category.value} baseline impact",
    ))

    action_bonus = min(15.0, len(features.signals) * 3.5)
    if action_bonus > 0:
        factors.append(RiskFactor(
            name="Suspicious Action Volume",
            contribution=round(action_bonus, 2),
            detail=f"{len(features.signals)} distinct suspicious behavioural signals",
        ))

    payload_bonus = 10.0 if features.payload_count > 0 else 0.0
    if payload_bonus > 0:
        factors.append(RiskFactor(
            name="Payload Evidence",
            contribution=payload_bonus,
            detail=f"{features.payload_count} payload/file transfer(s) captured",
        ))

    corr_bonus = round(correlation_confidence * 10.0, 2) if correlation_confidence >= 0.55 else 0.0
    if corr_bonus > 0:
        factors.append(RiskFactor(
            name="Cross-Session Correlation",
            contribution=corr_bonus,
            detail=f"Correlated with peer sessions (confidence {correlation_confidence:.2f})",
        ))

    intel_bonus = 12.0 if threat_intel_match else 0.0
    if intel_bonus > 0:
        factors.append(RiskFactor(
            name="Threat Intelligence Match",
            contribution=intel_bonus,
            detail="Matched known malicious indicator in Threat Intelligence store",
        ))

    novelty_bonus = round(novelty_score * 8.0, 2) if novelty_score >= 0.65 else 0.0
    if novelty_bonus > 0:
        factors.append(RiskFactor(
            name="Behavioural Novelty",
            contribution=novelty_bonus,
            detail=f"Deviates from baseline (novelty {novelty_score:.2f})",
        ))

    total = min(100.0, round(sum(f.contribution for f in factors), 2))

    if total >= 80:
        severity = SeverityLevel.CRITICAL
    elif total >= 60:
        severity = SeverityLevel.HIGH
    elif total >= 35:
        severity = SeverityLevel.MEDIUM
    elif total >= 15:
        severity = SeverityLevel.LOW
    else:
        severity = SeverityLevel.INFO

    explanation = "; ".join(f"{f.name} (+{f.contribution:.1f}: {f.detail})" for f in factors)

    return RiskScoreBreakdown(
        risk_score=total,
        severity=severity,
        confidence=classification.confidence,
        novelty_score=round(novelty_score, 3),
        factors=factors,
        explanation=explanation,
    )

