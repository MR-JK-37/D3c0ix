"""Multi-session behavioural correlation (PAVE-05).

Never assumes two sessions belong to the same attacker solely because they share an IP address.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable


@dataclass
class SessionFingerprint:
    session_id: str
    source_ip: str
    dest_service: str
    usernames: set[str] = field(default_factory=set)
    secret_hmacs: set[str] = field(default_factory=set)
    payload_hashes: set[str] = field(default_factory=set)
    path_sequence: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()
    attack_category: str = ""


@dataclass
class CorrelationMatch:
    cluster_id: str | None
    correlation_confidence: float
    matched_sessions: list[str]
    reasons: list[str]


def correlate_session(
    target: SessionFingerprint,
    peers: Iterable[SessionFingerprint],
    threshold: float = 0.55,
) -> CorrelationMatch:
    """Compute evidence-backed correlation confidence between target session and peers."""
    best_score = 0.0
    matched: list[str] = []
    reasons: list[str] = []

    for peer in peers:
        if peer.session_id == target.session_id:
            continue
        score = 0.0
        peer_reasons: list[str] = []

        # IP alone is 0.25 (< threshold 0.55), so IP-only NEVER triggers correlation
        if target.source_ip and target.source_ip == peer.source_ip:
            score += 0.25
            peer_reasons.append(f"Shared source IP {target.source_ip} (weak signal)")

        shared_users = target.usernames & peer.usernames
        if shared_users:
            score += 0.30
            peer_reasons.append(f"Reused usernames: {sorted(shared_users)[:3]}")

        shared_secrets = target.secret_hmacs & peer.secret_hmacs
        if shared_secrets:
            score += 0.35
            peer_reasons.append(f"Reused credential HMACs ({len(shared_secrets)})")

        shared_payloads = target.payload_hashes & peer.payload_hashes
        if shared_payloads:
            score += 0.55
            peer_reasons.append(f"Shared payload SHA-256 ({next(iter(shared_payloads))[:12]}...)")

        if target.path_sequence and peer.path_sequence:
            overlap = len(set(target.path_sequence) & set(peer.path_sequence)) / max(
                len(set(target.path_sequence) | set(peer.path_sequence)), 1
            )
            if overlap >= 0.6 and len(target.path_sequence) >= 2:
                score += 0.35
                peer_reasons.append(f"Similar request path fingerprint ({overlap:.0%} overlap)")

        if target.commands and peer.commands:
            cmd_overlap = len(set(target.commands) & set(peer.commands)) / max(
                len(set(target.commands) | set(peer.commands)), 1
            )
            if cmd_overlap >= 0.5:
                score += 0.40
                peer_reasons.append(f"Repeated command sequence ({cmd_overlap:.0%} overlap)")

        score = min(1.0, score)
        if score >= threshold:
            matched.append(peer.session_id)
            if score > best_score:
                best_score = score
                reasons = peer_reasons

    if not matched:
        return CorrelationMatch(cluster_id=None, correlation_confidence=0.0, matched_sessions=[], reasons=[])

    anchor = min([target.session_id, *matched])
    cluster_id = f"cluster-{anchor[:12]}"
    return CorrelationMatch(
        cluster_id=cluster_id,
        correlation_confidence=round(best_score, 3),
        matched_sessions=matched,
        reasons=reasons,
    )

