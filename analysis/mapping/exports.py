"""STIX 2.1, ATT&CK Navigator layer, and Markdown report exporters."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from analysis.mapping.attck import AttckMapping
from analysis.mapping.playbook import OriginTrace, RemovalPlaybook
from analysis.static.apk_analyzer import StaticApkReport


def export_stix_bundle(
    *,
    session_id: str,
    static_report: StaticApkReport | None,
    techniques: list[AttckMapping],
    urls: list[str] | None = None,
) -> dict[str, Any]:
    """Build a STIX 2.1 Bundle JSON object for the session's IOCs and ATT&CK techniques."""
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'd3c0ix.local')}"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": "D3c0ix Deception Platform",
            "identity_class": "system",
        }
    ]

    if static_report is not None:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_OID, static_report.sha256)}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"Sample APK {static_report.package_name or static_report.sha256[:12]}",
                "pattern": f"[file:hashes.'SHA-256' = '{static_report.sha256}']",
                "pattern_type": "stix",
                "valid_from": now,
            }
        )

    for url in (urls or [])[:25]:
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, url)}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"Observed URL {url[:64]}",
                "pattern": f"[url:value = '{url}']",
                "pattern_type": "stix",
                "valid_from": now,
            }
        )

    for tech in techniques:
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, tech.technique_id)}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": tech.technique_name,
                "description": "; ".join(tech.evidence),
                "external_references": [
                    {
                        "source_name": "mitre-mobile-attack",
                        "external_id": tech.technique_id,
                    }
                ],
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_DNS, session_id)}",
        "objects": objects,
    }


def export_navigator_layer(
    *,
    session_id: str,
    techniques: list[AttckMapping],
) -> dict[str, Any]:
    """Build an ATT&CK Navigator v4.5 Mobile layer JSON object."""
    return {
        "name": f"D3c0ix Session {session_id}",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "mobile-attack",
        "description": "Techniques observed in D3c0ix Decoy Twin session",
        "techniques": [
            {
                "techniqueID": t.technique_id,
                "score": 100,
                "color": "#ef4444",
                "comment": "; ".join(t.evidence),
                "enabled": True,
            }
            for t in techniques
        ],
    }


def export_markdown_report(
    *,
    session_id: str,
    verdict: str,
    risk_score: float,
    techniques: list[AttckMapping],
    origin: OriginTrace,
    playbook: RemovalPlaybook,
    static_report: StaticApkReport | None = None,
) -> str:
    lines = [
        f"# D3c0ix Incident & Decoy Report — `{session_id}`",
        "",
        f"- **Verdict**: `{verdict}`",
        f"- **Risk Score**: `{risk_score:.1f}/100`",
        f"- **Origin / Install Source**: `{origin.install_source}`",
        "",
    ]
    if static_report is not None:
        lines.extend(
            [
                "## Static APK Findings",
                f"- **SHA-256**: `{static_report.sha256}`",
                f"- **Package**: `{static_report.package_name or 'unknown'}`",
                f"- **Indicators**: {', '.join(static_report.indicators) or 'none'}",
                "",
            ]
        )
    lines.append("## ATT&CK Mobile Mapping")
    if techniques:
        for t in techniques:
            lines.append(f"- **{t.technique_id} ({t.technique_name})** [{t.tactic}]: {'; '.join(t.evidence)}")
    else:
        lines.append("- None mapped")
    lines.extend(["", "## Removal & Recovery Playbook"])
    for idx, step in enumerate(playbook.steps, start=1):
        lines.append(f"{idx}. {step}")
    lines.append(f"- **Factory Reset Recommended**: `{playbook.factory_reset_recommended}` ({playbook.factory_reset_criteria})")
    return "\n".join(lines)
