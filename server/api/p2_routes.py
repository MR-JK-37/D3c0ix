"""P2 API routes: static APK analysis trigger, incident reports, STIX 2.1, and ATT&CK Navigator."""

import os
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from analysis.mapping.attck import map_to_attck_mobile
from analysis.mapping.exports import (
    export_markdown_report,
    export_navigator_layer,
    export_stix_bundle,
)
from analysis.mapping.playbook import build_origin_trace, build_removal_playbook
from analysis.static.apk_analyzer import StaticApkReport, analyze_apk_file
from decoy.c2.emulator import profile_from_static_report
from server.models import ClassificationRow, EventRow, RiskScoreRow, SessionRow


def create_p2_router(
    *,
    get_db_dep: Any,
    quarantine_dir: Path | None = None,
) -> APIRouter:
    router = APIRouter(tags=["p2"])
    q_dir = quarantine_dir or Path(os.environ.get("D3C0IX_QUARANTINE_DIR", "/tmp/decoix-quarantine"))

    async def _load_session_context(
        session_id: str,
        db: AsyncSession,
    ) -> tuple[SessionRow, list[EventRow], ClassificationRow | None, RiskScoreRow | None]:
        sess = (
            await db.execute(select(SessionRow).where(SessionRow.session_id == session_id))
        ).scalar_one_or_none()
        if sess is None:
            raise HTTPException(status_code=404, detail="Session not found")

        events = (
            await db.execute(
                select(EventRow).where(EventRow.session_id == session_id).order_by(EventRow.ts_ns.asc())
            )
        ).scalars().all()
        cls = (
            await db.execute(
                select(ClassificationRow)
                .where(ClassificationRow.session_id == session_id)
                .order_by(ClassificationRow.created_ts_ns.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        risk = (
            await db.execute(
                select(RiskScoreRow)
                .where(RiskScoreRow.session_id == session_id)
                .order_by(RiskScoreRow.created_ts_ns.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        return sess, list(events), cls, risk

    def _find_static_report(events: list[EventRow]) -> StaticApkReport | None:
        for ev in events:
            sha = ev.labels.get("sha256") if isinstance(ev.labels, dict) else None
            if isinstance(sha, str) and len(sha) == 64:
                apk_path = q_dir / f"{sha}.apk"
                if apk_path.exists():
                    return analyze_apk_file(apk_path)
        return None

    @router.post("/apks/{sha256}/analyze")
    async def analyze_quarantined_apk(sha256: str) -> dict[str, Any]:
        normalized = sha256.strip().lower()
        apk_path = q_dir / f"{normalized}.apk"
        if not apk_path.exists():
            raise HTTPException(status_code=404, detail="Quarantined APK not found")
        report = analyze_apk_file(apk_path)
        c2_profile = profile_from_static_report(report)
        techniques = map_to_attck_mobile(static_report=report)
        return {
            "static_report": report.model_dump(),
            "c2_profile": {"profile_name": c2_profile.profile_name, "commands": c2_profile.commands},
            "attck_mobile": [
                {
                    "technique_id": t.technique_id,
                    "technique_name": t.technique_name,
                    "tactic": t.tactic,
                    "evidence": t.evidence,
                }
                for t in techniques
            ],
        }

    @router.get("/sessions/{session_id}/report")
    async def get_session_report(
        session_id: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
        format: str = "json",
    ) -> Any:
        sess, events, cls, risk = await _load_session_context(session_id, db)
        static_report = _find_static_report(events)
        actions = [e.action for e in events]
        attack_cat = cls.attack_type if cls else "unknown"
        severity = risk.severity if risk else "low"
        score = risk.score if risk else 0.0
        techniques = map_to_attck_mobile(
            static_report=static_report,
            event_actions=actions,
            attack_category=attack_cat,
        )
        redirects = [e.target for e in events if e.action == "phishing_redirect"]
        honey_used = any(
            isinstance(e.labels, dict) and e.labels.get("honeytoken_used") == "true"
            for e in events
        )
        origin = build_origin_trace(
            source=sess.source,
            static_report=static_report,
            redirect_chain=redirects,
        )
        target_name = (
            static_report.package_name
            if static_report and static_report.package_name
            else (events[0].target if events else sess.session_id)
        )
        playbook = build_removal_playbook(
            target=target_name,
            severity=severity,
            static_report=static_report,
            honeytoken_or_exfil_observed=honey_used or "phishing_exfil_attempt" in actions,
        )

        if format == "markdown":
            md = export_markdown_report(
                session_id=session_id,
                verdict=attack_cat,
                risk_score=score,
                techniques=techniques,
                origin=origin,
                playbook=playbook,
                static_report=static_report,
            )
            return PlainTextResponse(md, media_type="text/markdown")

        return {
            "session_id": session_id,
            "verdict": attack_cat,
            "risk_score": score,
            "severity": severity,
            "static_report": static_report.model_dump() if static_report else None,
            "attck_mobile": [
                {
                    "technique_id": t.technique_id,
                    "technique_name": t.technique_name,
                    "tactic": t.tactic,
                    "evidence": t.evidence,
                }
                for t in techniques
            ],
            "origin_trace": {
                "install_source": origin.install_source,
                "signature_chain_sha256": origin.signature_chain_sha256,
                "redirect_chain": origin.redirect_chain,
                "notes": origin.notes,
            },
            "removal_playbook": {
                "target": playbook.package_or_target,
                "severity": playbook.severity,
                "steps": playbook.steps,
                "factory_reset_recommended": playbook.factory_reset_recommended,
                "factory_reset_criteria": playbook.factory_reset_criteria,
            },
        }

    @router.get("/sessions/{session_id}/stix")
    async def get_session_stix(
        session_id: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> dict[str, Any]:
        _, events, cls, _ = await _load_session_context(session_id, db)
        static_report = _find_static_report(events)
        techniques = map_to_attck_mobile(
            static_report=static_report,
            event_actions=[e.action for e in events],
            attack_category=cls.attack_type if cls else None,
        )
        urls = [e.target for e in events if e.target.startswith("http")]
        if static_report:
            urls.extend(static_report.urls)
        return export_stix_bundle(
            session_id=session_id,
            static_report=static_report,
            techniques=techniques,
            urls=list(dict.fromkeys(urls)),
        )

    @router.get("/sessions/{session_id}/navigator")
    async def get_session_navigator(
        session_id: str,
        db: Annotated[AsyncSession, Depends(get_db_dep)],
    ) -> dict[str, Any]:
        _, events, cls, _ = await _load_session_context(session_id, db)
        static_report = _find_static_report(events)
        techniques = map_to_attck_mobile(
            static_report=static_report,
            event_actions=[e.action for e in events],
            attack_category=cls.attack_type if cls else None,
        )
        return export_navigator_layer(session_id=session_id, techniques=techniques)

    return router

