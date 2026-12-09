"""Tests for P2: static APK analyzer, Frida hooks, C2 emulator, honey_phone, and mapping/exports."""

from __future__ import annotations

import hashlib
import io
import struct
import uuid
import zipfile

import httpx
import pytest
from sqlalchemy import text

from analysis.dynamic.frida_hooks import FRIDA_HOOK_SCRIPT, normalize_frida_message
from analysis.mapping.attck import map_to_attck_mobile
from analysis.mapping.exports import (
    export_markdown_report,
    export_navigator_layer,
    export_stix_bundle,
)
from analysis.mapping.playbook import build_origin_trace, build_removal_playbook
from analysis.static.apk_analyzer import analyze_apk_bytes
from decoy.c2.emulator import C2EmulatorService, profile_from_static_report
from decoy.honey_phone.manager import HoneyPhoneManager
from server.api.app import create_api_app
from server.ingest.stream import EVENTS_STREAM, EventStream
from server.models import ClassificationRow, EventRow, RiskScoreRow, SessionRow


def _build_test_axml(strings: list[str]) -> bytes:
    data_buf = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(data_buf))
        raw = s.encode("utf-8")
        data_buf.append(len(s) & 0x7F)
        data_buf.append(len(raw) & 0x7F)
        data_buf.extend(raw)
        data_buf.append(0)
    pool_header = 28
    strings_start = pool_header + len(strings) * 4
    pool_size = strings_start + len(data_buf)
    total_size = 8 + pool_size
    out = bytearray()
    out.extend(struct.pack("<HHI", 0x0003, 8, total_size))
    out.extend(struct.pack("<HHI", 0x0001, pool_header, pool_size))
    out.extend(struct.pack("<IIIII", len(strings), 0, 1 << 8, strings_start, 0))
    for off in offsets:
        out.extend(struct.pack("<I", off))
    out.extend(data_buf)
    return bytes(out)


def _build_test_dex(strings: list[str]) -> bytes:
    header_size = 112
    string_ids_off = header_size
    data_start = string_ids_off + len(strings) * 4
    data_buf = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(data_start + len(data_buf))
        raw = s.encode("utf-8")
        data_buf.append(len(s) & 0x7F)
        data_buf.extend(raw)
        data_buf.append(0)
    buf = bytearray(data_start)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", buf, 56, len(strings), string_ids_off)
    for idx, off in enumerate(offsets):
        struct.pack_into("<I", buf, string_ids_off + idx * 4, off)
    buf.extend(data_buf)
    return bytes(buf)


def _build_fixture_apk() -> bytes:
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            _build_test_axml(
                [
                    "com.fixture.banker",
                    "android.permission.READ_SMS",
                    "android.permission.READ_CONTACTS",
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                ]
            ),
        )
        zf.writestr(
            "classes.dex",
            _build_test_dex(
                [
                    "https://c2.example.invalid/beacon",
                    "dalvik.system.DexClassLoader",
                    "android.telephony.SmsManager",
                    "java.lang.Runtime.getRuntime",
                ]
            ),
        )
        zf.writestr("META-INF/CERT.RSA", b"dummy-cert-bytes")
        zf.writestr("assets/payload.dex", b"embedded-dex-bytes")
    return mem.getvalue()


def test_static_apk_analyzer_extracts_manifest_dex_certs_and_payloads():
    apk = _build_fixture_apk()
    report = analyze_apk_bytes(apk)
    assert report.package_name == "com.fixture.banker"
    assert "android.permission.READ_SMS" in report.dangerous_permissions
    assert report.dynamic_code_loading is True
    assert report.sms_api is True
    assert report.accessibility_abuse is True
    assert report.runtime_exec is True
    assert "https://c2.example.invalid/beacon" in report.urls
    assert len(report.certificates_sha256) == 1
    assert report.embedded_payloads == ["assets/payload.dex"]


def test_frida_hook_script_and_normalizer():
    assert "DexClassLoader" in FRIDA_HOOK_SCRIPT
    assert "SmsManager" in FRIDA_HOOK_SCRIPT
    ev = normalize_frida_message(
        {"payload": {"hook": "sms_send", "target": "+15550199", "detail": "len=42"}},
        session_id="hp-1",
    )
    assert ev.service == "honey_phone"
    assert ev.action == "frida_sms_send"
    assert ev.target == "+15550199"


@pytest.mark.asyncio
async def test_c2_emulator_state_machine_and_events(redis_client):
    apk_report = analyze_apk_bytes(_build_fixture_apk())
    profile = profile_from_static_report(apk_report)
    stream = EventStream(redis_client)
    c2 = C2EmulatorService(stream, host="127.0.0.1", port=18096, profile=profile)
    await c2.start()
    try:
        transport = httpx.ASGITransport(app=c2.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://c2") as client:
            r1 = await client.post("/beacon", json={"implant_id": "imp-1"})
            assert r1.status_code == 200
            assert r1.json()["state"] == "registered"
            cmd = r1.json()["command"]["cmd"]

            r2 = await client.post(
                "/result",
                json={"implant_id": "imp-1", "cmd": cmd, "output": "fake_contacts"},
            )
            assert r2.status_code == 200
            assert r2.json()["ack"] is True
    finally:
        await c2.stop()

    entries = await redis_client.xrange(EVENTS_STREAM, "-", "+")
    assert len(entries) >= 2


@pytest.mark.asyncio
async def test_honey_phone_spec_enforces_no_egress_and_limits(redis_client, tmp_path):
    apk_path = tmp_path / "fixture.apk"
    apk_path.write_bytes(_build_fixture_apk())
    mgr = HoneyPhoneManager(EventStream(redis_client), image="redroid/nonexistent:test")
    spec = mgr.build_container_spec(apk_path, "sess-hp-1")
    assert spec["network_mode"] == "none"
    assert spec["mem_limit"] == "2g"
    assert spec["nano_cpus"] == 1_000_000_000

    res = await mgr.run_sample(apk_path, session_id="sess-hp-1")
    assert res.executed is False
    assert res.status == "dynamic_analysis_unavailable"
    assert "not pulled" in res.reason or "unavailable" in res.reason.lower()


@pytest.mark.asyncio
async def test_p2_mapping_exports_and_api_routes(db_session_factory, tmp_path):
    apk = _build_fixture_apk()
    sha = hashlib.sha256(apk).hexdigest()
    (tmp_path / f"{sha}.apk").write_bytes(apk)

    sid = str(uuid.uuid4())
    ts = 1_700_000_000_000_000_000
    async with db_session_factory() as db:
        await db.execute(
            text("TRUNCATE TABLE classifications, risk_scores, campaigns RESTART IDENTITY CASCADE")
        )
        db.add(
            SessionRow(
                session_id=sid,
                source="android-guard",
                first_seen_ts_ns=ts,
                last_seen_ts_ns=ts + 1000,
                service_set=["apk_quarantine"],
                event_count=1,
                status="open",
            )
        )
        db.add(
            EventRow(
                event_id=str(uuid.uuid4()),
                schema_version=1,
                ts_ns=ts,
                session_id=sid,
                source="android-guard",
                service="apk_quarantine",
                action="apk_uploaded_with_consent",
                target="fixture.apk",
                payload_hash=sha,
                payload_preview=f"sha256={sha}",
                features={},
                labels={"sha256": sha, "consent_granted": "true"},
                ingest_latency_ms=5.0,
            )
        )
        db.add(
            ClassificationRow(
                classification_id=str(uuid.uuid4()),
                session_id=sid,
                attack_type="banking_trojan",
                confidence=0.95,
                rule_hits={},
                model_version="static+dynamic-v1",
                created_ts_ns=ts + 2000,
                novelty={},
            )
        )
        db.add(
            RiskScoreRow(
                risk_score_id=str(uuid.uuid4()),
                session_id=sid,
                score=94.0,
                severity="critical",
                contributing_factors={},
                created_ts_ns=ts + 3000,
            )
        )
        await db.commit()

    # Unit checks for exports
    report = analyze_apk_bytes(apk)
    techs = map_to_attck_mobile(static_report=report, event_actions=["c2_beacon"])
    stix = export_stix_bundle(session_id=sid, static_report=report, techniques=techs)
    assert stix["type"] == "bundle"
    assert any(o["type"] == "indicator" for o in stix["objects"])
    nav = export_navigator_layer(session_id=sid, techniques=techs)
    assert nav["domain"] == "mobile-attack"
    md = export_markdown_report(
        session_id=sid,
        verdict="banking_trojan",
        risk_score=94.0,
        techniques=techs,
        origin=build_origin_trace(source="android-guard", static_report=report),
        playbook=build_removal_playbook(target="com.fixture.banker", severity="critical", static_report=report),
        static_report=report,
    )
    assert "T1453" in md

    app = create_api_app(session_factory=db_session_factory, quarantine_dir=tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        an_resp = await client.post(f"/apks/{sha}/analyze")
        assert an_resp.status_code == 200
        assert an_resp.json()["static_report"]["package_name"] == "com.fixture.banker"

        rep_resp = await client.get(f"/sessions/{sid}/report")
        assert rep_resp.status_code == 200
        assert rep_resp.json()["removal_playbook"]["steps"]

        stix_resp = await client.get(f"/sessions/{sid}/stix")
        assert stix_resp.status_code == 200
        assert stix_resp.json()["type"] == "bundle"

        nav_resp = await client.get(f"/sessions/{sid}/navigator")
        assert nav_resp.status_code == 200
        assert nav_resp.json()["domain"] == "mobile-attack"

