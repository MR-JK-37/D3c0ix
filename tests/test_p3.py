"""Tests for P3: Ed25519 signed command channel, ML export/parity, and isolation."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
import yaml

from ml.train_and_export import predict_linear_prob, train_and_export
from server.api.app import create_api_app
from server.auth.signed_commands import SignedCommand, SignedCommandAuthority


def test_signed_command_authority_enforces_allowlist_protected_pkgs_expiry_and_replay():
    auth = SignedCommandAuthority()

    with pytest.raises(ValueError, match="ALLOWED_ACTIONS"):
        auth.sign_command(action="SHELL_EXEC", target_package="com.evil.rat")

    with pytest.raises(ValueError, match="protected"):
        auth.sign_command(action="CONTAIN_SUSPEND", target_package="com.android.settings")

    with pytest.raises(ValueError, match="protected"):
        auth.sign_command(action="EVICT_UNINSTALL", target_package="com.d3c0ix.guard")

    cmd = auth.sign_command(action="CONTAIN_SUSPEND", target_package="com.evil.rat", ttl_seconds=60)
    ok, reason = auth.verify_command(cmd)
    assert ok is True
    assert reason == "ok"

    # Replay must fail
    ok_replay, reason_replay = auth.verify_command(cmd)
    assert ok_replay is False
    assert reason_replay == "nonce_replayed"

    # Tampered signature must fail
    tampered = SignedCommand(
        action=cmd.action,
        target_package=cmd.target_package,
        response_mode=cmd.response_mode,
        nonce="freshnonce1234",
        exp_ts=cmd.exp_ts,
        signature_b64="AAAA",
    )
    ok_bad, reason_bad = auth.verify_command(tampered)
    assert ok_bad is False
    assert reason_bad == "invalid_signature"


@pytest.mark.asyncio
async def test_p3_command_endpoints(db_session_factory):
    from sqlalchemy import text

    async with db_session_factory() as db:
        await db.execute(
            text("TRUNCATE TABLE devices, used_nonces, audit_logs RESTART IDENTITY CASCADE")
        )
        await db.commit()

    app = create_api_app(session_factory=db_session_factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        pk_resp = await client.get("/commands/public-key")
        assert pk_resp.status_code == 200
        assert pk_resp.json()["algorithm"] == "Ed25519"

        # Unauthenticated signing must fail with 401
        unauth_resp = await client.post(
            "/commands/sign",
            json={
                "action": "EVICT_UNINSTALL",
                "target_package": "com.evil.banker",
                "response_mode": "EVICT",
            },
        )
        assert unauth_resp.status_code == 401

        # Bad login -> 401
        bad_login = await client.post(
            "/auth/token",
            json={"username": "admin", "password": "wrong-password"},
        )
        assert bad_login.status_code == 401

        # Valid login -> JWT
        login = await client.post(
            "/auth/token",
            json={"username": "admin", "password": "change-me-before-prod"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]

        # Register a physical device
        dev_resp = await client.post(
            "/devices/register",
            json={"device_name": "Pixel-Android16", "android_version": "16", "privilege_tier": 0},
        )
        assert dev_resp.status_code == 200
        assert dev_resp.json()["device_token"]

        sign_resp = await client.post(
            "/commands/sign",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "action": "EVICT_UNINSTALL",
                "target_package": "com.evil.banker",
                "response_mode": "EVICT",
            },
        )
        assert sign_resp.status_code == 200
        signed = sign_resp.json()

        ver_resp = await client.post("/commands/verify", json=signed)
        assert ver_resp.status_code == 200
        assert ver_resp.json()["valid"] is True

        # Replay via API must return valid=False (persisted in used_nonces)
        rep_resp = await client.post("/commands/verify", json=signed)
        assert rep_resp.status_code == 200
        assert rep_resp.json()["valid"] is False
        assert rep_resp.json()["reason"] == "nonce_replayed"

        audit_resp = await client.get("/audit-logs")
        assert audit_resp.status_code == 200
        assert len(audit_resp.json()) >= 4

        # Device telemetry batch ingestion (idempotent)
        dev_token = dev_resp.json()["device_token"]
        dev_id = dev_resp.json()["device_id"]
        batch = [
            {
                "event_id": "ev-live-1",
                "event_ts": 1_700_000_000_000,
                "event_type": "DNS_QUERY",
                "sensor_id": "vpn_dns_monitor",
                "destination_host": "malware.example.test",
                "destination_ip": "1.1.1.1",
                "destination_port": 53,
                "protocol": "UDP",
                "sanitised_metadata": "blocked=true",
            }
        ]
        b1 = await client.post(
            f"/v1/devices/{dev_id}/events/batch",
            headers={"Authorization": f"Bearer {dev_token}"},
            json=batch,
        )
        assert b1.status_code == 200
        assert b1.json()["accepted"] == 1
        b2 = await client.post(
            f"/v1/devices/{dev_id}/events/batch",
            headers={"Authorization": f"Bearer {dev_token}"},
            json=batch,
        )
        assert b2.status_code == 200
        assert b2.json()["duplicates"] == 1


def test_ml_export_metrics_and_kotlin_parity(tmp_path):
    results = train_and_export(out_dir=tmp_path)
    assert results["apk"]["metrics"]["pr_auc"] >= 0.90
    assert results["url"]["metrics"]["pr_auc"] >= 0.90

    # Verify committed ml/exported_apk_model.json matches Kotlin OnDeviceTriageEngine.kt
    apk_model = json.loads(Path("ml/exported_apk_model.json").read_text(encoding="utf-8"))
    kt_source = Path(
        "android/app/src/main/java/com/d3c0ix/guard/triage/OnDeviceTriageEngine.kt"
    ).read_text(encoding="utf-8")
    assert str(apk_model["bias"]) in kt_source
    for w in apk_model["weights"]:
        assert str(w) in kt_source

    prob = predict_linear_prob(
        apk_model["bias"],
        apk_model["weights"],
        [3.0, 1.0, 0.0, 1.0, 1.0, 2.0],
    )
    assert abs(prob - 0.998377) < 1e-4


def test_docker_compose_enforces_decoy_network_isolation():
    compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["networks"]["decoy_isolated"]["internal"] is True
    assert compose["networks"]["backend"]["internal"] is True
    for svc_name in ("decoy_portal", "decoy_adb", "decoy_dns", "decoy_tcp"):
        svc = compose["services"][svc_name]
        assert "decoy_isolated" in svc["networks"]
        assert "mem_limit" in svc
        assert "cpus" in svc
        assert not re.search(r"\b0\.0\.0\.0:\d+", str(svc.get("ports", [])))

