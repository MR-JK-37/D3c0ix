"""Configurable deception personalities for consistent multi-service honeypot identity."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DecoyPersonality:
    id: str
    hostname: str
    os_banner: str
    server_header: str
    app_name: str
    app_version: str
    fake_users: list[str] = field(default_factory=list)
    fake_paths: dict[str, str] = field(default_factory=dict)
    fake_db_names: list[str] = field(default_factory=list)
    fake_tables: dict[str, list[str]] = field(default_factory=dict)


PERSONALITIES: dict[str, DecoyPersonality] = {
    "ubuntu-enterprise-web": DecoyPersonality(
        id="ubuntu-enterprise-web",
        hostname="corp-portal-01.internal.local",
        os_banner="Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-101-generic x86_64)",
        server_header="nginx/1.24.0 (Ubuntu)",
        app_name="Meridian Enterprise Portal",
        app_version="4.12.3",
        fake_users=["j.mercer", "a.patel", "ops-deploy", "svc_backup"],
        fake_paths={
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"',
            "/var/www/portal/.env": "APP_ENV=staging\nAPP_NAME=MeridianPortal\nDB_HOST=10.240.8.14\nDB_NAME=meridian_staging\n",
        },
        fake_db_names=["meridian_staging", "audit_archive"],
        fake_tables={"meridian_staging": ["users_meta", "sessions_log", "invoices_q3"]},
    ),
    "centos-legacy-api": DecoyPersonality(
        id="centos-legacy-api",
        hostname="api-gw-legacy-02.internal.local",
        os_banner="CentOS Linux 7 (Core)",
        server_header="Apache/2.4.57 (Unix)",
        app_name="CoreGateway REST API",
        app_version="2.8.1",
        fake_users=["api_admin", "ci_runner", "svc_billing"],
        fake_paths={
            "/etc/redhat-release": "CentOS Linux release 7.9.2009 (Core)",
        },
        fake_db_names=["gateway_tokens", "billing_ledger"],
        fake_tables={"billing_ledger": ["api_keys_revoked", "ledger_entries"]},
    ),
}


def get_personality(personality_id: str) -> DecoyPersonality:
    return PERSONALITIES.get(personality_id, PERSONALITIES["ubuntu-enterprise-web"])

