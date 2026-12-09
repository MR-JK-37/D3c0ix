#!/usr/bin/env bash
# Emergency kill switch for D3c0ix decoy services.
# Immediately stops and removes all decoy containers without touching
# persisted Postgres/Redis evidence.
set -euo pipefail

echo "[kill_switch] Stopping all D3c0ix decoy containers..."
docker compose stop decoy_portal decoy_adb decoy_dns decoy_tcp
echo "[kill_switch] Decoy services halted. Evidence in Postgres/Redis preserved."

