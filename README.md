# PAVE — MR!JK! Adaptive Cyber Defense

An intelligent, interactive, behaviour-aware cyber deception and endpoint defence platform.

## Architecture (Four Security Zones)
- **Zone A (`endpoint/linux_agent/`, `privileged/`, `apps/android/`)**: Lightweight Linux security agent, Polkit/systemd allowlisted privileged helper, and native Kotlin Android companion.
- **Zone B (`honeypot/`)**: Central interactive honeypot engine (decoy login portal, decoy REST API, database personalities, safe session replay, and Cowrie/OpenCanary/Dionaea adapters).
- **Zone C (`malware_lab/`)**: Isolated cloud malware analysis laboratory (consent-gated intake, zip-bomb/traversal guard, static APK & ELF analysis, disposable Android dynamic worker interface, reverse engineering).
- **Zone D (`backend/`, `apps/web/`)**: FastAPI Control Plane & React + TypeScript enterprise dashboard backed by real collected telemetry.

## Quick Start
```bash
# 1. Start Control Plane & Decoy Services
.venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000

# 2. Start Web Dashboard
cd apps/web && npm run dev

# 3. Run Automated Tests
.venv/bin/pytest -v
```

# decoix
