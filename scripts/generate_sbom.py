"""Generate CycloneDX-style SBOM for PAVE — MR!JK! Adaptive Cyber Defense."""
from __future__ import annotations

import importlib.metadata
import json
from datetime import datetime, timezone
from pathlib import Path


def main() -> None:
    components = []
    for dist in sorted(importlib.metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        if name.lower() in {
            "fastapi", "uvicorn", "pydantic", "pydantic-settings", "sqlalchemy",
            "aiosqlite", "httpx", "pytest", "pytest-asyncio", "numpy",
            "cryptography", "psutil", "python-multipart",
        }:
            components.append({
                "type": "library",
                "name": name,
                "version": dist.version,
                "purl": f"pkg:pypi/{name.lower()}@{dist.version}",
            })

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": "pave-adaptive-cyber-defense", "version": "0.1.0"},
        },
        "components": components,
    }
    out = Path("sbom/sbom.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"Generated {out} with {len(components)} components.")


if __name__ == "__main__":
    main()

