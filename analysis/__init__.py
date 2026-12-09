"""D3c0ix analysis package: rule engine + attack classification (Phase 3).

Submodules:
- `analysis.rules` — YAML rule DSL, `RuleEngine`, and the rule corpus.
- `analysis.classification` — per-session attack classification built on
  top of rule matches, persisted into `server.models.ClassificationRow`.
"""

from __future__ import annotations
