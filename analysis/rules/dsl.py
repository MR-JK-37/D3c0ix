"""Pydantic v2 schema for the D3c0ix YAML rule DSL.

A `Rule` describes either:
- a single-event rule: all `conditions` must match (AND) against one
  `Event`, or
- a threshold rule (`threshold` is set): `conditions` must match against
  each individual event, and the rule fires when the count of matching
  events for the same `session_id` within `threshold.window_seconds`
  reaches `threshold.count` — or, when `threshold.distinct_field` is set,
  when the number of DISTINCT values of that field among matching events
  reaches `threshold.count` (see `RuleThreshold` docstring).

Attack categories (PS03 item 4) — restricted to what Phase-0 decoys
(portal/api, adb, dns sinkhole, tcp catch-all) can actually observe:

- `brute_force` — repeated failed auth attempts against one account/session.
- `credential_stuffing` — repeated auth attempts across many distinct
  usernames from one session/source (list-based attack, not one account).
- `scanning_recon` — probing many distinct targets/paths/ports quickly.
- `injection` — payload matches a known injection signature (SQLi/cmdi/etc).
- `abnormal_request_rate` — raw request-rate anomaly, any service.
- `honeytoken_interaction` — a planted honey credential/account was used.
- `abnormal_unknown` — catch-all/novelty fallback: the session produced
  events but no rule explains them. This is a rule-engine-only novelty
  signal for P0; the real ML novelty detector is Phase 4 and will refine
  or replace this fallback. It is NOT the ML novelty detector itself.

Explicitly OUT OF SCOPE for P0 (would require the Android client /
honey_phone, which does not exist yet): `banking_trojan`, `rat_c2`,
`sms_stealer`, and similar mobile-malware categories. No rule in the P0
corpus should emit these labels.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

ConditionOperator = Literal["eq", "ne", "gt", "gte", "lt", "lte", "contains", "regex", "in"]

AttackCategory = Literal[
    "brute_force",
    "credential_stuffing",
    "scanning_recon",
    "injection",
    "abnormal_request_rate",
    "honeytoken_interaction",
    "abnormal_unknown",
]

Severity = Literal["low", "medium", "high", "critical"]


class RuleCondition(BaseModel):
    """One predicate over an Event-like dict.

    `field` supports dotted-path lookup into nested dicts, e.g.
    "action", "service", "target", "features.request_rate",
    "labels.honeytoken_used".
    """

    field: str
    operator: ConditionOperator
    value: Any


class RuleThreshold(BaseModel):
    """Threshold semantics for a multi-event rule.

    Default behaviour: the rule fires when at least `count` events in
    `recent_session_events` (already filtered to the rule's `window_seconds`
    and the triggering event's `session_id` by the caller) match all of the
    rule's `conditions`.

    Extension (`distinct_field`): when set, instead of counting matching
    *events*, the engine counts the number of DISTINCT values of
    `distinct_field` (dotted-path lookup, same as `RuleCondition.field`)
    among the matching events, and fires when that distinct count reaches
    `count`. This is what `credential_stuffing.yaml` and
    `scanning_recon.yaml` use ("N distinct usernames" / "N distinct
    targets") — documented here as a deliberate, explicit extension of the
    plain threshold concept, not a separate rule type.
    """

    count: int = Field(gt=0)
    window_seconds: float = Field(gt=0)
    distinct_field: str | None = None


class Rule(BaseModel):
    id: str
    description: str
    severity: Severity
    attack_category: AttackCategory
    attck_mobile_techniques: list[str] = Field(default_factory=list)
    conditions: list[RuleCondition]
    threshold: RuleThreshold | None = None
    # Optional, intentionally-simplified sequence support: a list of rule
    # ids whose condition sets must each have matched at least once, in
    # the given order, within the rule's own `threshold.window_seconds`
    # (if `threshold` is set) for the same session. This is NOT a full
    # ordered state-machine / sequence engine — it only checks "did a
    # match for ruleset[i] occur with ts_ns <= the match for
    # ruleset[i+1]" over the already-gathered recent_session_events. If
    # time allows in a later phase, this can be extended to true
    # multi-step correlation; for now it is a conscious simplification,
    # not a hidden gap.
    sequence: list[str] | None = None

    @model_validator(mode="after")
    def _validate_shape(self) -> "Rule":
        if not self.conditions:
            raise ValueError(f"rule {self.id!r} must have at least one condition")
        return self
