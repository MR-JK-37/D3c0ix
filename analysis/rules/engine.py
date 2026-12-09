"""Pure rule engine: loads YAML rules, compiles conditions, evaluates events.

`RuleEngine` never touches a database or Redis connection — it is a pure
function over data passed in (`evaluate_event(event, recent_session_events)`),
which makes it trivially unit-testable. Fetching "recent events for this
session within the rule's window" from Postgres belongs in
`analysis.rules.session_window`, kept deliberately separate from this
module.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from analysis.rules.dsl import Rule, RuleCondition
from shared.events import Event

Predicate = Callable[[dict[str, Any]], bool]


def _get_dotted(data: dict[str, Any], dotted_path: str) -> Any:
    """Look up `dotted_path` (e.g. "features.request_rate") in a nested
    dict, returning None if any segment is missing or not a dict."""
    current: Any = data
    for segment in dotted_path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


def _compile_condition(condition: RuleCondition) -> Predicate:
    """Compile a single `RuleCondition` into a predicate over an
    Event-like dict. The returned callable never raises on type
    mismatches — comparison operators that can't be applied simply
    evaluate to False, so a malformed/missing field never crashes
    evaluation.
    """
    field_path = condition.field
    operator = condition.operator
    expected = condition.value

    if operator == "regex":
        compiled_regex = re.compile(expected)

    def predicate(event_dict: dict[str, Any]) -> bool:
        actual = _get_dotted(event_dict, field_path)

        if operator == "eq":
            return actual == expected
        if operator == "ne":
            return actual != expected
        if operator == "in":
            try:
                return actual in expected
            except TypeError:
                return False
        if operator == "contains":
            if actual is None:
                return False
            try:
                return expected in actual
            except TypeError:
                return False
        if operator == "regex":
            if not isinstance(actual, str):
                return False
            return compiled_regex.search(actual) is not None
        if operator in ("gt", "gte", "lt", "lte"):
            if actual is None or isinstance(actual, (bool,)):
                return False
            try:
                if operator == "gt":
                    return actual > expected
                if operator == "gte":
                    return actual >= expected
                if operator == "lt":
                    return actual < expected
                return actual <= expected
            except TypeError:
                return False
        raise ValueError(f"unsupported operator: {operator!r}")

    return predicate


@dataclass
class CompiledRule:
    rule: Rule
    predicates: list[Predicate] = field(default_factory=list)

    def matches_event(self, event_dict: dict[str, Any]) -> bool:
        return all(predicate(event_dict) for predicate in self.predicates)


@dataclass
class RuleMatch:
    rule_id: str
    severity: str
    attack_category: str
    attck_mobile_techniques: list[str]
    evidence: dict[str, Any]


def _event_to_dict(event: Event) -> dict[str, Any]:
    return event.model_dump()


class RuleEngine:
    """Loads a directory of YAML rule files into validated `Rule` objects
    and evaluates events against them.

    Loading fails loudly: any file that doesn't parse as YAML, or doesn't
    validate against the `Rule` schema, raises immediately rather than
    being silently skipped.
    """

    def __init__(self, rules: list[Rule]) -> None:
        self.rules: list[Rule] = rules
        self._compiled: list[CompiledRule] = [
            CompiledRule(rule=rule, predicates=[_compile_condition(c) for c in rule.conditions])
            for rule in rules
        ]

    @classmethod
    def load_from_directory(cls, directory: str | Path) -> "RuleEngine":
        directory_path = Path(directory)
        yaml_paths = sorted(directory_path.glob("*.yaml")) + sorted(directory_path.glob("*.yml"))
        if not yaml_paths:
            raise FileNotFoundError(f"no YAML rule files found in {directory_path}")

        rules: list[Rule] = []
        for yaml_path in yaml_paths:
            raw_text = yaml_path.read_text(encoding="utf-8")
            try:
                raw_data = yaml.safe_load(raw_text)
            except yaml.YAMLError as exc:
                raise ValueError(f"invalid YAML in {yaml_path}: {exc}") from exc

            if raw_data is None:
                raise ValueError(f"empty rule file: {yaml_path}")

            # A file may define a single rule mapping, or a list of rules.
            raw_rules = raw_data if isinstance(raw_data, list) else [raw_data]
            for raw_rule in raw_rules:
                try:
                    rules.append(Rule.model_validate(raw_rule))
                except ValidationError as exc:
                    raise ValueError(f"invalid rule schema in {yaml_path}: {exc}") from exc

        return cls(rules)

    def evaluate_event(
        self, event: Event, recent_session_events: list[Event]
    ) -> list[RuleMatch]:
        """Evaluate `event` against every loaded rule.

        `recent_session_events` must already be filtered by the caller to
        events belonging to `event.session_id`, within whatever window a
        given rule needs, sorted by `ts_ns`. For threshold rules, this
        engine itself further restricts to each rule's own
        `window_seconds` by looking at `ts_ns` deltas against `event`.
        """
        event_dict = _event_to_dict(event)
        matches: list[RuleMatch] = []

        for compiled in self._compiled:
            rule = compiled.rule

            if rule.threshold is None:
                if compiled.matches_event(event_dict):
                    matches.append(
                        RuleMatch(
                            rule_id=rule.id,
                            severity=rule.severity,
                            attack_category=rule.attack_category,
                            attck_mobile_techniques=rule.attck_mobile_techniques,
                            evidence={
                                "kind": "single_event",
                                "event_id": event.event_id,
                                "conditions": [c.model_dump() for c in rule.conditions],
                            },
                        )
                    )
                continue

            threshold = rule.threshold
            window_start_ns = event.ts_ns - int(threshold.window_seconds * 1_000_000_000)

            windowed_events = [
                candidate
                for candidate in recent_session_events
                if candidate.session_id == event.session_id
                and window_start_ns <= candidate.ts_ns <= event.ts_ns
            ]
            matching_events = [
                candidate
                for candidate in windowed_events
                if compiled.matches_event(_event_to_dict(candidate))
            ]

            # The triggering event itself must be among the matches for
            # this evaluation to be meaningful (otherwise a rule could
            # fire purely from unrelated history without the current
            # event contributing at all).
            if event.event_id not in {candidate.event_id for candidate in matching_events}:
                continue

            if threshold.distinct_field is not None:
                distinct_values = {
                    _get_dotted(_event_to_dict(candidate), threshold.distinct_field)
                    for candidate in matching_events
                }
                distinct_values.discard(None)
                observed_count = len(distinct_values)
                evidence_extra: dict[str, Any] = {
                    "kind": "threshold_distinct",
                    "distinct_field": threshold.distinct_field,
                    "distinct_values": sorted(str(v) for v in distinct_values),
                }
            else:
                observed_count = len(matching_events)
                evidence_extra = {"kind": "threshold_count"}

            if observed_count >= threshold.count:
                matches.append(
                    RuleMatch(
                        rule_id=rule.id,
                        severity=rule.severity,
                        attack_category=rule.attack_category,
                        attck_mobile_techniques=rule.attck_mobile_techniques,
                        evidence={
                            **evidence_extra,
                            "window_seconds": threshold.window_seconds,
                            "required_count": threshold.count,
                            "observed_count": observed_count,
                            "matched_event_ids": [c.event_id for c in matching_events],
                        },
                    )
                )

        return matches
