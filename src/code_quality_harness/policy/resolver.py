import hashlib
import json
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from pydantic import ValidationError

from code_quality_harness.domain.errors import PolicyError
from code_quality_harness.domain.policy import (
    Layer,
    PolicyBundle,
    PolicyException,
    PolicySource,
    Rule,
    RuleInheritance,
    RuleOrigin,
)
from code_quality_harness.policy.loader import load_document

PRIORITY = {layer: index for index, layer in enumerate(Layer)}
SEVERITY = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
PROTECTED = {"SEC", "LIC"}
ENFORCEMENT_FIELDS = (
    "scope",
    "check_method",
    "tool",
    "verification",
    "auto_fix",
)


def protects(rule: Rule) -> bool:
    """Protection follows the category, never the current blocking flag.

    A protected category may legitimately be non-blocking (for example an
    advisory third-party notice check), but it must still stay enabled,
    non-waivable, and non-downgradable.
    """
    return rule.category in PROTECTED


def enforce_rule(rule: Rule, previous: Rule | None) -> None:
    if rule.rule_id.partition("-")[0] != rule.category:
        raise PolicyError(f"Rule category does not match its ID: {rule.rule_id}")
    if protects(rule) and (not rule.enabled or rule.waivable):
        raise PolicyError(
            f"Protected gate must remain enabled and non-waivable: {rule.rule_id}"
        )
    if previous is None:
        return
    if previous.category != rule.category:
        raise PolicyError(f"Rule category cannot change: {rule.rule_id}")
    if protects(previous) and (
        (previous.blocking and not rule.blocking)
        or SEVERITY[rule.severity] < SEVERITY[previous.severity]
        or any(
            getattr(rule, field) != getattr(previous, field)
            for field in ENFORCEMENT_FIELDS
        )
    ):
        raise PolicyError(
            f"Protected gate cannot be weakened or replaced: {rule.rule_id}"
        )


class LayerResolver:
    def __init__(
        self,
        rules: dict[str, Rule],
        provenance: dict[str, list[RuleOrigin]],
        declarations: dict[str, tuple[Rule | RuleInheritance, PolicySource]],
    ) -> None:
        self.rules = rules
        self.provenance = provenance
        self.declarations = declarations
        self.resolved: dict[str, Rule] = {}
        self.origins: dict[str, list[RuleOrigin]] = {}
        self.visiting: set[str] = set()

    def resolve(self, rule_id: str) -> Rule:
        if rule_id in self.resolved:
            return self.resolved[rule_id]
        if rule_id in self.visiting:
            raise PolicyError(f"Rule inheritance cycle: {rule_id}")
        self.visiting.add(rule_id)
        declaration, source = self.declarations[rule_id]
        previous = self.rules.get(rule_id)
        history = list(self.provenance.get(rule_id, []))
        inherited_from = None
        if isinstance(declaration, RuleInheritance):
            inherited_from = declaration.extends
            base: Rule | None
            if inherited_from != rule_id and inherited_from in self.declarations:
                base = self.resolve(inherited_from)
                base_origins = self.origins[inherited_from]
            else:
                base = self.rules.get(inherited_from)
                base_origins = self.provenance.get(inherited_from, [])
            if base is None:
                raise PolicyError(f"Unknown inherited rule: {inherited_from}")
            if {"rule_id", "category"} & declaration.overrides.keys():
                raise PolicyError(
                    f"Inheritance cannot override identity fields: {rule_id}"
                )
            try:
                rule = Rule.model_validate(
                    {**base.model_dump(), **declaration.overrides, "rule_id": rule_id}
                )
            except ValidationError:
                raise PolicyError(
                    f"Invalid rule inheritance overrides: {rule_id}"
                ) from None
            enforce_rule(rule, base)
            history.extend(origin for origin in base_origins if origin not in history)
        else:
            rule = declaration
        enforce_rule(rule, previous)
        self.resolved[rule_id] = rule
        self.origins[rule_id] = [
            *history,
            RuleOrigin(source=source, rule_id=rule_id, inherited_from=inherited_from),
        ]
        self.visiting.remove(rule_id)
        return rule


def relative_pattern(value: str) -> bool:
    path = PurePosixPath(value)
    return bool(path.parts) and not (
        path.is_absolute()
        or ".." in path.parts
        or ":" in value
        or "\\" in value
        or "\0" in value
    )


def active_exceptions(
    exceptions: Sequence[PolicyException],
    rules: Mapping[str, Rule],
    approved_ids: Collection[str],
    target_id: str | None,
    now: datetime,
) -> list[PolicyException]:
    seen: set[str] = set()
    active = []
    for exception in exceptions:
        if exception.exception_id in seen:
            raise PolicyError(f"Duplicate policy exception: {exception.exception_id}")
        seen.add(exception.exception_id)
        rule = rules.get(exception.rule_id)
        if (
            rule is None
            or rule.category in PROTECTED
            or not rule.waivable
            or not rule.enabled
        ):
            raise PolicyError(
                f"Rule cannot receive a project exception: {exception.rule_id}"
            )
        if exception.starts_at >= exception.expires_at or not all(
            relative_pattern(pattern) for pattern in exception.scope
        ):
            raise PolicyError(
                f"Invalid policy exception scope or validity: {exception.exception_id}"
            )
        if target_id is None or exception.target_id != target_id:
            raise PolicyError(
                f"Exception target does not match: {exception.exception_id}"
            )
        if exception.approval_id not in approved_ids:
            raise PolicyError(
                f"Exception approval is missing: {exception.exception_id}"
            )
        if exception.starts_at <= now < exception.expires_at:
            active.append(exception)
    return sorted(active, key=lambda item: item.exception_id)


def resolve(
    paths: Sequence[Path],
    *,
    target_id: str | None = None,
    version_pins: Mapping[str, str] | None = None,
    approved_override_hashes: Collection[str] = (),
    approved_exception_ids: Collection[str] = (),
    now: datetime | None = None,
) -> PolicyBundle:
    if not paths:
        raise PolicyError("At least one policy source is required")
    timestamp = datetime.now(UTC) if now is None else now
    if timestamp.utcoffset() is None:
        raise PolicyError("Policy resolution requires an aware timestamp")
    timestamp = timestamp.astimezone(UTC)
    documents = sorted(
        (load_document(path) for path in paths),
        key=lambda item: (PRIORITY[item[1].layer], item[1].policy_id),
    )
    sources: dict[str, PolicySource] = {}
    grouped: dict[Layer, dict[str, tuple[Rule | RuleInheritance, PolicySource]]] = {}
    exceptions = []
    pins = version_pins or {}
    for document, source in documents:
        if source.policy_id in sources:
            raise PolicyError(f"Conflicting policy sources: {source.policy_id}")
        if source.policy_id in pins and pins[source.policy_id] != source.version:
            raise PolicyError(f"Policy version does not match pin: {source.policy_id}")
        sources[source.policy_id] = source
        if source.layer == Layer.PROJECT_OVERRIDE and (
            target_id is None
            or document.target_id != target_id
            or source.sha256 not in approved_override_hashes
        ):
            raise PolicyError(
                f"Project override lacks explicit content approval: {source.policy_id}"
            )
        if document.target_id is not None and document.target_id != target_id:
            raise PolicyError(f"Policy target does not match: {source.policy_id}")
        if document.exceptions and source.layer != Layer.PROJECT_OVERRIDE:
            raise PolicyError("Project exceptions require an approved project override")
        exceptions.extend(document.exceptions)
        layer_rules = grouped.setdefault(source.layer, {})
        for rule in document.rules:
            if rule.rule_id in layer_rules:
                raise PolicyError(f"Same-layer rule conflict: {rule.rule_id}")
            layer_rules[rule.rule_id] = (rule, source)
    if pins.keys() - sources.keys():
        raise PolicyError("A pinned policy source is missing")
    rules: dict[str, Rule] = {}
    provenance: dict[str, list[RuleOrigin]] = {}
    for layer in Layer:
        if layer not in grouped:
            continue
        resolver = LayerResolver(rules, provenance, grouped[layer])
        try:
            for rule_id in sorted(grouped[layer]):
                resolver.resolve(rule_id)
        except RecursionError:
            raise PolicyError("Rule inheritance exceeds the resolution limit") from None
        rules.update(resolver.resolved)
        provenance.update(resolver.origins)
    effective_exceptions = active_exceptions(
        exceptions, rules, approved_exception_ids, target_id, timestamp
    )
    content = {
        "schema_version": "1",
        "target_id": target_id,
        "sources": [source.model_dump(mode="json") for source in sources.values()],
        "rules": [rules[key].model_dump(mode="json") for key in sorted(rules)],
        "provenance": {
            key: [origin.model_dump(mode="json") for origin in provenance[key]]
            for key in sorted(provenance)
        },
        "exceptions": [item.model_dump(mode="json") for item in effective_exceptions],
    }
    serialized = json.dumps(
        content, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return PolicyBundle.model_validate(
        {**content, "bundle_id": digest, "resolved_at": timestamp}
    )
