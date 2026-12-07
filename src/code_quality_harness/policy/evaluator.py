from datetime import UTC, datetime
from fnmatch import fnmatchcase

from code_quality_harness.domain.policy import PolicyBundle, PolicyException, Rule
from code_quality_harness.policy.resolver import relative_pattern


def applicable_rules(bundle: PolicyBundle, language: str) -> list[Rule]:
    """Select enabled rules for the check scheduler."""
    return [
        rule
        for rule in bundle.rules
        if rule.enabled
        and (
            not rule.scope
            or language.casefold() in {value.casefold() for value in rule.scope}
        )
    ]


def exception_for(
    bundle: PolicyBundle, rule_id: str, repo_path: str, *, now: datetime | None = None
) -> PolicyException | None:
    if not relative_pattern(repo_path):
        return None
    timestamp = datetime.now(UTC) if now is None else now
    return next(
        (
            item
            for item in bundle.exceptions
            if item.rule_id == rule_id
            and item.starts_at <= timestamp < item.expires_at
            and any(fnmatchcase(repo_path, pattern) for pattern in item.scope)
        ),
        None,
    )
