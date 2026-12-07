import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from code_quality_harness.cli import main
from code_quality_harness.domain.errors import PolicyError
from code_quality_harness.domain.policy import PolicyBundle, PolicyDocument
from code_quality_harness.policy.evaluator import applicable_rules, exception_for
from code_quality_harness.policy.resolver import resolve
from code_quality_harness.skills.policy_rule_loader import PolicyRuleLoader

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "policies/common/baseline.yaml"
PYTHON = ROOT / "policies/languages/python.yaml"
JAVA = ROOT / "policies/languages/java.yaml"
OPENJIUWEN = ROOT / "policies/repositories/openjiuwen.yaml"
NOW = datetime(2026, 11, 19, tzinfo=UTC)
RULE_IDS = (
    "LIC-001",
    "SEC-001",
    "PRI-001",
    "GEN-001",
    "CFG-001",
    "ARC-001",
    "NAM-001",
    "QUA-001",
    "DEP-001",
    "TST-001",
    "DOC-001",
    "REL-001",
    "LIC-002",
    "SEC-002",
    "CFG-002",
    "DOC-002",
    "NAM-101",
    "QUA-101",
    "DEP-101",
    "TST-101",
    "NAM-201",
    "QUA-201",
    "DEP-201",
    "TST-201",
)


def write_policy(
    path: Path,
    identifier: str,
    layer: str,
    rules: list[dict[str, object]],
    **extra: object,
) -> Path:
    document = {
        "schema_version": "1",
        "policy_id": identifier,
        "version": "1.0.0",
        "layer": layer,
        "rules": rules,
        **extra,
    }
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return path


def inherit(rule_id: str, base: str, **changes: object) -> dict[str, object]:
    return {"rule_id": rule_id, "extends": base, "overrides": changes}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def baseline() -> PolicyBundle:
    return PolicyRuleLoader().execute([JAVA, PYTHON, COMMON])


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_all_24_example_rules_validate(rule_id: str, baseline: PolicyBundle) -> None:
    rule = next(rule for rule in baseline.rules if rule.rule_id == rule_id)
    assert rule.enabled
    assert rule.category == rule_id[:3]
    assert baseline.provenance[rule_id][0].source.version == "1.0.0"
    if rule.category in ("LIC", "SEC"):
        assert rule.blocking and not rule.waivable


def test_samples_scope_order(baseline: PolicyBundle) -> None:
    assert len(baseline.rules) == 24
    assert len({rule.category for rule in baseline.rules}) == 12
    assert [source.policy_id for source in baseline.sources] == [
        "common-baseline",
        "language-java",
        "language-python",
    ]
    assert len(applicable_rules(baseline, "PYTHON")) == 20
    assert len(applicable_rules(baseline, "java")) == 20


def test_repository_policy_switch_and_target_binding(tmp_path: Path) -> None:
    target = resolve(
        [COMMON, OPENJIUWEN],
        target_id="openjiuwen",
        version_pins={"repository-openjiuwen": "1.1.0"},
    )
    specific = {rule.rule_id: rule for rule in target.rules if "-OJ-" in rule.rule_id}
    assert len(specific) == 22
    assert all(rule.references for rule in specific.values())
    assert all(target.provenance[key][-1].source.version == "1.1.0" for key in specific)
    assert specific["LIC-OJ-001"].blocking
    assert specific["SEC-OJ-001"].blocking
    assert not specific["DEP-OJ-002"].blocking
    other_path = write_policy(
        tmp_path / "other.yaml", "other-repository", "repository", [], target_id="other"
    )
    other = resolve([COMMON, other_path], target_id="other")
    assert other.bundle_id != target.bundle_id
    assert all("-OJ-" not in rule.rule_id for rule in other.rules)
    with pytest.raises(PolicyError, match="Policy target does not match"):
        resolve([COMMON, OPENJIUWEN], target_id="other")


@pytest.mark.parametrize("rule_id", ["LIC-OJ-001", "SEC-OJ-001", "SEC-OJ-002"])
def test_repository_gates_resist_project_override(tmp_path: Path, rule_id: str) -> None:
    override = write_policy(
        tmp_path / "openjiuwen-override.yaml",
        "test-override",
        "project_override",
        [inherit(rule_id, rule_id, blocking=False, enabled=False)],
        target_id="openjiuwen",
    )
    paths = [COMMON, OPENJIUWEN, override]
    with pytest.raises(PolicyError, match="content approval"):
        resolve(paths, target_id="openjiuwen")
    with pytest.raises(PolicyError, match="Protected gate"):
        resolve(
            paths,
            target_id="openjiuwen",
            approved_override_hashes=[sha256(override)],
        )


@pytest.mark.parametrize("changes", [{"waivable": True}, {"enabled": False}])
def test_non_blocking_protected_rule_cannot_be_weakened(
    tmp_path: Path, changes: dict[str, object]
) -> None:
    """A non-blocking protected rule stays non-waivable and enabled."""

    override = write_policy(
        tmp_path / "weak.yaml",
        "test-weak",
        "project_override",
        [inherit("LIC-OJ-004", "LIC-OJ-004", **changes)],
        target_id="openjiuwen",
    )
    with pytest.raises(PolicyError, match="Protected gate"):
        resolve(
            [COMMON, OPENJIUWEN, override],
            target_id="openjiuwen",
            approved_override_hashes=[sha256(override)],
        )


def test_non_blocking_protected_rule_keeps_its_declaration() -> None:
    bundle = resolve([COMMON, OPENJIUWEN], target_id="openjiuwen")
    rule = {item.rule_id: item for item in bundle.rules}["LIC-OJ-004"]
    assert rule.blocking is False
    assert rule.waivable is False
    assert rule.enabled is True


def test_five_layers_inheritance_disable_and_provenance(tmp_path: Path) -> None:
    language = write_policy(
        tmp_path / "lang.yaml",
        "language",
        "language",
        [inherit("CFG-001", "CFG-001", name="Language name")],
    )
    framework = write_policy(
        tmp_path / "fw.yaml",
        "framework",
        "framework",
        [
            inherit("CFG-100", "CFG-200", description="Framework child"),
            inherit("CFG-200", "CFG-001", name="Framework parent"),
        ],
    )
    repo = write_policy(
        tmp_path / "repo.yaml",
        "repository",
        "repository",
        [
            inherit("CFG-100", "CFG-100", name="Repository name"),
        ],
    )
    override = write_policy(
        tmp_path / "project.yaml",
        "project",
        "project_override",
        [
            inherit("CFG-100", "CFG-100", enabled=False),
        ],
        target_id="example",
    )
    paths = [override, framework, COMMON, repo, language]
    with pytest.raises(PolicyError, match="content approval"):
        resolve(paths, target_id="example")
    bundle = resolve(
        paths, target_id="example", approved_override_hashes=[sha256(override)], now=NOW
    )
    rule = next(rule for rule in bundle.rules if rule.rule_id == "CFG-100")
    assert rule.description == "Framework child" and rule.name == "Repository name"
    assert rule not in applicable_rules(bundle, "python")
    assert {origin.source.policy_id for origin in bundle.provenance[rule.rule_id]} == {
        "common-baseline",
        "language",
        "framework",
        "repository",
        "project",
    }
    reverse = resolve(
        list(reversed(paths)),
        target_id="example",
        approved_override_hashes=[sha256(override)],
    )
    assert bundle.bundle_id == reverse.bundle_id


@pytest.mark.parametrize("rule_id", ["SEC-001", "LIC-001"])
@pytest.mark.parametrize(
    "override",
    [
        {"severity": "LOW"},
        {"blocking": False},
        {"enabled": False},
        {"scope": ["python"]},
        {"tool": "different-check"},
        {"waivable": True},
    ],
)
def test_protected_rules_cannot_be_weakened(
    tmp_path: Path, rule_id: str, override: dict[str, object]
) -> None:
    project = write_policy(
        tmp_path / "project.yaml",
        "project",
        "project_override",
        [inherit(rule_id, rule_id, **override)],
        target_id="example",
    )
    with pytest.raises(PolicyError, match="Protected gate"):
        resolve(
            [COMMON, project],
            target_id="example",
            approved_override_hashes=[sha256(project)],
        )


def test_conflicts_unknown_parent_and_inheritance_cycle(tmp_path: Path) -> None:
    first = write_policy(
        tmp_path / "first.yaml", "first", "language", [inherit("CFG-001", "CFG-001")]
    )
    second = write_policy(
        tmp_path / "second.yaml", "second", "language", [inherit("CFG-001", "CFG-001")]
    )
    with pytest.raises(PolicyError, match="Same-layer"):
        resolve([COMMON, first, second])
    with pytest.raises(PolicyError, match="Conflicting policy sources"):
        resolve([COMMON, COMMON])
    for declarations, message in (
        ([inherit("CFG-A", "CFG-B")], "Unknown inherited"),
        ([inherit("CFG-A", "CFG-B"), inherit("CFG-B", "CFG-A")], "inheritance cycle"),
    ):
        cyclical = write_policy(
            tmp_path / "inherit.yaml", "inherit", "language", declarations
        )
        with pytest.raises(PolicyError, match=message):
            resolve([COMMON, cyclical])


def test_approved_exception_scope_target_and_lifetime(tmp_path: Path) -> None:
    exception = {
        "exception_id": "EX-1",
        "rule_id": "CFG-001",
        "target_id": "project",
        "scope": ["src/*"],
        "reason": "Temporary approved exception",
        "approver": "reviewer",
        "approval_id": "A-1",
        "starts_at": "2026-01-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
    }
    project = write_policy(
        tmp_path / "project.yaml",
        "project",
        "project_override",
        [],
        target_id="project",
        exceptions=[exception],
    )
    options = {
        "target_id": "project",
        "approved_override_hashes": [sha256(project)],
        "now": NOW,
    }
    with pytest.raises(PolicyError, match="approval is missing"):
        resolve([COMMON, project], **options)
    bundle = resolve([COMMON, project], approved_exception_ids=["A-1"], **options)
    assert exception_for(bundle, "CFG-001", "src/main.py", now=NOW) is not None
    assert exception_for(bundle, "CFG-001", "other/main.py", now=NOW) is None
    expiry = datetime(2027, 1, 1, tzinfo=UTC)
    assert exception_for(bundle, "CFG-001", "src/main.py", now=expiry) is None
    options["now"] = expiry
    assert not resolve(
        [COMMON, project], approved_exception_ids=["A-1"], **options
    ).exceptions
    exception["rule_id"] = "SEC-001"
    write_policy(
        project,
        "project",
        "project_override",
        [],
        target_id="project",
        exceptions=[exception],
    )
    options["approved_override_hashes"] = [sha256(project)]
    with pytest.raises(PolicyError, match="cannot receive"):
        resolve([COMMON, project], approved_exception_ids=["A-1"], **options)


def test_schema_validation_versions_and_yaml_rejection(tmp_path: Path) -> None:
    schema = json.loads(
        (ROOT / "schemas/policy.schema.json").read_text(encoding="utf-8")
    )
    assert schema == PolicyDocument.model_json_schema()
    malformed = write_policy(
        tmp_path / "invalid.yaml", "invalid", "common", [{"rule_id": "SEC-001"}]
    )
    with pytest.raises(PolicyError, match="JSON Schema"):
        resolve([malformed])
    malformed.write_text("policy_id: first\npolicy_id: second\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="unique string keys"):
        resolve([malformed])
    malformed.write_text("loop: &ref [*ref]\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="aliases"):
        resolve([malformed])
    with pytest.raises(PolicyError, match="does not match pin"):
        resolve([COMMON], version_pins={"common-baseline": "2.0.0"})
    with pytest.raises(PolicyError, match="pinned policy source is missing"):
        resolve([COMMON], version_pins={"absent": "1.0.0"})


def test_cli_exports_real_bundle(tmp_path: Path) -> None:
    output = tmp_path / "policy_bundle.json"
    args = [
        "policy-bundle",
        str(COMMON),
        str(PYTHON),
        str(OPENJIUWEN),
        "--target",
        "openjiuwen",
        "--pin",
        "common-baseline=1.0.0",
        "--output",
        str(output),
    ]
    assert main(args) == 0
    bundle = PolicyBundle.model_validate_json(output.read_bytes())
    assert len(bundle.rules) == 42
    assert main(args) == 1
