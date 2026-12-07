import importlib
import re
from pathlib import Path

import pytest
import yaml

SKILLS = Path(__file__).resolve().parents[1] / "skills"
SECTIONS = (
    "## Purpose",
    "## Inputs",
    "## Execution",
    "## Outputs",
    "## Safety",
    "## Failure Handling",
    "## Verification",
)
EXPECTED = {
    "code-auditor",
    "code-refactor",
    "policy-rule-loader",
    "refactoring-planner",
    "release-readiness",
    "repository-profiler",
    "test-security-runner",
}

# Each logical Skill must bind to a real, importable Python implementation.
ENTRY_CLASSES = {
    "code-auditor": "code_auditor.CodeAuditor",
    "code-refactor": "code_refactor.PatchManager",
    "policy-rule-loader": "policy_rule_loader.PolicyRuleLoader",
    "refactoring-planner": "refactoring_planner.RefactoringPlanner",
    "release-readiness": "release_readiness.ReleaseReadinessChecker",
    "repository-profiler": "repository_profiler.RepositoryProfiler",
    "test-security-runner": "test_security_runner.TestSecurityRunner",
}


def load(entry: Path) -> tuple[dict[str, object], str]:
    text = entry.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{entry} lacks YAML frontmatter"
    head, separator, body = text[4:].partition("\n---\n")
    assert separator, f"{entry} frontmatter is unterminated"
    metadata = yaml.safe_load(head)
    assert isinstance(metadata, dict), f"{entry} frontmatter is not a mapping"
    return metadata, body


def documents() -> list[tuple[Path, dict[str, object], str]]:
    return [
        (entry, *load(entry))
        for entry in sorted(SKILLS.glob("*/SKILL.md"))
    ]


def test_skill_metadata_is_valid() -> None:
    found = documents()
    assert {entry.parent.name for entry, _metadata, _body in found} == EXPECTED
    for entry, metadata, _body in found:
        assert set(metadata) >= {"name", "description"}, entry
        name, description = metadata["name"], metadata["description"]
        assert isinstance(name, str) and isinstance(description, str), entry
        assert name == entry.parent.name, entry
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name), entry
        assert description.strip() == description and description, entry


def test_skill_document_structure_is_valid() -> None:
    for entry, _metadata, body in documents():
        positions = []
        for section in SECTIONS:
            assert body.count(section) == 1, f"{entry} must contain one {section}"
            positions.append(body.index(section))
        assert positions == sorted(positions), f"{entry} section order is invalid"
        for index, section in enumerate(SECTIONS):
            start = body.index(section) + len(section)
            end = positions[index + 1] if index + 1 < len(positions) else len(body)
            assert body[start:end].strip(), f"{entry} {section} section is empty"


def test_skill_names_are_unique() -> None:
    names = [metadata["name"] for _entry, metadata, _body in documents()]
    assert len(names) == len(set(names)), names


@pytest.mark.parametrize(("skill", "entry"), sorted(ENTRY_CLASSES.items()))
def test_skill_binds_to_importable_implementation(skill: str, entry: str) -> None:
    module_name, class_name = entry.split(".", 1)
    module = importlib.import_module(f"code_quality_harness.skills.{module_name}")
    assert hasattr(module, class_name), f"{entry} is missing from {module_name}"
