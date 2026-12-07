from pathlib import Path

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.cli import main
from code_quality_harness.domain.audit import AuditRequest, StaticCheckOptions
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.skills.refactoring_planner import RefactoringPlanner

POLICIES = Path(__file__).resolve().parents[1] / "policies"


def test_configuration_dependency_and_routes_generate_reviewable_issues(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "flat"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    (repo / ".env.example").write_text(
        "OLD_MODE=fixture-template\nFEATURE_ENABLED=false\n", encoding="utf-8"
    )
    (repo / "unrelated_name.py").write_text(
        "import os\nimport kafka\nfrom fastapi import FastAPI\n"
        "class Settings:\n"
        "    value: str = 'fixture-default'\n"
        "    def load(self):\n"
        "        self.value = os.getenv('NEW_MODE', self.value)\n"
        "        other = os.getenv('FEATURE_ENDPOINT')\n"
        "        optional = os.getenv('OPTIONAL_LABEL')\n"
        "        required = os.getenv('REQUIRED_LABEL')\n"
        "        guard = os.getenv('FEATURE_ENABLED')\n"
        "app = FastAPI()\n"
        "@app.get('/record/{item}')\n"
        "def get(item): pass\n"
        "@app.get('/record/{name}')\n"
        "def other(name): pass\n",
        encoding="utf-8",
    )
    options = StaticCheckOptions(
        configuration_aliases={"NEW_MODE": ("OLD_MODE",)},
        optional_environment=frozenset({"OPTIONAL_LABEL"}),
        environment_conditions={"FEATURE_ENDPOINT": "FEATURE_ENABLED"},
    )
    request = AuditAgentRequest(
        repository_id="fixture-flat",
        policy_sources=(
            POLICIES / "common" / "baseline.yaml",
            POLICIES / "frameworks" / "python-env.yaml",
            POLICIES / "frameworks" / "fastapi.yaml",
        ),
        audit=AuditRequest(repository_path=repo, static_checks=options),
        semantic=False,
    )
    result = AuditAgent().execute(request)
    actionable = {
        i.rule_id: i
        for i in result.issues.issues
        if i.rule_id in {"CFG-002", "CFG-003", "DEP-001", "ARC-DUPLICATE-ROUTE"}
    }
    assert set(actionable) == {"CFG-002", "CFG-003", "DEP-001", "ARC-DUPLICATE-ROUTE"}
    assert actionable["CFG-002"].line == 10
    assert actionable["CFG-003"].path == ".env.example"
    assert actionable["ARC-DUPLICATE-ROUTE"].evidence[0].related_location is not None
    assert "fixture-template" not in result.audit.model_dump_json()
    plan = RefactoringPlanner().execute(result.profile, result.policy, result.issues)
    assert set(i.issue_id for i in actionable.values()) <= {
        i for t in plan.tasks for i in t.issue_ids
    }

    (repo / ".env.example").write_text(
        "OLD_MODE=fixture-default\nFEATURE_ENABLED=true\nREQUIRED_LABEL=example\n",
        encoding="utf-8",
    )
    second = AuditAgent().execute(request)
    assert not any(i.rule_id == "CFG-003" for i in second.issues.issues)
    (missing,) = [i for i in second.issues.issues if i.rule_id == "CFG-002"]
    assert missing.line == 8
    module = repo / "unrelated_name.py"
    module.write_text(
        module.read_text(encoding="utf-8").replace(
            "@app.get('/record/{name}')", "@app.post('/record/{name}')"
        ),
        encoding="utf-8",
    )
    assert not any(
        i.rule_id == "ARC-DUPLICATE-ROUTE"
        for i in AuditAgent().execute(request).issues.issues
    )


def test_nested_src_layout_local_optional_and_aliased_imports(tmp_path: Path) -> None:
    repo = tmp_path / "nested"
    package = repo / "src" / "local_package"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "fixture"\ndependencies = ["fixture-dist", "PyYAML"]\n'
        '[project.optional-dependencies]\nextras = ["kafka-python"]\n',
        encoding="utf-8",
    )
    path = package / "different_name.py"
    healthy = (
        "import sys\nimport yaml\nimport mystery_module\nimport local_package\n"
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import absent_types\n"
        "try:\n    import kafka\nexcept ImportError:\n    kafka = None\n"
    )
    path.write_text(
        healthy + "import kafka\nimport undeclared_example\n", encoding="utf-8"
    )
    request = AuditAgentRequest(
        repository_id="fixture-nested",
        policy_sources=(POLICIES / "common" / "baseline.yaml",),
        audit=AuditRequest(
            repository_path=repo,
            static_checks=StaticCheckOptions(
                python_dependency_aliases={"mystery_module": "fixture-dist"},
            ),
        ),
        semantic=False,
    )
    result = AuditAgent().execute(request)
    issues = [i for i in result.issues.issues if i.rule_id == "DEP-001"]
    assert {i.line for i in issues} == {12, 13}
    assert all(i.status == "SUSPECTED" for i in issues)
    path.write_text(healthy, encoding="utf-8")
    assert not any(
        i.rule_id == "DEP-001" for i in AuditAgent().execute(request).issues.issues
    )


def test_cli_rejects_arbitrary_static_options(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    repo.mkdir()
    options = tmp_path / "static.json"
    options.write_text('{"command": ["python", "arbitrary.py"]}', encoding="utf-8")
    output = tmp_path / "audit.json"
    assert (
        main(
            [
                "audit",
                str(repo),
                "--static-options",
                str(options),
                "--output",
                str(output),
            ]
        )
        == 2
    )
    assert not output.exists()
