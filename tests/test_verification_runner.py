import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from code_quality_harness.cli import main
from code_quality_harness.domain.verification import VerificationReport
from code_quality_harness.gateway.verification_executor import (
    CheckOutput,
    DockerVerificationBackend,
    _local_reports,
)
from code_quality_harness.gateway.verification_tools import (
    REPORT,
    TOOLS,
    VerificationTool,
)
from code_quality_harness.skills.release_readiness import credible
from code_quality_harness.skills.test_security_runner import TestSecurityRunner


class FixtureBackend:
    def run(self, root: Path, tool: VerificationTool, timeout: float) -> CheckOutput:
        with TemporaryDirectory() as directory:
            base = Path(directory)
            work = base / "input"
            shutil.copytree(root, work)
            report = base / "junit.xml"

            def run(args: tuple[str, ...]) -> subprocess.CompletedProcess[bytes]:
                argv = [
                    sys.executable
                    if arg == "python3"
                    else arg.replace(REPORT, str(report))
                    for arg in args
                ]
                return subprocess.run(
                    argv, cwd=work, capture_output=True, timeout=timeout, check=False
                )

            version = run(tool.version)
            result = run(tool.command)
            return CheckOutput(
                version=version.stdout,
                stdout=result.stdout,
                exit_code=result.returncode,
                reports=(report.read_bytes(),) if report.is_file() else (),
            )


def test_real_pytest_and_ruff_create_comparable_evidence(tmp_path: Path) -> None:
    if shutil.which("ruff") is None:
        pytest.skip("Ruff executable unavailable")
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    for directory, value in ((before, 1), (after, 2)):
        (directory / "test_app.py").write_text(
            f"def test_example():\n    value = {value}\n    assert value == 2, 'fixture-raw-output'\n",
            encoding="utf-8",
        )
    (before / "unused.py").write_text("import os\n", encoding="utf-8")
    (after / "unused.py").write_text("def value():\n    return 2\n", encoding="utf-8")
    result = TestSecurityRunner(FixtureBackend()).execute(
        before,
        after,
        tmp_path / "verification_report.json",
        check_ids=("pytest", "ruff"),
    )
    assert [item.result for item in result.evidence] == ["FAIL", "PASS", "FAIL", "PASS"]
    assert all(
        item.tool_version and item.start_time is not None for item in result.evidence
    )
    assert result.evidence[0].observed_tests == 1
    assert result.comparisons[0].comparable and len(result.comparisons[0].resolved) == 1
    assert result.comparisons[1].resolved[0].rule_id == "F401"
    for item in result.evidence:
        data = (tmp_path / item.artifact_path).read_text(encoding="utf-8")
        assert "fixture-raw-output" not in data
        assert json.loads(data)["evidence_id"] == item.evidence_id
    assert (
        VerificationReport.model_validate_json(
            (tmp_path / "verification_report.json").read_bytes()
        )
        == result
    )


def test_scoped_ruff_pass_produces_credible_evidence(tmp_path: Path) -> None:
    """A task-scoped ruff command (--select + changed files) yields credible PASS."""
    if shutil.which("ruff") is None:
        pytest.skip("Ruff executable unavailable")
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "utils.py").write_text("VALUE = 1   \n", encoding="utf-8")
    (after / "utils.py").write_text("VALUE = 1\n", encoding="utf-8")
    result = TestSecurityRunner(FixtureBackend()).execute(
        before,
        after,
        tmp_path / "verification_report.json",
        check_ids=("ruff",),
        select_rules=frozenset({"W291"}),
        scope_paths=("utils.py",),
    )
    scoped = (
        "ruff",
        "check",
        "--isolated",
        "--no-cache",
        "--output-format=json",
        "--select",
        "W291",
        "utils.py",
    )
    assert [item.command for item in result.evidence] == [scoped, scoped]
    assert [item.result for item in result.evidence] == ["FAIL", "PASS"]
    after_evidence = result.evidence[1]
    assert after_evidence.exit_code == 0
    assert credible(after_evidence, datetime.now(UTC))
    comparison = result.comparisons[0]
    assert comparison.comparable and comparison.after_result == "PASS"
    assert [finding.rule_id for finding in comparison.resolved] == ["W291"]


def test_scoped_ruff_without_changed_python_falls_back_to_full_scan(
    tmp_path: Path,
) -> None:
    """With no scope (empty rules or paths) the catalog command is unchanged."""
    if shutil.which("ruff") is None:
        pytest.skip("Ruff executable unavailable")
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "utils.py").write_text("VALUE = 1\n", encoding="utf-8")
    (after / "utils.py").write_text("VALUE = 1\n", encoding="utf-8")
    result = TestSecurityRunner(FixtureBackend()).execute(
        before,
        after,
        tmp_path / "verification_report.json",
        check_ids=("ruff",),
        select_rules=frozenset({"W291"}),
        scope_paths=("missing.py",),
    )
    full = (
        "ruff",
        "check",
        "--isolated",
        "--no-cache",
        "--output-format=json",
        ".",
    )
    assert [item.command for item in result.evidence] == [full, full]
    assert credible(result.evidence[1], datetime.now(UTC))


def test_deleted_failing_test_is_not_reported_as_resolved(tmp_path: Path) -> None:
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "test_cases.py").write_text(
        "def test_failing():\n    assert False\n\ndef test_retained():\n    assert True\n",
        encoding="utf-8",
    )
    (after / "test_cases.py").write_text(
        "def test_retained():\n    assert True\n", encoding="utf-8"
    )
    result = TestSecurityRunner(FixtureBackend()).execute(
        before,
        after,
        tmp_path / "verification_report.json",
        check_ids=("pytest",),
    )
    comparison = result.comparisons[0]
    assert not comparison.comparable and not comparison.resolved
    assert comparison.reason == "baseline_test_cases_missing_after_change"


def test_cli_records_unexecuted_checks_as_blocked(tmp_path: Path) -> None:
    baseline = tmp_path / "source"
    baseline.mkdir()
    report = tmp_path / "verification_report.json"
    assert (
        main(
            [
                "verify",
                "--baseline",
                str(baseline),
                "--after",
                str(baseline),
                "--check",
                "pytest",
                "--output",
                str(report),
            ]
        )
        == 3
    )
    result = VerificationReport.model_validate_json(report.read_bytes())
    assert all(
        item.result == "BLOCKED" and item.exit_code is None for item in result.evidence
    )
    assert not result.comparisons[0].comparable


def test_missing_docker_never_runs_host_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    backend = DockerVerificationBackend("sha256:" + "0" * 64)
    result = TestSecurityRunner(backend).execute(
        tmp_path,
        tmp_path,
        tmp_path.parent / (tmp_path.name + "_report.json"),
        check_ids=("ruff",),
    )
    assert all(
        item.result == "BLOCKED" and item.reason == "docker_unavailable"
        for item in result.evidence
    )


def test_local_semgrep_collects_report_artifact(tmp_path: Path) -> None:
    """semgrep evidence must come from the JSON report file, not the banner-prefixed stdout."""
    report = tmp_path / "tool-report"
    payload = b'{"version":"1.188.0","results":[],"errors":[]}'
    report.write_bytes(payload)
    mapping = {"/tmp/cqh-tool-report": str(report)}
    assert _local_reports("semgrep", tmp_path, mapping) == (payload,)


def test_semgrep_command_writes_report_file() -> None:
    """The semgrep catalog entry must write JSON to the mapped report path."""
    tool = next(item for item in TOOLS if item.check_id == "semgrep")
    assert "--output" in tool.command
    assert "/tmp/cqh-tool-report" in tool.command
