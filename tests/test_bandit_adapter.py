import sys
from pathlib import Path

import pytest

from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.gateway.audit_tools import AuditToolGateway, ExternalTool
from code_quality_harness.skills import code_auditor
from code_quality_harness.skills.code_auditor import CodeAuditor

REPORT = "report.json"


def install_tool(
    monkeypatch: pytest.MonkeyPatch, command: tuple[str, ...]
) -> None:
    tool = ExternalTool(
        "bandit",
        sys.executable,
        "Python",
        command,
        report_file=REPORT,
    )
    monkeypatch.setattr(code_auditor, "TOOLS", (tool,))


def bandit_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: tuple[str, ...],
    timeout: float = 30,
):
    (tmp_path / "a.py").write_text("assert False  # nosec B101\n", encoding="utf-8")
    install_tool(monkeypatch, command)
    report = CodeAuditor().execute(
        AuditRequest(repository_path=tmp_path, timeout_seconds=timeout)
    )
    return report, next(run for run in report.runs if run.scanner == "bandit")


def test_bandit_report_without_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = (
        "-c",
        "import json;json.dump({'results':[],'errors':[]},open('report.json','w'))",
    )
    report, run = bandit_run(tmp_path, monkeypatch, command)
    assert run.status == "COMPLETED" and run.reason is None
    assert run.exit_code == 0 and run.findings == []
    assert run.tool_version and run.invocation_sha256


def test_bandit_findings_with_nonzero_exit_are_not_tool_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = (
        "-c",
        "import json,sys;print('Working... 100%');"
        "json.dump({'results':[{'test_id':'B101','filename':'input/a.py',"
        "'line_number':1}],'errors':[]},open('report.json','w'));sys.exit(1)",
    )
    report, run = bandit_run(tmp_path, monkeypatch, command)
    assert run.status == "COMPLETED" and run.reason is None
    assert run.exit_code == 1
    assert [(item.rule_id, item.path, item.line) for item in run.findings] == [
        ("B101", "a.py", 1)
    ]


def test_bandit_corrupt_report_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = ("-c", "open('report.json','w').write('not-json')")
    report, run = bandit_run(tmp_path, monkeypatch, command)
    assert run.status == "ERROR" and run.reason == "scanner_report_invalid"
    assert run.findings == []


def test_bandit_missing_report_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = ("-c", "pass")
    report, run = bandit_run(tmp_path, monkeypatch, command)
    assert run.status == "ERROR" and run.reason == "scanner_report_missing"
    assert run.exit_code == 0 and run.findings == []


def test_bandit_unavailable_is_reported_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a.py").write_text("assert False\n", encoding="utf-8")
    install_tool(monkeypatch, ("-c", "pass"))
    monkeypatch.setattr(
        AuditToolGateway, "executable", lambda self, name, source: None
    )
    report = CodeAuditor().execute(AuditRequest(repository_path=tmp_path))
    run = next(item for item in report.runs if item.scanner == "bandit")
    assert run.status == "MISSING" and run.exit_code is None
    assert run.reason == "trusted_executable_unavailable"


def test_bandit_timeout_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = ("-c", "import time;time.sleep(30)")
    report, run = bandit_run(tmp_path, monkeypatch, command, timeout=1)
    assert run.status == "TIMEOUT" and run.reason == "scan_interrupted"
    assert run.findings == []
