from pathlib import Path
from threading import Event

from code_quality_harness.cli import main
from code_quality_harness.domain.audit import AuditReport, AuditRequest
from code_quality_harness.workflow.audit import audit_repository


def test_semantic_agent_reads_real_code_and_evidence(tmp_path: Path) -> None:
    repository = tmp_path / "source"
    repository.mkdir()
    code = """import os
import sqlite3
import subprocess
from fastapi import FastAPI
from first import a
from second import b
from third import c
from fourth import d

def select_customer(customer_id):
    if customer_id == "fixture-tenant-private":
        return a()
    return b()

def select_project(project_id):
    if project_id == "fixture-project-private":
        return c()
    return d()

def enforce_environment():
    stage = os.getenv("APP_ENV")
    if stage != "fixture-stage-private":
        raise RuntimeError("fixture-message-private")

def runtime_workflow():
    mode = os.getenv("APP_ENV")
    status_url = "https://10.20.30.40/internal"
    FastAPI()
    sqlite3.connect("/opt/cache")
    subprocess.run(["unexecuted-fixture"])

def coupled():
    a()
    b()
    c()
    d()

def forward(value):
    return do_work(value)

def do_work(value):
    return value
"""
    (repository / "app.py").write_text(code, encoding="utf-8")
    (repository / ".env").write_text(
        "APP_ENV=fixture-config-private\n", encoding="utf-8"
    )
    for module, symbol in (
        ("first", "a"),
        ("second", "b"),
        ("third", "c"),
        ("fourth", "d"),
    ):
        (repository / f"{module}.py").write_text(
            f"def {symbol}():\n    return 1\n", encoding="utf-8"
        )
    (repository / "first.py").write_text(
        "from second import b\n\ndef a():\n    return b()\n", encoding="utf-8"
    )
    before = {path.name: path.read_bytes() for path in repository.iterdir()}
    report_path = tmp_path / "audit_report.json"
    assert (
        main(["audit", str(repository), "--semantic", "--output", str(report_path)])
        == 0
    )
    raw = report_path.read_text(encoding="utf-8")
    report = AuditReport.model_validate_json(raw)
    assert report.semantic is not None and report.semantic.status == "COMPLETED"
    issues = {issue.rule_id: issue for issue in report.semantic.issues}
    assert set(issues) == {
        "GEN-SEM-001",
        "GEN-SEM-002",
        "CFG-SEM-001",
        "ARC-SEM-001",
        "ARC-SEM-002",
        "ARC-SEM-003",
        "ARC-SEM-004",
        "GEN-SEM-003",
    }
    customer = issues["GEN-SEM-001"]
    assert customer.status == "NEEDS_HUMAN_REVIEW"
    assert {
        item.related_location.path
        for item in customer.evidence
        if item.related_location
    } == {
        "first.py",
        "second.py",
    }
    environment = issues["CFG-SEM-001"]
    assert environment.status == "CONFIRMED"
    assert any(
        item.kind == "CONFIG_REFERENCE"
        and item.related_location is not None
        and item.related_location.path == ".env"
        for item in environment.evidence
    )
    workflow = issues["GEN-SEM-003"]
    assert workflow.status == "SUSPECTED"
    assert any(item.related_rule_id == "FIXED-IP" for item in workflow.evidence)
    assert all(
        issue.line and issue.evidence and issue.remediation and issue.auto_fix
        for issue in issues.values()
    )
    assert "fixture-" not in raw and "10.20.30.40" not in raw
    assert before == {path.name: path.read_bytes() for path in repository.iterdir()}


def test_isolated_indicators_do_not_make_semantic_claims(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'customer_id = "fixture-customer"\npath = "/opt/project"\n'
        'service_url = "https://10.20.30.40/internal"\n'
        "def log(customer_id):\n    return customer_id\n"
        'def misleading(os):\n    if os.getenv("APP_ENV") == "fixture":\n        raise ValueError()\n',
        encoding="utf-8",
    )
    request = AuditRequest(repository_path=tmp_path)
    report = audit_repository(request, max_read_bytes=4096, semantic=True)
    assert report.semantic is not None and not report.semantic.issues
    assert audit_repository(request, max_read_bytes=4096).semantic is None


def test_coverage_gaps_and_cancellation_are_explicit(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def invalid(\n", encoding="utf-8")
    (tmp_path / "Main.java").touch()
    request = AuditRequest(repository_path=tmp_path)
    report = audit_repository(request, max_read_bytes=4096, semantic=True)
    assert report.semantic is not None and report.semantic.status == "PARTIAL"
    assert set(report.semantic.reasons) == {
        "other_languages_not_analyzed",
        "python_syntax_unavailable",
    }
    token = Event()
    token.set()
    cancelled = audit_repository(
        request, max_read_bytes=4096, semantic=True, cancelled=token
    )
    assert cancelled.semantic is not None and cancelled.semantic.status == "CANCELLED"
