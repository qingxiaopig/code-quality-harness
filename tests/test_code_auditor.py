import shutil
import sys
from importlib.util import find_spec
from pathlib import Path
from threading import Event
from time import monotonic

import pytest

from code_quality_harness.adapters.audit_external import parse_findings
from code_quality_harness.cli import main
from code_quality_harness.domain.audit import AuditReport, AuditRequest
from code_quality_harness.gateway.audit_tools import AuditToolGateway
from code_quality_harness.skills.code_auditor import (
    CodeAuditor,
    ScanStopped,
    checkpoint_until,
)


def test_builtin_scans_real_files_and_redacts(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        'import b\npassword = "sensitive-test-value"\nlogger.info(password)\n'
        'username = "fixture-user"\nport = 5000\nlocation = "/opt/fixture"\n'
        'service_url = "https://10.20.30.40/v1"\nmodel_id = "fixed-fixture-model"\n'
        "def sample(data):\n    try:\n        return eval(data)\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    (tmp_path / "b.py").write_text("import a\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "--index-url https://pkg.internal/simple\nexample-package==1.2.0\n",
        encoding="utf-8",
    )
    (tmp_path / "app.yaml").write_text(
        "debug: true\npassword: config-sensitive-value\n", encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        '{"packages":{"":{},"node_modules/fixture":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    advisory = tmp_path.parent / (tmp_path.name + "-advisories.json")
    advisory.write_text(
        '[{"package":"example-package","affected":"<1.3"}]', encoding="utf-8"
    )
    report = CodeAuditor().execute(
        AuditRequest(repository_path=tmp_path, advisory_file=advisory)
    )
    rules = {item.rule_id for run in report.runs for item in run.findings}
    assert {
        "SECRET-CANDIDATE",
        "FIXED-PORT",
        "FIXED-PATH",
        "FIXED-IP",
        "FIXED-IDENTITY",
        "SENSITIVE-LOG",
        "FIXED-ENDPOINT",
        "DEBUG-ENABLED",
        "PRIVATE-SOURCE",
        "ADVISORY-MATCH",
        "LICENSE-MISSING",
        "DEPENDENCY-LICENSE-MISSING",
        "DYNAMIC-EXECUTION",
        "EMPTY-EXCEPT",
        "IMPORT-CYCLE",
        "README-MISSING",
    } <= rules
    assert all(
        secret not in report.model_dump_json()
        for secret in (
            "sensitive-test-value",
            "config-sensitive-value",
            "fixture-user",
            "10.20.30.40",
            "pkg.internal",
        )
    )
    runs = {run.scanner: run for run in report.runs}
    assert runs["dependency"].status == "PARTIAL"
    assert runs["secret"].invocation_sha256
    assert runs["secret"].tool_version == "builtin/1"
    assert any(finding.path == "app.yaml" for finding in runs["secret"].findings)


def test_maven_scan_is_static(tmp_path: Path) -> None:
    for module, other in (("a", "b"), ("b", "a")):
        directory = tmp_path / module
        directory.mkdir()
        (directory / "pom.xml").write_text(
            f"<project><groupId>example</groupId><artifactId>{module}</artifactId>"
            f"<dependencies><dependency><groupId>example</groupId><artifactId>{other}</artifactId>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
    report = CodeAuditor().execute(AuditRequest(repository_path=tmp_path))
    architecture = next(run for run in report.runs if run.scanner == "architecture")
    assert {finding.path for finding in architecture.findings} == {
        "a/pom.xml",
        "b/pom.xml",
    }
    assert all(
        finding.rule_id == "MAVEN-DEPENDENCY-CYCLE" for finding in architecture.findings
    )


def test_explicit_missing_and_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "")
    (tmp_path / "a.py").write_text("print(1)\n", encoding="utf-8")
    request = AuditRequest(repository_path=tmp_path)
    report = CodeAuditor().execute(request)
    tools = {run.scanner: run for run in report.runs}
    assert tools["ruff"].status == "MISSING" and tools["ruff"].exit_code is None
    token = Event()
    token.set()
    report = CodeAuditor().execute(request, cancelled=token)
    assert set(run.status for run in report.runs) == {"CANCELLED"}
    assert report.input_gaps == {".": "inventory_cancelled"}


def test_gateway_times_out_real_process(tmp_path: Path) -> None:
    check = checkpoint_until(monotonic() + 0.2, Event())
    with pytest.raises(ScanStopped, match="TIMEOUT"):
        AuditToolGateway().run(
            Path(sys.executable), ("-c", "import time; time.sleep(30)"), tmp_path, check
        )


def test_external_parser_omits_raw_fields_and_keeps_findings(tmp_path: Path) -> None:
    findings, partial = parse_findings(
        "gitleaks",
        b'[{"RuleID":"synthetic-rule","File":"input/a.py","StartLine":1,'
        b'"Secret":"synthetic-secret","Match":"raw-match"}]',
        tmp_path,
        {"a.py"},
    )
    assert not partial and len(findings) == 1
    assert "synthetic-secret" not in findings[0].model_dump_json()
    assert "raw-match" not in findings[0].model_dump_json()


@pytest.mark.skipif(shutil.which("ruff") is None, reason="Ruff executable unavailable")
def test_cli_runs_real_ruff_and_honors_reviewed_noqa(tmp_path: Path) -> None:
    # Inline # noqa with a reviewed rationale is honored by the catalog
    # command; the command does not pass --ignore-noqa anymore.
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.py").write_text(
        "import sys  # noqa: F401 - reviewed: unused sys import\n", encoding="utf-8"
    )
    output = tmp_path / "audit_report.json"
    assert main(["audit", str(source), "--output", str(output)]) == 0
    report = AuditReport.model_validate_json(output.read_bytes())
    ruff = next(run for run in report.runs if run.scanner == "ruff")
    assert ruff.status == "COMPLETED"
    assert ruff.exit_code == 0 and ruff.tool_version and ruff.invocation_sha256
    assert not any(
        item.rule_id == "F401" and item.path == "a.py" for item in ruff.findings
    )
    assert not (source / ".ruff_cache").exists()


@pytest.mark.skipif(
    find_spec("bandit") is None, reason="Bandit Python package unavailable"
)
def test_real_bandit_respects_reviewed_nosec(tmp_path: Path) -> None:
    # # nosec with a reviewed rationale is the audit evidence for structural
    # hits; the catalog command does not pass --ignore-nosec anymore.
    (tmp_path / "a.py").write_text(
        "assert False  # nosec B101 - reviewed rationale\n", encoding="utf-8"
    )
    report = CodeAuditor().execute(AuditRequest(repository_path=tmp_path))
    bandit = next(run for run in report.runs if run.scanner == "bandit")
    assert bandit.status == "COMPLETED"
    assert bandit.exit_code == 0 and bandit.tool_version and bandit.invocation_sha256
    assert not any(
        item.rule_id == "B101" and item.path == "a.py" for item in bandit.findings
    )


def test_fixed_ip_and_proxy_targets_cover_docs_code_and_config(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "Broker 10.21.22.23:9092\n"
        "Loopback 127.0.0.1 ::1 ::ffff:127.0.0.1\n"
        "Documentation 192.0.2.8 198.51.100.5 203.0.113.1 2001:db8::1\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        '"""Usage: --host http://10.21.22.23:17001"""\n',
        encoding="utf-8",
    )
    (tmp_path / "vite.config.ts").write_text(
        "const proxy = {\n  target: 'http://[fd12:3456::12]:27001',\n}\n",
        encoding="utf-8",
    )
    report = CodeAuditor().execute(AuditRequest(repository_path=tmp_path))
    findings = [finding for run in report.runs for finding in run.findings]
    assert {(x.path, x.line) for x in findings if x.rule_id == "FIXED-IP"} == {
        ("README.md", 1),
        ("settings.py", 1),
        ("vite.config.ts", 2),
    }
    assert any(
        x.rule_id == "FIXED-ENDPOINT" and x.path == "vite.config.ts" for x in findings
    )
    assert "10.21.22.23" not in report.model_dump_json()
    assert "fd12:3456::12" not in report.model_dump_json()


def test_fastapi_duplicate_across_router_factory_reports_both_sites(
    tmp_path: Path,
) -> None:
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter as Router\n"
        "def make_router(service):\n"
        "    router = Router(prefix='/documents')\n"
        "    @router.get('/{doc_id}')\n"
        "    def earlier(doc_id): return None\n"
        "    return router\n",
        encoding="utf-8",
    )
    (tmp_path / "server.py").write_text(
        "from fastapi import FastAPI\n"
        "from routes import make_router as create\n"
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app = FastAPI()\n"
        "app.include_router(create(None), prefix='/api')\n"
        "@app.api_route('/api/documents/{item}', methods=['GET', 'HEAD'])\n"
        "def later(item): return None\n"
        "@app.post('/api/documents/{item}')\n"
        "def post(item): return None\n"
        "other = FastAPI()\n"
        "@other.get('/api/documents/{item}')\n"
        "def unrelated(item): return None\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
        "other.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=False)\n",
        encoding="utf-8",
    )
    report = CodeAuditor().execute(AuditRequest(repository_path=tmp_path))
    findings = [finding for run in report.runs for finding in run.findings]
    (duplicate,) = [x for x in findings if x.rule_id == "ARC-DUPLICATE-ROUTE"]
    assert (
        duplicate.path,
        duplicate.line,
        duplicate.related_path,
        duplicate.related_line,
    ) == (
        "server.py",
        6,
        "routes.py",
        4,
    )
    (cors,) = [x for x in findings if x.rule_id == "CFG-CORS-WILDCARD"]
    assert (cors.path, cors.line) == ("server.py", 13)
