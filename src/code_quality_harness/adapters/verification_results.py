import hashlib
import json
import re
from pathlib import PurePosixPath
from xml.etree import ElementTree

from code_quality_harness.domain.verification import Result, VerificationFinding
from code_quality_harness.gateway.verification_executor import CheckOutput
from code_quality_harness.gateway.verification_tools import VerificationTool

VERSION = re.compile(rb"\b\d+\.\d+(?:\.\d+)*(?:[-+][A-Za-z0-9.-]+)?")
CODE = re.compile(r"[A-Za-z0-9_.-]{1,100}")


def sanitized_path(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.replace("\\", "/").removeprefix("/work/source/").removeprefix("./")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or ".." in path.parts
        or not re.fullmatch(r"[A-Za-z0-9_./ -]{1,300}", value)
    ):
        return None
    return path.as_posix()


def finding(
    code: object, path: object = None, line: object = None
) -> VerificationFinding:
    return VerificationFinding(
        rule_id=code
        if isinstance(code, str) and CODE.fullmatch(code)
        else "unclassified",
        path=sanitized_path(path),
        line=line if type(line) is int and line > 0 else None,
    )


def version_for(tool: VerificationTool, output: CheckOutput) -> str | None:
    if tool.parser in {"surefire", "spotbugs"}:
        name = b"surefire" if tool.parser == "surefire" else b"spotbugs"
        plugin = re.findall(
            rb"\b(?:maven-)?" + name + rb"(?:-plugin)?:([0-9][0-9A-Za-z.-]*):",
            output.stdout,
        )
        if plugin:
            return ",".join(item.decode() for item in sorted(set(plugin)))
    if match := VERSION.search(output.version):
        version = match.group().decode("ascii")
        return (
            f"Maven {version}; plugin version unobserved"
            if tool.parser in {"surefire", "spotbugs"}
            else version
        )
    return None


def xml(raw: bytes) -> ElementTree.Element:
    if b"\0" in raw or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("Unsafe XML")
    return ElementTree.fromstring(raw)


def unit_result(
    output: CheckOutput,
) -> tuple[Result, str | None, int, tuple[VerificationFinding, ...]]:
    count = 0
    findings = []
    for raw in output.reports:
        root = xml(raw)
        if root.tag not in {"testsuite", "testsuites"}:
            raise ValueError("Invalid JUnit report")
        for case in root.iter("testcase"):
            if case.find("skipped") is not None:
                continue
            count += 1
            if case.find("error") is not None or case.find("failure") is not None:
                findings.append(finding(test_identity(case)))
    if output.exit_code not in (0, 5) or findings:
        return "FAIL", None, count, tuple(findings)
    if not count:
        return "BLOCKED", "no_executed_test_cases", count, ()
    if output.exit_code != 0:
        return "FAIL", "inconsistent_test_exit", count, tuple(findings)
    return "PASS", None, count, ()


def test_identity(case: ElementTree.Element) -> str:
    identity = "|".join(case.get(key, "") for key in ("classname", "name"))
    return "test-" + hashlib.sha256(identity.encode()).hexdigest()[:24]


def executed_test_ids(output: CheckOutput) -> tuple[str, ...]:
    return tuple(
        sorted(
            test_identity(test_case)
            for report in output.reports
            for test_case in xml(report).iter("testcase")
            if test_case.find("skipped") is None
        )
    )


def scan_findings(
    parser: str, output: CheckOutput
) -> tuple[tuple[VerificationFinding, ...], bool]:
    raw = output.reports[0] if output.reports else output.stdout
    if parser == "mypy":
        matches = re.findall(
            r"(?m)^(.+?):(\d+)(?::\d+)?: error: .*?(?:\[([a-z-]+)\])?\s*$",
            raw.decode("utf-8", errors="replace"),
        )
        return tuple(
            finding(code or "typing-error", path, int(line))
            for path, line, code in matches
        ), False
    if parser in {"checkstyle", "spotbugs"}:
        reports = output.reports if parser == "spotbugs" else (raw,)
        findings: list[VerificationFinding] = []
        for report in reports:
            root = xml(report)
            if parser == "checkstyle":
                findings.extend(
                    finding(
                        error.get("source"),
                        file.get("name"),
                        int(error.get("line", "0")),
                    )
                    for file in root.iter("file")
                    for error in file.iter("error")
                )
            else:
                findings.extend(
                    finding(item.get("type")) for item in root.iter("BugInstance")
                )
        return tuple(findings), parser == "spotbugs" and not reports
    if parser == "gitleaks" and not output.reports and output.exit_code == 0:
        return (), False
    data = json.loads(raw)
    if parser in {"bandit", "semgrep"}:
        entries = data["results"]
        incomplete = bool(data.get("errors"))
        values = []
        for item in entries:
            if parser == "bandit":
                values.append(
                    finding(
                        item.get("test_id"),
                        item.get("filename"),
                        item.get("line_number"),
                    )
                )
            else:
                values.append(
                    finding(
                        item.get("check_id"),
                        item.get("path"),
                        item.get("start", {}).get("line"),
                    )
                )
        return tuple(values), incomplete
    if parser == "ruff":
        return tuple(
            finding(
                item.get("code"),
                item.get("filename"),
                item.get("location", {}).get("row"),
            )
            for item in data
        ), False
    if parser == "gitleaks":
        return tuple(
            finding(item.get("RuleID"), item.get("File"), item.get("StartLine"))
            for item in (data or [])
        ), False
    if parser == "dependency":
        return tuple(
            finding(vuln.get("id"))
            for dep in data["dependencies"]
            for vuln in dep["vulns"]
        ), bool(data.get("incomplete"))
    if parser == "scancode":
        return tuple(
            finding("unclassified-license", file.get("path"))
            for file in data["files"]
            if file.get("type") == "file"
            and "unknown" in (file.get("detected_license_expression") or "").lower()
        ), any(file.get("scan_errors") for file in data["files"])
    raise ValueError("Unsupported scanner output")


def interpret(
    tool: VerificationTool,
    output: CheckOutput,
) -> tuple[Result, str | None, int | None, tuple[VerificationFinding, ...]]:
    if output.timed_out:
        return "TIMEOUT", output.error or "execution_timeout", None, ()
    if output.blocked:
        return "BLOCKED", output.blocked, None, ()
    if output.error or output.exit_code is None:
        return "ERROR", output.error or "execution_evidence_missing", None, ()
    if tool.parser in {"junit", "surefire"}:
        return unit_result(output)
    if tool.parser == "exit":
        return ("PASS" if output.exit_code == 0 else "FAIL"), None, None, ()
    if tool.parser == "ort":
        if output.exit_code != 0:
            return "FAIL", "ort_analyzer_failed", None, ()
        return "BLOCKED", "ort_policy_evaluation_required", None, ()
    if tool.parser == "dependency" and output.exit_code == 4:
        return "BLOCKED", "offline_advisory_or_supported_pins_unavailable", None, ()
    findings, incomplete = scan_findings(tool.parser, output)
    if findings:
        return (
            "FAIL",
            "scanner_coverage_incomplete" if incomplete else None,
            None,
            findings,
        )
    if incomplete or output.exit_code != 0:
        return "ERROR", "scanner_output_incomplete_or_tool_failed", None, findings
    return "PASS", None, None, ()
