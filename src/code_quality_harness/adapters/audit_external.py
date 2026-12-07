import json
import re
from pathlib import Path

from code_quality_harness.domain.audit import Finding

RULE_CODES = {
    "ruff": re.compile(r"[A-Z]+[0-9]+"),
    "bandit": re.compile(r"B[0-9]+"),
    "gitleaks": re.compile(r"[A-Za-z0-9_-]{1,100}"),
}


def reported_path(
    filename: object, workspace: Path, permitted_paths: set[str]
) -> str | None:
    if not isinstance(filename, str):
        return None
    path = Path(filename)
    if not path.is_absolute():
        if not filename.replace("\\", "/").startswith("input/"):
            path = Path("input") / path
        path = workspace / path
    input_path = workspace / "input"
    if path.is_relative_to(input_path):
        relative = path.relative_to(input_path).as_posix()
        if relative in permitted_paths:
            return relative
    return None


def parse_findings(
    tool: str, raw: bytes, workspace: Path, permitted_paths: set[str]
) -> tuple[list[Finding], bool]:
    result = json.loads(raw)
    partial = False
    if tool == "bandit":
        if not isinstance(result, dict):
            raise ValueError("Invalid Bandit output")
        partial = bool(result.get("errors"))
        result = result.get("results")
    elif tool == "gitleaks" and result is None:
        result = []
    if not isinstance(result, list):
        raise ValueError("Invalid findings output")
    findings = []
    for item in result:
        if not isinstance(item, dict):
            partial = True
            item = {}
        if tool == "ruff":
            code = item.get("code")
            filename = item.get("filename")
            location = item.get("location")
            line = location.get("row") if isinstance(location, dict) else None
        elif tool == "bandit":
            code, filename, line = (
                item.get("test_id"),
                item.get("filename"),
                item.get("line_number"),
            )
        else:
            code, filename, line = (
                item.get("RuleID"),
                item.get("File"),
                item.get("StartLine"),
            )
        relative = reported_path(filename, workspace, permitted_paths)
        if relative is None:
            partial = True
        if not isinstance(code, str) or not RULE_CODES[tool].fullmatch(code):
            code = "UNCLASSIFIED"
            partial = True
        findings.append(
            Finding(
                scanner=tool,
                rule_id=code,
                path=relative,
                line=line
                if relative is not None and type(line) is int and line >= 1
                else None,
                summary="Scanner finding; inspect the source location locally",
            )
        )
    return findings, partial
