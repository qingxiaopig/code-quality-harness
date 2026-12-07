from dataclasses import dataclass

from code_quality_harness.domain.verification import Category


@dataclass(frozen=True)
class VerificationTool:
    check_id: str
    tool: str
    category: Category
    version: tuple[str, ...]
    command: tuple[str, ...]
    parser: str = "exit"
    marker: str | None = None


REPORT = "/tmp/cqh-tool-report"
PYTEST = ("python3", "-m", "pytest")
# Style/whitespace rules that a task patch can prove fixed with a scoped ruff
# run (catalog command + --select <subset> + changed files) instead of a full
# repository scan. Verification of these rules may use that scoped variant;
# every other rule still requires the exact catalog command.
RUFF_RULES = frozenset({"I001", "W291", "W292", "W293", "E722"})
MAVEN = (
    "mvn",
    "-o",
    "-B",
    "--no-transfer-progress",
    "-Dmaven.repo.local=/work/maven-repository",
)
DEPENDENCY = r"""
import json, re, sys
from pathlib import Path
try:
    from packaging.specifiers import SpecifierSet
    from packaging.utils import canonicalize_name
    from packaging.version import Version
    raw = Path('/opt/cqh/dependency-advisories.json').read_bytes()
    if len(raw) > 2097152:
        raise ValueError
    index = json.loads(raw)
    if not isinstance(index, list) or not index:
        raise ValueError
    advisories = {}
    for advisory in index:
        package, affected, identifier = (advisory[k] for k in ('package', 'affected', 'id'))
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', identifier):
            raise ValueError
        advisories.setdefault(canonicalize_name(package), []).append((SpecifierSet(affected), identifier))
    dependencies = []
    incomplete = False
    for line in Path('requirements.txt').read_text(encoding='utf-8').splitlines():
        candidate = line.split('#', 1)[0].strip()
        if not candidate:
            continue
        match = re.fullmatch(r'([A-Za-z0-9_.-]+)==([^\s;*]+)', candidate)
        if not match:
            incomplete = True
            continue
        package, version = canonicalize_name(match[1]), Version(match[2])
        dependencies.append({'vulns': [{'id': identifier} for spec, identifier in advisories.get(package, [])
                                         if version in spec]})
    if not dependencies:
        raise ValueError
except (ImportError, OSError, ValueError, TypeError, KeyError):
    raise SystemExit(4) from None
print(json.dumps({'dependencies': dependencies, 'incomplete': incomplete}))
raise SystemExit(1 if any(dep['vulns'] for dep in dependencies) else 4 if incomplete else 0)
"""
TOOLS = (
    VerificationTool(
        "maven-build",
        "Maven",
        "build",
        ("mvn", "--version"),
        (*MAVEN, "package"),
        marker="pom.xml",
    ),
    VerificationTool(
        "python-package",
        "build",
        "build",
        ("python3", "-m", "build", "--version"),
        ("python3", "-m", "build", "--no-isolation", "--outdir", "/tmp/cqh-package"),
        marker="pyproject.toml",
    ),
    VerificationTool(
        "pytest",
        "pytest",
        "unit",
        (*PYTEST, "--version"),
        (*PYTEST, f"--junitxml={REPORT}"),
        "junit",
    ),
    VerificationTool(
        "maven-surefire",
        "Maven Surefire",
        "unit",
        ("mvn", "--version"),
        (*MAVEN, "test"),
        "surefire",
        "pom.xml",
    ),
    VerificationTool(
        "ruff",
        "Ruff",
        "static",
        ("ruff", "--version"),
        (
            "ruff",
            "check",
            "--isolated",
            "--no-cache",
            "--output-format=json",
            ".",
        ),
        "ruff",
    ),
    VerificationTool(
        "mypy",
        "Mypy",
        "static",
        ("python3", "-m", "mypy", "--version"),
        (
            "python3",
            "-m",
            "mypy",
            "--config-file",
            "/opt/cqh/mypy.ini",
            "--no-incremental",
            "--show-error-codes",
            ".",
        ),
        "mypy",
    ),
    VerificationTool(
        "checkstyle",
        "Checkstyle",
        "static",
        ("checkstyle", "-V"),
        ("checkstyle", "-c", "/opt/cqh/checkstyle.xml", "-f", "xml", "."),
        "checkstyle",
        "pom.xml",
    ),
    VerificationTool(
        "spotbugs",
        "SpotBugs",
        "static",
        ("mvn", "--version"),
        (*MAVEN, "-Dspotbugs.xmlOutput=true", "test-compile", "spotbugs:check"),
        "spotbugs",
        "pom.xml",
    ),
    VerificationTool(
        "gitleaks",
        "Gitleaks",
        "security",
        ("gitleaks", "version"),
        (
            "gitleaks",
            "dir",
            ".",
            "--redact=100",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--gitleaks-ignore-path",
            "/tmp/cqh-empty-ignore",
            "--report-format",
            "json",
            "--report-path",
            REPORT,
            "--exit-code",
            "1",
        ),
        "gitleaks",
    ),
    VerificationTool(
        "semgrep",
        "Semgrep",
        "security",
        ("semgrep", "--version"),
        (
            "semgrep",
            "scan",
            "--config",
            "/opt/cqh/semgrep.yaml",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--strict",
            "--error",
            "--json",
            "--output",
            "/tmp/cqh-tool-report",
            ".",
        ),
        "semgrep",
    ),
    VerificationTool(
        "bandit",
        "Bandit",
        "security",
        ("python3", "-I", "-m", "bandit", "--version"),
        (
            "python3",
            "-I",
            "-m",
            "bandit",
            "-r",
            ".",
            "-q",
            "-f",
            "json",
            "-o",
            REPORT,
        ),
        "bandit",
    ),
    VerificationTool(
        "dependency",
        "Offline Dependency Scanner",
        "security",
        ("python3", "-I", "-c", "print('CQH Dependency Scanner 1.0')"),
        ("python3", "-I", "-c", DEPENDENCY),
        "dependency",
        "requirements.txt",
    ),
    VerificationTool(
        "scancode",
        "ScanCode",
        "license",
        ("scancode", "--version"),
        ("scancode", "--license", "--copyright", "--package", "--json", REPORT, "."),
        "scancode",
    ),
    VerificationTool(
        "ort",
        "ORT",
        "license",
        ("ort", "--version"),
        ("ort", "analyze", "-i", ".", "-o", "/tmp/cqh-ort"),
        "ort",
    ),
    *(
        VerificationTool(
            f"regression-{name}",
            "pytest",
            "regression",
            (*PYTEST, "--version"),
            (*PYTEST, f"--junitxml={REPORT}", f"tests/regression/{name}"),
            "junit",
            f"tests/regression/{name}",
        )
        for name in ("core", "configuration", "api")
    ),
)
CATALOG = {item.check_id: item for item in TOOLS}
