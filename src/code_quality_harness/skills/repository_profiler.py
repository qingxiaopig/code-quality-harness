import json
import re
import tomllib
from collections import Counter
from pathlib import PurePosixPath
from xml.etree import ElementTree

from code_quality_harness.domain.profile import (
    CommandCandidate,
    GitProfile,
    ModuleEdge,
    ModuleProfile,
    ProfileRequest,
    RepositoryProfile,
    ScanGap,
    ServiceCandidate,
)
from code_quality_harness.domain.repository import EXCLUDED, LANGUAGES
from code_quality_harness.gateway.repository import RepositoryReader

MANIFESTS = {
    "pom.xml": "Maven",
    "pyproject.toml": "Python",
    "setup.py": "Python",
    "setup.cfg": "Python",
    "requirements.txt": "Python",
    "package.json": "Node.js",
    "go.mod": "Go",
    "go.work": "Go",
}
DEPENDENCIES = {
    *MANIFESTS,
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "go.sum",
    "pipfile",
    "pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "requirements.txt",
}
CONFIG_SUFFIXES = {
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
    ".json",
}
SERVICE_KEY = re.compile(
    r'^\s*(?:export\s+)?["\']?([A-Za-z][A-Za-z0-9_.-]{1,80})["\']?\s*[:=]'
)
SERVICE_HINT = re.compile(
    r"url|uri|endpoint|host|port|dsn|database|redis|broker|proxy|server|api|"
    r"password|token|secret|credential",
    re.I,
)
COMMANDS = {
    "Maven": (["mvn", "package"], ["mvn", "test"]),
    "Python": (["python", "-m", "build"], ["python", "-m", "pytest"]),
    "Node.js": (["npm", "run", "build"], ["npm", "test"]),
    "Go": (["go", "build", "./..."], ["go", "test", "./..."]),
}


def manifest_data(
    name: str, text: str
) -> tuple[str | None, list[str], list[str], list[str]]:
    """Return project identity, package references, child modules and entry paths."""
    if name == "pom.xml":
        if "<!DOCTYPE" in text.upper():
            raise ValueError("Unsupported XML declaration")
        root = ElementTree.fromstring(text)
        artifact = root.findtext("{*}artifactId")
        group = root.findtext("{*}groupId") or root.findtext("{*}parent/{*}groupId")
        references = [
            f"{item.findtext('{*}groupId')}:{item.findtext('{*}artifactId')}"
            for item in root.findall("{*}dependencies/{*}dependency")
        ]
        parent = root.find("{*}parent")
        if parent is not None:
            references.append(
                f"{parent.findtext('{*}groupId')}:{parent.findtext('{*}artifactId')}"
            )
        children = [
            item.text.strip()
            for item in root.findall("{*}modules/{*}module")
            if item.text
        ]
        return (
            f"{group}:{artifact}" if group and artifact else artifact,
            references,
            children,
            [],
        )
    if name == "package.json":
        raw = json.loads(text)
        if not isinstance(raw, dict):
            raise ValueError("Expected a package object")
        refs = [
            key
            for section in ("dependencies", "devDependencies", "peerDependencies")
            if isinstance(items := raw.get(section), dict)
            for key in items
        ]
        entry = raw.get("main")
        bins = raw.get("bin")
        entries = [entry] if isinstance(entry, str) else []
        if isinstance(bins, str):
            entries.append(bins)
        elif isinstance(bins, dict):
            entries.extend(value for value in bins.values() if isinstance(value, str))
        identity = raw.get("name")
        return identity if isinstance(identity, str) else None, refs, [], entries
    if name == "pyproject.toml":
        project = tomllib.loads(text).get("project", {})
        if not isinstance(project, dict):
            raise ValueError("Expected a project table")
        identity = project.get("name")
        refs = []
        dependencies = project.get("dependencies", [])
        if isinstance(dependencies, list):
            for dependency in dependencies:
                if isinstance(dependency, str) and (
                    match := re.match(r"[\w.-]+", dependency)
                ):
                    refs.append(match.group())
        scripts = project.get("scripts", {})
        entries = []
        if isinstance(scripts, dict):
            for value in scripts.values():
                if isinstance(value, str):
                    entry = value.split(":", 1)[0].replace(".", "/")
                    entries.extend((f"{entry}.py", f"src/{entry}.py"))
        return identity if isinstance(identity, str) else None, refs, [], entries
    if name == "go.mod":
        module = re.search(r"(?m)^module\s+(\S+)", text)
        refs = []
        in_block = False
        for line in text.splitlines():
            line = line.partition("//")[0].strip()
            if line.startswith("require"):
                line = line.removeprefix("require").strip()
                in_block = line == "("
            elif line == ")":
                in_block = False
                continue
            elif not in_block:
                continue
            if line and line != "(":
                refs.append(line.split()[0])
        return module.group(1).strip('"') if module else None, refs, [], []
    if name == "go.work":
        children = re.findall(r"(?m)^\s*use\s+(\S+)", text)
        for block in re.findall(r"(?s)\buse\s*\((.*?)\)", text):
            children.extend(re.findall(r"(?m)^\s*(\./[^\s]+)", block))
        return None, [], [child for child in children if child != "("], []
    return None, [], [], []


def package_key(ecosystem: str, name: str) -> tuple[str, str]:
    if ecosystem == "Python":
        name = re.sub(r"[-_.]+", "-", name).lower()
    return ecosystem, name


def within_module(directory: str, value: str) -> str | None:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "\\" in value or ":" in value:
        return None
    return (PurePosixPath(directory) / path).as_posix()


class RepositoryProfiler:
    def __init__(self, max_read_bytes: int = 1024 * 1024) -> None:
        self.max_read_bytes = max_read_bytes

    def execute(self, request: ProfileRequest) -> RepositoryProfile:
        reader = RepositoryReader(request.repository_path, self.max_read_bytes)
        allowed = {language.casefold() for language in request.include_languages}
        excluded = EXCLUDED | {name.casefold() for name in request.exclude_dirs}
        gaps: list[ScanGap] = []
        files: set[str] = set()
        types: Counter[str] = Counter()
        languages: Counter[str] = Counter()
        builds: list[str] = []
        tests: list[str] = []
        configs: list[str] = []
        dependencies: list[str] = []
        entries: set[str] = set()
        services: list[ServiceCandidate] = []
        projects: dict[tuple[str, str], ModuleProfile] = {}
        references: dict[tuple[str, str], tuple[list[str], list[str]]] = {}
        declared_entries: list[tuple[str, str]] = []
        for relative, gap in sorted(reader.walk(excluded, request.max_depth)):
            if gap:
                gaps.append(ScanGap(path=relative, reason=gap))
                continue
            path = PurePosixPath(relative)
            name, suffix = path.name.lower(), path.suffix.lower()
            language = LANGUAGES.get(suffix)
            if allowed and language and language.casefold() not in allowed:
                continue
            files.add(relative)
            types[suffix or "(none)"] += 1
            if language:
                languages[language] += 1
            if (
                any(
                    part.lower() in {"tests", "test", "__tests__"}
                    for part in path.parts[:-1]
                )
                or name.startswith("test_")
                or name.endswith(("_test.py", "_test.go", "test.java", "tests.java"))
                or re.search(r"\.(?:test|spec)\.[^.]+$", name)
            ):
                tests.append(relative)
            if name in DEPENDENCIES or re.fullmatch(r"requirements[-_].*\.txt", name):
                dependencies.append(relative)
            is_config = (
                suffix in CONFIG_SUFFIXES or name == ".env" or name.startswith(".env.")
            )
            if is_config:
                configs.append(relative)
            ecosystem = MANIFESTS.get(name)
            if ecosystem or name in {
                "makefile",
                "dockerfile",
                "build.gradle",
                "build.gradle.kts",
            }:
                builds.append(relative)
            if name in {"__main__.py", "main.py", "manage.py", "index.js", "main.go"}:
                entries.add(relative)
            inspect_source = suffix in {".java", ".go", ".py"}
            read_config = is_config and name not in DEPENDENCIES
            if ecosystem is None and not inspect_source and not read_config:
                continue
            text, problem = reader.read(relative)
            if text is None:
                gaps.append(ScanGap(path=relative, reason=problem or "file_unreadable"))
            if ecosystem:
                directory = path.parent.as_posix()
                identity = (ecosystem, directory)
                module_name = None
                if text is not None:
                    try:
                        module_name, refs, children, entry_paths = manifest_data(
                            name, text
                        )
                        if refs or children:
                            references[identity] = (refs, children)
                        declared_entries.extend(
                            (directory, value) for value in entry_paths
                        )
                    except (ValueError, ElementTree.ParseError, RecursionError):
                        gaps.append(ScanGap(path=relative, reason="invalid_manifest"))
                if identity not in projects or name in {
                    "pom.xml",
                    "pyproject.toml",
                    "go.mod",
                }:
                    if module_name and not re.fullmatch(
                        r"[A-Za-z0-9@._:/-]{1,200}", module_name
                    ):
                        module_name = None
                    projects[identity] = ModuleProfile(
                        path=directory,
                        ecosystem=ecosystem,
                        manifest=relative,
                        name=module_name,
                    )
            if text is None:
                continue
            if (
                (suffix == ".java" and re.search(r"\bstatic\s+void\s+main\s*\(", text))
                or (suffix == ".go" and re.search(r"(?m)^func\s+main\s*\(", text))
                or (
                    suffix == ".py"
                    and re.search(r'__name__\s*==\s*["\']__main__', text)
                )
            ):
                entries.add(relative)
            if read_config:
                for number, line in enumerate(text.splitlines(), 1):
                    match = SERVICE_KEY.match(line)
                    if match and SERVICE_HINT.search(match.group(1)):
                        services.append(
                            ServiceCandidate(
                                path=relative, line=number, key=match.group(1)
                            )
                        )
        for directory, value in declared_entries:
            candidate = within_module(directory, value)
            if candidate and candidate in files:
                entries.add(candidate)

        by_name = {
            package_key(module.ecosystem, module.name): key
            for key, module in projects.items()
            if module.name
        }
        edges: set[tuple[str, str, str, str]] = set()
        for (ecosystem, directory), (refs, children) in references.items():
            for ref in refs:
                target = by_name.get(package_key(ecosystem, ref))
                if target and target[1] != directory:
                    edges.add((directory, target[1], ecosystem, "dependency"))
            for child in children:
                child_path = within_module(directory, child)
                if (
                    child_path
                    and child_path != directory
                    and (ecosystem, child_path) in projects
                ):
                    edges.add((directory, child_path, ecosystem, "contains"))
        branch, commit, dirty, counts, git_gap = reader.git()
        if git_gap:
            gaps.append(ScanGap(path=".git", reason=git_gap))
        modules = [projects[key] for key in sorted(projects)]
        return RepositoryProfile(
            file_count=len(files),
            file_types=dict(sorted(types.items())),
            languages=dict(sorted(languages.items())),
            build_systems=sorted({module.ecosystem for module in modules}),
            modules=modules,
            multi_module=len(modules) > 1,
            module_dependencies=[
                ModuleEdge(
                    source=source, target=target, ecosystem=ecosystem, relation=relation
                )
                for source, target, ecosystem, relation in sorted(edges)
            ],
            build_files=builds,
            test_files=tests,
            config_files=configs,
            dependency_files=dependencies,
            entrypoints=sorted(entries),
            service_candidates=services,
            command_candidates=[
                CommandCandidate(directory=module.path, purpose=purpose, argv=argv)
                for module in modules
                for purpose, argv in zip(
                    ("build", "test"), COMMANDS[module.ecosystem], strict=True
                )
            ],
            git=GitProfile(
                branch=branch, commit=commit, dirty=dirty, status_counts=counts
            ),
            scan_complete=not gaps,
            gaps=gaps,
        )
