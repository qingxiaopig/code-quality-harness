import ast
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Iterator
from graphlib import CycleError, TopologicalSorter
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from xml.etree import ElementTree

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field

from code_quality_harness.domain.audit import AuditInput, Finding

Checkpoint = Callable[[], None]

SECRET = re.compile(
    r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:AKIA[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,})\b"
)
ASSIGNMENT = re.compile(
    r"""^\s*(?:(?:export|def|final|const|let|var|String|int)\s+)*["']?"""
    r"""([A-Za-z_][\w.-]{1,80})["']?\s*[:=]\s*(.*?)\s*$"""
)
HTTP = re.compile(r"https?://[^\s\"'<>]+", re.I)
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{0,4})(?![\w:.])",
    re.I,
)
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
FIXED_PATH = re.compile(
    r"""["'](?:(?:[A-Za-z]:[\\/])|/(?:home|Users|opt|srv|var|etc|tmp)/)"""
)
REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)")
PRIVATE_ENV_KEYS = re.compile(r"password|passwd|secret|token|api[_-]?key", re.I)
LOG = re.compile(r"\b(?:print|logger\.\w+|logging\.\w+|console\.\w+)\s*\(", re.I)
SENSITIVE_LOG = re.compile(
    r"password|passwd|token|secret|authorization|api[_-]?key", re.I
)


class Advisory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    package: str = Field(min_length=1)
    affected: str = Field(min_length=1)


def emit(
    scanner: str, code: str, message: str, path: str, line: int | None = None
) -> Finding:
    return Finding(scanner=scanner, rule_id=code, summary=message, path=path, line=line)


def literal(raw: str) -> str | None:
    raw = raw.strip().rstrip(",;").strip()
    if raw.startswith(("'", '"')):
        delimiter = raw[0]
        raw = raw[1:].split(delimiter, 1)[0]
    elif not re.fullmatch(r"[A-Za-z0-9_@./:\-]+", raw):
        return None
    if not raw or raw.startswith(("${", "{{")):
        return None
    return raw


def has_fixed_ip(line: str) -> bool:
    for pattern in (IP, IPV6):
        for match in pattern.finditer(line):
            try:
                address = ipaddress.ip_address(match.group())
            except ValueError:
                continue
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            if not (
                address.is_loopback
                or address.is_unspecified
                or any(address in network for network in DOCUMENTATION_NETWORKS)
            ):
                return True
    return False


def line_scan(
    scanner: str, data: AuditInput, checkpoint: Checkpoint
) -> Iterator[Finding]:
    for path, text in data.texts.items():
        filename = PurePosixPath(path).name.lower()
        configuration = filename.startswith(".env") or PurePosixPath(
            path
        ).suffix.lower() in {
            ".yaml",
            ".yml",
            ".ini",
            ".properties",
            ".cfg",
            ".toml",
            ".json",
        }
        for number, line in enumerate(text.splitlines(), 1):
            checkpoint()
            match = ASSIGNMENT.match(line)
            key, value = (
                (match.group(1).lower(), literal(match.group(2)))
                if match
                else ("", None)
            )
            if scanner == "secret":
                if SECRET.search(line) or (
                    value
                    and PRIVATE_ENV_KEYS.search(key)
                    and len(value) >= 4
                    and (
                        match is not None
                        and match.group(2).startswith(("'", '"'))
                        or configuration
                    )
                ):
                    yield emit(
                        scanner, "SECRET-CANDIDATE", "Potential secret", path, number
                    )
                continue
            if scanner == "configuration":
                if LOG.search(line) and SENSITIVE_LOG.search(line):
                    yield emit(
                        scanner,
                        "SENSITIVE-LOG",
                        "Potential sensitive logging",
                        path,
                        number,
                    )
                if (
                    value
                    and (
                        key.endswith("url")
                        or "endpoint" in key
                        or key in {"target", "proxy_target"}
                    )
                    and HTTP.match(value)
                ):
                    yield emit(
                        scanner,
                        "FIXED-ENDPOINT",
                        "Fixed service endpoint",
                        path,
                        number,
                    )
                if (
                    value
                    and (key == "debug" or key.endswith(".debug"))
                    and value.lower() == "true"
                ):
                    yield emit(
                        scanner,
                        "DEBUG-ENABLED",
                        "Debug configuration enabled",
                        path,
                        number,
                    )
                continue
            if has_fixed_ip(line):
                yield emit(scanner, "FIXED-IP", "Fixed IP address", path, number)
            if FIXED_PATH.search(line):
                yield emit(scanner, "FIXED-PATH", "Fixed system path", path, number)
            if value and key.endswith("port") and value.isdecimal() and len(value) <= 5:
                if 0 < int(value) <= 65535:
                    yield emit(
                        scanner, "FIXED-PORT", "Fixed network port", path, number
                    )
            if value and re.search(
                r"(?:user(?:name)?|pass(?:word|wd)?|model(?:_id|_name)?)$", key
            ):
                if not value.isdecimal() and (
                    (match and match.group(2).startswith(("'", '"'))) or configuration
                ):
                    yield emit(
                        scanner,
                        "FIXED-IDENTITY",
                        "Fixed credential or model setting",
                        path,
                        number,
                    )


def licenses(data: AuditInput, checkpoint: Checkpoint) -> Iterator[Finding]:
    roots = {name.casefold() for name in data.paths if "/" not in name}
    if not any(name.startswith(("license", "copying")) for name in roots):
        yield emit(
            "license", "LICENSE-MISSING", "Root license declaration missing", "."
        )
    for path, text in data.texts.items():
        checkpoint()
        name = PurePosixPath(path).name.lower()
        if name.startswith(("license", "copying")) and not re.search(
            r"apache license|mit license|permission is hereby granted|redistribution and use|"
            r"gnu (?:lesser |affero )?general public license|mozilla public license|"
            r"creative commons|isc license|spdx-license-identifier",
            text,
            re.I,
        ):
            yield emit(
                "license",
                "LICENSE-REVIEW",
                "License text requires classification",
                path,
            )
        if name in {"package.json", "pyproject.toml", "pom.xml"} and not re.search(
            r'(?im)(?:"license"\s*:|^\s*license\s*=|<licenses\b)', text
        ):
            yield emit(
                "license",
                "MANIFEST-LICENSE-REVIEW",
                "Manifest license evidence needs review",
                path,
            )
        if name == "package-lock.json":
            try:
                lock = json.loads(text)
            except (ValueError, RecursionError):
                yield emit(
                    "license",
                    "LOCKFILE-UNPARSED",
                    "Dependency license metadata could not be parsed",
                    path,
                )
                continue
            packages = lock.get("packages") if isinstance(lock, dict) else None
            if not isinstance(packages, dict):
                yield emit(
                    "license",
                    "LOCKFILE-LICENSE-REVIEW",
                    "Dependency license metadata is unavailable",
                    path,
                )
                continue
            for package_path, metadata in packages.items():
                checkpoint()
                if (
                    not package_path
                    or not isinstance(metadata, dict)
                    or metadata.get("link")
                ):
                    continue
                expression = metadata.get("license")
                if not isinstance(expression, str) or not expression.strip():
                    yield emit(
                        "license",
                        "DEPENDENCY-LICENSE-MISSING",
                        "A locked dependency lacks license metadata",
                        path,
                    )


def dependencies(
    data: AuditInput, checkpoint: Checkpoint, advisories: list[Advisory]
) -> Iterator[Finding]:
    affected: dict[str, list[SpecifierSet]] = {}
    for item in advisories:
        try:
            affected.setdefault(canonicalize_name(item.package), []).append(
                SpecifierSet(item.affected)
            )
        except InvalidSpecifier as error:
            raise ValueError("Invalid advisory specification") from error
    for path, text in data.texts.items():
        name = PurePosixPath(path).name.lower()
        if not (
            name.startswith("requirements")
            or name
            in {
                "pom.xml",
                "pyproject.toml",
                "package.json",
                ".npmrc",
                "pip.conf",
                "pip.ini",
                "settings.xml",
                "uv.lock",
                "poetry.lock",
                "package-lock.json",
            }
        ):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            checkpoint()
            for url in HTTP.findall(line):
                try:
                    parsed = urlsplit(url.rstrip(".,;)"))
                    host = parsed.hostname
                except ValueError:
                    continue
                if host and (
                    parsed.username
                    or host.endswith((".internal", ".local", ".corp"))
                    or "." not in host
                    or is_private_ip(host)
                ):
                    yield emit(
                        "dependency",
                        "PRIVATE-SOURCE",
                        "Potential private dependency source",
                        path,
                        number,
                    )
                    break
            pinned = (
                REQUIREMENT.match(line) if name.startswith("requirements") else None
            )
            if pinned:
                try:
                    version = Version(pinned.group(2))
                except InvalidVersion:
                    continue
                if any(
                    version in spec
                    for spec in affected.get(canonicalize_name(pinned.group(1)), [])
                ):
                    yield emit(
                        "dependency",
                        "ADVISORY-MATCH",
                        "Pinned dependency matches a local advisory",
                        path,
                        number,
                    )


def is_private_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def parse_python(
    data: AuditInput, checkpoint: Checkpoint
) -> tuple[dict[str, ast.Module], bool]:
    trees: dict[str, ast.Module] = {}
    failed = False
    for path, text in data.texts.items():
        checkpoint()
        if path.endswith(".py"):
            try:
                trees[path] = ast.parse(text)
            except (SyntaxError, RecursionError, ValueError):
                failed = True
    return trees, failed


def quality(
    data: AuditInput, trees: dict[str, ast.Module], checkpoint: Checkpoint
) -> Iterator[Finding]:
    for path in trees:
        checkpoint()
        if data.texts[path].count("\n") >= 500:
            yield emit("quality", "LONG-FILE", "Python source exceeds 500 lines", path)
    clones: dict[str, list[tuple[str, int]]] = {}
    for path, tree in trees.items():
        for node in ast.walk(tree):
            checkpoint()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (node.end_lineno or node.lineno) - node.lineno + 1 > 80:
                    yield emit(
                        "quality",
                        "LONG-FUNCTION",
                        "Function exceeds 80 lines",
                        path,
                        node.lineno,
                    )
                complexity = 1 + sum(
                    isinstance(
                        item,
                        (
                            ast.If,
                            ast.For,
                            ast.AsyncFor,
                            ast.While,
                            ast.ExceptHandler,
                            ast.IfExp,
                            ast.Match,
                            ast.comprehension,
                        ),
                    )
                    for item in ast.walk(node)
                )
                if complexity > 10:
                    yield emit(
                        "quality",
                        "COMPLEX-FUNCTION",
                        "Function exceeds complexity threshold",
                        path,
                        node.lineno,
                    )
                if len(node.body) >= 5:
                    body = ast.dump(ast.Module(body=node.body, type_ignores=[]))
                    key = hashlib.sha256(body.encode()).hexdigest()
                    clones.setdefault(key, []).append((path, node.lineno))
            if isinstance(node, ast.ExceptHandler) and all(
                isinstance(item, ast.Pass)
                or isinstance(item, ast.Expr)
                and isinstance(item.value, ast.Constant)
                for item in node.body
            ):
                yield emit(
                    "quality",
                    "EMPTY-EXCEPT",
                    "Exception handler has no effective action",
                    path,
                    node.lineno,
                )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id
                in {
                    "eval",
                    "exec",
                    "compile",
                }
            ):
                yield emit(
                    "quality",
                    "DYNAMIC-EXECUTION",
                    "Dynamic execution call requires review",
                    path,
                    node.lineno,
                )
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and (
                    (node.func.value.id, node.func.attr)
                    in {("os", "system"), ("pickle", "loads"), ("pickle", "load")}
                    or node.func.value.id == "subprocess"
                    and any(
                        key.arg == "shell"
                        and isinstance(key.value, ast.Constant)
                        and key.value.value is True
                        for key in node.keywords
                    )
                ):
                    yield emit(
                        "quality",
                        "UNSAFE-CALL",
                        "Potentially unsafe function call",
                        path,
                        node.lineno,
                    )
    for occurrences in clones.values():
        checkpoint()
        if len(occurrences) > 1:
            for path, line in occurrences:
                yield emit(
                    "quality", "DUPLICATE-BODY", "Repeated function body", path, line
                )


def _first_import_line(tree: ast.Module) -> int | None:
    """Line anchor for cycle findings: every cyclic module contains an import."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return node.lineno
    return None


def architecture(
    trees: dict[str, ast.Module], checkpoint: Checkpoint
) -> Iterator[Finding]:
    modules: dict[str, tuple[str, ast.Module]] = {}
    for path, tree in trees.items():
        parts = PurePosixPath(path.removeprefix("src/")).with_suffix("").parts
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        if name:
            modules[name] = (path, tree)
    graph: dict[str, set[str]] = {}
    for name, (path, tree) in modules.items():
        refs: set[str] = set()
        package = name if path.endswith("/__init__.py") else name.rpartition(".")[0]
        for node in ast.walk(tree):
            checkpoint()
            if isinstance(node, ast.Import):
                refs.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                prefix = node.module or ""
                if node.level:
                    package_parts = package.split(".")
                    if node.level > len(package_parts):
                        continue
                    prefix = ".".join(
                        filter(
                            None,
                            (
                                *package_parts[: len(package_parts) - node.level + 1],
                                prefix,
                            ),
                        )
                    )
                refs.add(prefix)
                refs.update(
                    f"{prefix}.{alias.name}" if prefix else alias.name
                    for alias in node.names
                )
        graph[name] = refs.intersection(modules) - {name}
    for name in cyclic_modules(graph, checkpoint):
        yield emit(
            "architecture",
            "IMPORT-CYCLE",
            "Local Python import cycle",
            modules[name][0],
            _first_import_line(modules[name][1]),
        )


def cyclic_modules(graph: dict[str, set[str]], checkpoint: Checkpoint) -> Iterator[str]:
    remaining = dict(graph)
    while remaining:
        checkpoint()
        try:
            list(TopologicalSorter(remaining).static_order())
            break
        except CycleError as error:
            cycle = set(error.args[1])
            yield from sorted(cycle)
            remaining = {
                name: refs - cycle
                for name, refs in remaining.items()
                if name not in cycle
            }


def maven_architecture(data: AuditInput, checkpoint: Checkpoint) -> Iterator[Finding]:
    paths: dict[str, str] = {}
    graph: dict[str, set[str]] = {}
    for path, text in data.texts.items():
        if PurePosixPath(path).name.lower() != "pom.xml":
            continue
        checkpoint()
        try:
            if "<!DOCTYPE" in text.upper():
                raise ValueError
            root = ElementTree.fromstring(text)
        except (ElementTree.ParseError, ValueError):
            yield emit(
                "architecture", "POM-UNPARSED", "Maven model could not be parsed", path
            )
            continue
        artifact = root.findtext("{*}artifactId")
        group = root.findtext("{*}groupId") or root.findtext("{*}parent/{*}groupId")
        if not artifact or not group:
            continue
        coordinate = f"{group}:{artifact}"
        if coordinate in paths:
            yield emit(
                "architecture",
                "DUPLICATE-COORDINATES",
                "Repeated local Maven coordinates",
                path,
            )
            continue
        paths[coordinate] = path
        graph[coordinate] = {
            f"{dependency.findtext('{*}groupId')}:{dependency.findtext('{*}artifactId')}"
            for dependency in root.findall("{*}dependencies/{*}dependency")
        }
    for name in cyclic_modules(
        {key: refs.intersection(paths) for key, refs in graph.items()}, checkpoint
    ):
        yield emit(
            "architecture",
            "MAVEN-DEPENDENCY-CYCLE",
            "Local Maven dependency cycle",
            paths[name],
        )


def documentation(data: AuditInput, checkpoint: Checkpoint) -> Iterator[Finding]:
    checkpoint()
    names = {name.casefold() for name in data.paths if "/" not in name}
    for prefix, code in (
        ("readme", "README-MISSING"),
        ("contributing", "CONTRIBUTING-MISSING"),
    ):
        if not any(name == prefix or name.startswith(prefix + ".") for name in names):
            yield emit("documentation", code, "Root project documentation missing", ".")
