"""Check static Python imports against local declarations without importing the target."""

import ast
import sys
import tomllib
from collections.abc import Iterator
from pathlib import PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from code_quality_harness.adapters.audit_builtin import Checkpoint, parse_python
from code_quality_harness.domain.audit import AuditInput, Finding, StaticCheckOptions

IMPORT_NAMES = {
    "yaml": "pyyaml",
    "pil": "pillow",
    "dotenv": "python-dotenv",
    "kafka": "kafka-python",
    "bs4": "beautifulsoup4",
    "cv2": "opencv-python",
}


def declarations(
    data: AuditInput, check: Checkpoint
) -> dict[PurePosixPath, tuple[set[str], set[str]]]:
    groups: dict[PurePosixPath, tuple[set[str], set[str]]] = {}
    for path, text in data.texts.items():
        check()
        file = PurePosixPath(path)
        if file.name == "pyproject.toml":
            try:
                project = tomllib.loads(text).get("project", {})
                if not isinstance(project, dict):
                    continue
                base = project.get("dependencies", [])
                extras = project.get("optional-dependencies", {})
                if not isinstance(extras, dict) or not isinstance(base, list):
                    continue
                additional = [
                    value
                    for group in extras.values()
                    if isinstance(group, list)
                    for value in group
                ]
                if "dependencies" not in project and not extras:
                    continue
            except tomllib.TOMLDecodeError:
                continue
        elif file.name == "requirements.txt" or (
            file.name.startswith("requirements-") and file.suffix == ".txt"
        ):
            lines = [s.split(" #", 1)[0].strip() for s in text.splitlines()]
            # Includes and unsupported installer options leave this resolution incomplete.
            if any(
                s.startswith(
                    ("-r", "--requirement", "-c", "--constraint", "-e", "--editable")
                )
                for s in lines
            ):
                continue
            entries = [s for s in lines if s and not s.startswith(("#", "-"))]
            base, additional = (
                (entries, []) if file.name == "requirements.txt" else ([], entries)
            )
        else:
            continue
        try:
            base_names = {
                canonicalize_name(Requirement(x).name)
                for x in base
                if isinstance(x, str)
            }
            optional_names = {
                canonicalize_name(Requirement(x).name)
                for x in additional
                if isinstance(x, str)
            }
        except InvalidRequirement:
            continue
        required, optional = groups.setdefault(file.parent, (set(), set()))
        required.update(base_names)
        optional.update(optional_names)
    return groups


def roots_for_import(node: ast.Import | ast.ImportFrom) -> Iterator[str]:
    if isinstance(node, ast.Import):
        yield from (x.name.split(".")[0] for x in node.names)
    elif node.module and not node.level:
        yield node.module.split(".")[0]


def handles_import_error(node: ast.Try) -> bool:
    for handler in node.handlers:
        kinds = (
            handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        )
        if any(
            isinstance(x, ast.Name) and x.id in {"ImportError", "ModuleNotFoundError"}
            for x in kinds
        ):
            return True
    return False


def imports(tree: ast.Module, check: Checkpoint) -> Iterator[tuple[str, int, bool]]:
    pending: list[tuple[ast.AST, bool]] = [(tree, False)]
    while pending:
        check()
        node, optional = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            yield from (
                (name, node.lineno, optional) for name in roots_for_import(node)
            )
        if isinstance(node, ast.If) and ast.unparse(node.test) in {
            "TYPE_CHECKING",
            "typing.TYPE_CHECKING",
        }:
            pending.extend((n, optional) for n in node.orelse)
        elif isinstance(node, ast.Try) and handles_import_error(node):
            pending.extend((n, True) for n in node.body)
            pending.extend(
                (n, optional) for n in (*node.handlers, *node.orelse, *node.finalbody)
            )
        else:
            guarded = optional or isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            )
            pending.extend((n, guarded) for n in ast.iter_child_nodes(node))


class DependencyCompletenessChecker:
    def scan(
        self, data: AuditInput, options: StaticCheckOptions, check: Checkpoint
    ) -> Iterator[Finding]:
        manifests = declarations(data, check)
        if not manifests:
            return
        trees, _ = parse_python(data, check)
        aliases = {**IMPORT_NAMES, **options.python_dependency_aliases}
        paths = [PurePosixPath(p) for p in trees]
        local: dict[PurePosixPath, set[str]] = {}
        for directory in manifests:
            modules = local[directory] = set()
            for path in paths:
                check()
                if path.is_relative_to(directory):
                    parts = path.relative_to(directory).with_suffix("").parts
                    modules.add(parts[0])
                    if len(parts) > 1 and parts[0] == "src":
                        modules.add(parts[1])
        for source, tree in trees.items():
            file = PurePosixPath(source)
            root = next(
                (directory for directory in file.parents if directory in manifests),
                None,
            )
            if root is None:
                continue
            required, optional = manifests[root]
            for name, line, guarded in imports(tree, check):
                if (
                    name in sys.stdlib_module_names
                    or name in local[root]
                    or name in options.externally_managed_imports
                ):
                    continue
                distribution = canonicalize_name(aliases.get(name.casefold(), name))
                if distribution in required or distribution in optional and guarded:
                    continue
                yield Finding(
                    scanner="dependency",
                    rule_id="DEP-001",
                    path=source,
                    line=line,
                    summary="Top-level import only declared as an optional dependency"
                    if distribution in optional
                    else "Import has no matching static dependency declaration",
                )
