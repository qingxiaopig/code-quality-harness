"""Compare literal Python environment reads with checked-in example templates."""

import ast
import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from code_quality_harness.adapters.audit_builtin import Checkpoint, parse_python
from code_quality_harness.domain.audit import AuditInput, Finding, StaticCheckOptions

ASSIGNMENT = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)")
TRUE = {"1", "true", "yes", "on"}
FALSE = {"0", "false", "no", "off"}


def env_reads(
    tree: ast.Module, check: Checkpoint
) -> Iterator[tuple[str, int, ast.expr | None]]:
    calls = {"os.getenv"}
    aliases = {"os"}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            aliases.update(
                n.asname or n.name for n in statement.names if n.name == "os"
            )
        if (
            isinstance(statement, ast.ImportFrom)
            and statement.module == "os"
            and not statement.level
        ):
            calls.update(
                n.asname or n.name for n in statement.names if n.name == "getenv"
            )
    calls.update(
        part + suffix for part in aliases for suffix in (".getenv", ".environ.get")
    )
    fields: dict[str, list[ast.Constant]] = {}
    for node in ast.walk(tree):
        check()
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Constant)
        ):
            fields.setdefault(node.target.id, []).append(node.value)
    for node in ast.walk(tree):
        check()
        if not isinstance(node, ast.Call) or not node.args:
            continue
        key = node.args[0]
        if (
            ast.unparse(node.func) not in calls
            or not isinstance(key, ast.Constant)
            or not isinstance(key.value, str)
        ):
            continue
        default = (
            node.args[1]
            if len(node.args) > 1
            else next(
                (item.value for item in node.keywords if item.arg == "default"), None
            )
        )
        if (
            isinstance(default, ast.Attribute)
            and isinstance(default.value, ast.Name)
            and default.value.id == "self"
        ):
            values = fields.get(default.attr, [])
            default = values[0] if len(values) == 1 else None
        yield key.value, node.lineno, default


def compatible(value: str, default: ast.expr) -> bool:
    if not isinstance(default, ast.Constant) or default.value is None or "$" in value:
        return True
    expected = default.value
    if isinstance(expected, bool):
        return value.casefold() in (TRUE if expected else FALSE)
    if isinstance(expected, (int, float)):
        try:
            return (
                int(value) if isinstance(expected, int) else float(value)
            ) == expected
        except ValueError:
            return False
    return not isinstance(expected, str) or value == expected


class ConfigurationConsistencyChecker:
    def scan(
        self, data: AuditInput, options: StaticCheckOptions, check: Checkpoint
    ) -> Iterator[Finding]:
        templates = {
            path: text
            for path, text in data.texts.items()
            if PurePosixPath(path).name
            in {".env.example", ".env.sample", ".env.template"}
        }
        if not templates:
            return
        trees, _ = parse_python(data, check)
        projects = {
            PurePosixPath(path).parent
            for path in data.paths
            if PurePosixPath(path).name in {"pyproject.toml", "requirements.txt"}
        }

        def project(path: str) -> PurePosixPath:
            return next(
                (p for p in PurePosixPath(path).parents if p in projects),
                PurePosixPath(),
            )

        canonical = {
            alias: key
            for key, aliases in options.configuration_aliases.items()
            for alias in aliases
        }
        reads: dict[
            PurePosixPath, dict[str, list[tuple[str, int, ast.expr | None]]]
        ] = {}
        for path, tree in trees.items():
            entries = reads.setdefault(project(path), {})
            for key, line, default in env_reads(tree, check):
                entries.setdefault(canonical.get(key, key), []).append(
                    (path, line, default)
                )
        for path, text in templates.items():
            values: dict[str, tuple[str, int]] = {}
            for number, line_text in enumerate(text.splitlines(), 1):
                check()
                if match := ASSIGNMENT.fullmatch(line_text):
                    key, value = match.groups()
                    value = value.strip()
                    if value.startswith(("'", '"')):
                        end = value.rfind(value[0])
                        if end <= 0:
                            continue
                        value = value[1:end]
                    else:
                        value = re.split(r"\s+#", value, maxsplit=1)[0]
                    if key in values:
                        yield Finding(
                            scanner="configuration",
                            rule_id="CFG-003",
                            path=path,
                            line=number,
                            related_path=path,
                            related_line=values[key][1],
                            summary="Example template declares the same key more than once",
                        )
                    values[key] = (value, number)
            available = set(values)
            for key, references in reads.get(project(path), {}).items():
                check()
                names = (key, *options.configuration_aliases.get(key, ()))
                condition = options.environment_conditions.get(key)
                if condition:
                    condition_keys = (
                        condition,
                        *options.configuration_aliases.get(condition, ()),
                    )
                    flag = next(
                        (
                            values[n][0].casefold()
                            for n in condition_keys
                            if n in values
                        ),
                        None,
                    )
                    if flag in FALSE:
                        continue
                present = next((n for n in names if n in available), None)
                source, line, default = references[0]
                if present is None:
                    if key not in options.optional_environment:
                        yield Finding(
                            scanner="configuration",
                            rule_id="CFG-002",
                            path=source,
                            line=line,
                            related_path=path,
                            summary="Environment key is absent from example template",
                        )
                    continue
                defaults = {
                    ast.dump(node) if node is not None else None
                    for _, _, node in references
                }
                if (
                    len(defaults) == 1
                    and default is not None
                    and not compatible(values[present][0], default)
                ):
                    yield Finding(
                        scanner="configuration",
                        rule_id="CFG-003",
                        path=path,
                        line=values[present][1],
                        related_path=source,
                        related_line=line,
                        summary="Example environment value differs from a literal code default",
                    )
