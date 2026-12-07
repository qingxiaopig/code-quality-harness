import ast
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from code_quality_harness.domain.audit import AuditInput, Finding
from code_quality_harness.domain.semantic import (
    SemanticCandidate,
    SemanticEvidence,
    SemanticRule,
    SourceLocation,
)

Function = ast.FunctionDef | ast.AsyncFunctionDef
CHECKPOINT = Callable[[], None]
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SELECTORS: dict[SemanticRule, frozenset[str]] = {
    "GEN-SEM-001": frozenset(
        {"customer", "customer_id", "tenant", "tenant_id", "client_id"}
    ),
    "GEN-SEM-002": frozenset(
        {"lab", "lab_id", "laboratory", "project", "project_id", "project_code"}
    ),
    "CFG-SEM-001": frozenset(
        {"environment", "env", "deployment", "deployment_env", "stage", "app_env"}
    ),
}
CONFIG_SUFFIXES = {".yaml", ".yml", ".ini", ".cfg", ".toml", ".properties", ".json"}
CONFIG_KEY = re.compile(
    r"""^\s*(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_-]*)["']?\s*[:=]"""
)
EFFECTS = {
    "network": (
        "requests.get",
        "requests.post",
        "httpx.get",
        "httpx.post",
        "urllib.request.urlopen",
        "fastapi.FastAPI",
        "flask.Flask",
        "socket.socket",
        "uvicorn.run",
    ),
    "storage": (
        "sqlite3.connect",
        "psycopg.connect",
        "psycopg2.connect",
        "redis.Redis",
    ),
    "process": (
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.check_call",
        "os.system",
    ),
}
ENTRY_EFFECTS = {"fastapi.FastAPI", "flask.Flask", "uvicorn.run"}
SESSION_EFFECTS = {"redis.Redis", "sqlite3.connect"}
LOOP_NODES = (ast.For, ast.AsyncFor, ast.While)
QUERY_EFFECTS = frozenset((*EFFECTS["storage"], *EFFECTS["network"]))
FILESYSTEM_CHECKS = frozenset(
    {
        "os.path.exists",
        "os.path.isfile",
        "os.path.isdir",
        "os.path.lexists",
        "pathlib.Path.exists",
        "pathlib.Path.is_file",
        "pathlib.Path.is_dir",
    }
)
FILESYSTEM_EFFECTS = frozenset(
    {
        "open",
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.rmdir",
        "os.makedirs",
        "shutil.rmtree",
        "pathlib.Path.open",
        "pathlib.Path.unlink",
        "pathlib.Path.rename",
    }
)
INJECTION_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.check_call",
        "subprocess.check_output",
        "os.system",
    }
)
DIVISION_OPS = (ast.Div, ast.FloorDiv, ast.Mod)


@dataclass(frozen=True)
class FunctionFacts:
    module: str
    path: str
    node: Function
    imports: dict[str, str]

    def at(self, line: int) -> SourceLocation:
        return SourceLocation(path=self.path, line=line)


@dataclass(frozen=True)
class Selector:
    key: str
    reference_line: int | None = None


def in_scope(nodes: list[ast.stmt]) -> Iterator[ast.AST]:
    stack: list[ast.AST] = list(reversed(nodes))
    while stack:
        node = stack.pop()
        if isinstance(node, (*FUNCTIONS, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def qualified(node: ast.AST, imports: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return imports.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = qualified(node.value, imports)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


def imported_name(node: ast.AST, imports: dict[str, str]) -> str:
    base = node
    while isinstance(base, ast.Attribute):
        base = base.value
    if isinstance(base, ast.Name) and base.id in imports:
        return qualified(node, imports)
    return ""


def selector(
    expression: ast.AST, imports: dict[str, str], bindings: dict[str, Selector]
) -> Selector | None:
    if isinstance(expression, ast.Name):
        return bindings.get(expression.id) or Selector(expression.id)
    if (
        isinstance(expression, ast.Call)
        and expression.args
        and imported_name(expression.func, imports)
        in {
            "os.getenv",
            "os.environ.get",
        }
    ):
        key = expression.args[0]
    elif (
        isinstance(expression, ast.Subscript)
        and imported_name(expression.value, imports) == "os.environ"
    ):
        key = expression.slice
    else:
        return None
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        return Selector(key.value, expression.lineno)
    return None


def module_name(path: str) -> str:
    parts = PurePosixPath(path.removeprefix("src/")).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def import_names(tree: ast.Module, module: str, path: str) -> dict[str, str]:
    imports: dict[str, str] = {}
    package = (
        module
        if PurePosixPath(path).name == "__init__.py"
        else module.rpartition(".")[0]
    )
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                imports[name] = alias.name if alias.asname else name
        elif isinstance(node, ast.ImportFrom):
            prefix = node.module or ""
            if node.level:
                parents = package.split(".") if package else []
                if node.level > len(parents):
                    continue
                prefix = ".".join(
                    filter(None, (*parents[: len(parents) - node.level + 1], prefix))
                )
            for alias in node.names:
                if alias.name != "*":
                    imports[alias.asname or alias.name] = (
                        f"{prefix}.{alias.name}".lstrip(".")
                    )
    return imports


def config_index(
    data: AuditInput, checkpoint: CHECKPOINT
) -> dict[str, list[SourceLocation]]:
    index: dict[str, list[SourceLocation]] = defaultdict(list)
    for path, text in data.texts.items():
        file = PurePosixPath(path)
        if (
            file.suffix.lower() not in CONFIG_SUFFIXES
            and not file.name.lower().startswith(".env")
        ):
            continue
        for line, contents in enumerate(text.splitlines(), 1):
            checkpoint()
            if match := CONFIG_KEY.match(contents):
                index[match.group(1).casefold()].append(
                    SourceLocation(path=path, line=line)
                )
    return index


def links(
    facts: FunctionFacts,
    index: dict[str, FunctionFacts],
    ops: list[ast.AST],
    checkpoint: CHECKPOINT,
) -> list[tuple[ast.Call, FunctionFacts]]:
    result = []
    for node in ops:
        checkpoint()
        if not isinstance(node, ast.Call):
            continue
        name = qualified(node.func, facts.imports)
        if isinstance(node.func, ast.Name) and node.func.id not in facts.imports:
            name = f"{facts.module}.{name}"
        target = index.get(name)
        if target is not None and target != facts:
            result.append((node, target))
    return result


def call_evidence(
    facts: FunctionFacts, call: ast.Call, target: FunctionFacts
) -> SemanticEvidence:
    return SemanticEvidence(
        kind="CALL",
        location=facts.at(call.lineno),
        related_location=target.at(target.node.lineno),
        detail="Statically resolved local call",
    )


def record(
    facts: FunctionFacts,
    rule_id: SemanticRule,
    line: int,
    message: str,
    supporting: list[SemanticEvidence],
    *,
    terminating: bool = False,
) -> SemanticCandidate:
    where = facts.at(line)
    return SemanticCandidate(
        rule_id=rule_id,
        location=where,
        evidence=(
            SemanticEvidence(kind="STRUCTURE", location=where, detail=message),
            *supporting,
        ),
        terminating_environment_guard=terminating,
    )


def branch_candidates(
    facts: FunctionFacts,
    configs: dict[str, list[SourceLocation]],
    local_calls: list[SemanticEvidence],
    checkpoint: CHECKPOINT,
) -> Iterator[SemanticCandidate]:
    bindings: dict[str, Selector] = {}
    for position, statement in enumerate(facts.node.body):
        checkpoint()
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    value = selector(statement.value, facts.imports, bindings)
                    if value and value.reference_line:
                        bindings[target.id] = value
                    else:
                        bindings.pop(target.id, None)
        if not isinstance(statement, ast.If) or not isinstance(
            test := statement.test, ast.Compare
        ):
            continue
        if len(test.ops) != 1 or not isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
            continue
        left, right = test.left, test.comparators[0]
        if isinstance(left, ast.Constant):
            left, right = right, left
        if (
            not isinstance(right, ast.Constant)
            or not isinstance(right.value, str)
            or not right.value
        ):
            continue
        selected = selector(left, facts.imports, bindings)
        if selected is None:
            continue
        rule = next(
            (
                rule
                for rule, keys in SELECTORS.items()
                if selected.key.casefold() in keys
            ),
            None,
        )
        if rule is None or rule == "CFG-SEM-001" and selected.reference_line is None:
            continue
        effect = next(
            (
                node
                for node in in_scope(statement.body)
                if isinstance(node, (ast.Call, ast.Return, ast.Raise))
            ),
            None,
        )
        if effect is None:
            continue
        if rule in {"GEN-SEM-001", "GEN-SEM-002"}:
            if isinstance(effect, ast.Return) and effect.value is None:
                continue
            if not statement.orelse and isinstance(effect, ast.Call):
                continue
        evidence = [
            SemanticEvidence(
                kind="STRUCTURE",
                location=facts.at(effect.lineno),
                detail="The fixed comparison guards an executable behavior",
            )
        ]
        if selected.reference_line:
            locations = configs.get(selected.key.casefold(), [])
            evidence.append(
                SemanticEvidence(
                    kind="CONFIG_REFERENCE",
                    location=facts.at(selected.reference_line),
                    detail="The branch selector is read from the process environment",
                    related_location=locations[0] if len(locations) == 1 else None,
                )
            )
        evidence.extend(
            item
            for item in local_calls
            if statement.lineno
            <= item.location.line
            <= (statement.end_lineno or statement.lineno)
        )
        yield record(
            facts,
            rule,
            statement.lineno,
            "Fixed comparison controls a branch",
            evidence,
            terminating=(
                rule == "CFG-SEM-001"
                and bool(statement.body)
                and isinstance(statement.body[0], ast.Raise)
                and (
                    selected.reference_line == statement.lineno
                    or position > 0
                    and selected.reference_line == facts.node.body[position - 1].lineno
                )
            ),
        )


def flow_candidates(
    facts: FunctionFacts,
    ops: list[ast.AST],
    calls: list[tuple[ast.Call, FunctionFacts]],
    checkpoint: CHECKPOINT,
) -> Iterator[SemanticCandidate]:
    effects: dict[str, SemanticEvidence] = {}
    targets: set[str] = set()
    environment: ast.Call | ast.Subscript | None = None
    for op in ops:
        checkpoint()
        if isinstance(op, (ast.Call, ast.Subscript)) and selector(
            op, facts.imports, {}
        ):
            environment = op
        if not isinstance(op, ast.Call):
            continue
        target = imported_name(op.func, facts.imports)
        targets.add(target)
        for group, names in EFFECTS.items():
            if target in names:
                effects.setdefault(
                    group,
                    SemanticEvidence(
                        kind="CALL",
                        location=facts.at(op.lineno),
                        detail=f"Direct {group} operation",
                    ),
                )
    start = facts.node.lineno
    call_sites = [call_evidence(facts, call, target) for call, target in calls]
    if (
        len({target.module for _, target in calls if target.module != facts.module})
        >= 4
    ):
        yield record(
            facts,
            "ARC-SEM-003",
            start,
            "Four or more directly called local modules",
            call_sites,
        )
    if len(effects) >= 3:
        yield record(
            facts,
            "ARC-SEM-002",
            start,
            "Multiple kinds of infrastructure in one function",
            list(effects.values()),
        )
    if targets & ENTRY_EFFECTS and targets & SESSION_EFFECTS and "storage" in effects:
        yield record(
            facts,
            "ARC-SEM-001",
            start,
            "Network entry setup and persistence occur together",
            list(effects.values()),
        )
    if len(effects) >= 2 and environment is not None:
        yield record(
            facts,
            "GEN-SEM-003",
            start,
            "Multiple infrastructure effects share an environment-dependent workflow",
            [
                *effects.values(),
                SemanticEvidence(
                    kind="CONFIG_REFERENCE",
                    location=facts.at(environment.lineno),
                    detail="Workflow reads an environment selector or setting",
                ),
            ],
        )
    body = facts.node.body
    args = facts.node.args
    if (
        len(body) == 1
        and isinstance(body[0], ast.Return)
        and isinstance(returned := body[0].value, ast.Call)
        and not facts.node.decorator_list
        and not returned.keywords
        and not (
            args.posonlyargs
            or args.vararg
            or args.kwonlyargs
            or args.kwarg
            or args.defaults
        )
        and len(returned.args) == len(args.args)
        and all(
            isinstance(expr, ast.Name) and expr.id == arg.arg
            for expr, arg in zip(returned.args, args.args, strict=True)
        )
    ):
        for call, callee in calls:
            if call is returned:
                yield record(
                    facts,
                    "ARC-SEM-004",
                    start,
                    "A wrapper forwards its parameters unchanged",
                    [call_evidence(facts, call, callee)],
                )


def _evidence(
    facts: FunctionFacts,
    line: int,
    detail: str,
    kind: Literal["STRUCTURE", "CALL", "CONFIG_REFERENCE", "DETERMINISTIC_FINDING"] = (
        "STRUCTURE"
    ),
) -> SemanticEvidence:
    return SemanticEvidence(kind=kind, location=facts.at(line), detail=detail)


def _call_name(node: ast.AST, imports: dict[str, str]) -> str:
    return imported_name(node, imports) or qualified(node, imports)


def _is_logging_call(call: ast.Call, imports: dict[str, str]) -> bool:
    name = qualified(call.func, imports)
    return "." in name and name.rsplit(".", 1)[-1].casefold() in {
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "exception",
        "critical",
    }


def _broad_handler(handler: ast.ExceptHandler, imports: dict[str, str]) -> bool:
    if handler.type is None:
        return True
    types = (
        handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    )
    names = {qualified(item, imports) for item in types}
    return bool(
        names
        & {
            "Exception",
            "BaseException",
            "builtins.Exception",
            "builtins.BaseException",
        }
    )


def except_candidates(
    facts: FunctionFacts, checkpoint: CHECKPOINT
) -> Iterator[SemanticCandidate]:
    for node in in_scope(facts.node.body):
        checkpoint()
        if not isinstance(node, (ast.Try, ast.TryStar)):
            continue
        for handler in node.handlers:
            checkpoint()
            broad = _broad_handler(handler, facts.imports)
            swallowed = not handler.body or all(
                isinstance(statement, ast.Pass)
                or (
                    isinstance(statement, ast.Expr)
                    and isinstance(statement.value, ast.Call)
                    and _is_logging_call(statement.value, facts.imports)
                )
                for statement in handler.body
            )
            if broad:
                yield record(
                    facts,
                    "ERR-SEM-002",
                    handler.lineno,
                    "An exception handler catches a broad base exception",
                    [
                        _evidence(
                            facts,
                            node.lineno,
                            "The guarded block can raise, and the base-exception handler hides unrelated failures",
                        )
                    ],
                )
            elif swallowed:
                yield record(
                    facts,
                    "ERR-SEM-001",
                    handler.lineno,
                    "An exception handler silently discards the error",
                    [
                        _evidence(
                            facts,
                            node.lineno,
                            "The guarded operation can fail without surfacing a failure",
                        )
                    ],
                )


def loop_query_candidates(
    facts: FunctionFacts, checkpoint: CHECKPOINT
) -> Iterator[SemanticCandidate]:
    for loop in (
        node for node in in_scope(facts.node.body) if isinstance(node, LOOP_NODES)
    ):
        checkpoint()
        for inner in in_scope(loop.body):
            checkpoint()
            if (
                isinstance(inner, ast.Call)
                and _call_name(inner.func, facts.imports) in QUERY_EFFECTS
            ):
                yield record(
                    facts,
                    "PERF-SEM-001",
                    loop.lineno,
                    "A loop performs a database or network call per iteration",
                    [
                        _evidence(
                            facts,
                            inner.lineno,
                            "Per-iteration external call inside a loop body",
                            "CALL",
                        )
                    ],
                )
                break


def toctou_candidates(
    facts: FunctionFacts, checkpoint: CHECKPOINT
) -> Iterator[SemanticCandidate]:
    for node in in_scope(facts.node.body):
        checkpoint()
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Call):
            continue
        if _call_name(node.test.func, facts.imports) not in FILESYSTEM_CHECKS:
            continue
        for inner in in_scope(node.body):
            checkpoint()
            if (
                isinstance(inner, ast.Call)
                and _call_name(inner.func, facts.imports) in FILESYSTEM_EFFECTS
            ):
                yield record(
                    facts,
                    "SEC-SEM-002",
                    node.lineno,
                    "A filesystem check is followed by a separate non-atomic operation",
                    [
                        _evidence(
                            facts, node.test.lineno, "Existence check", "CALL"
                        ),
                        _evidence(
                            facts,
                            inner.lineno,
                            "The operation runs after the check",
                            "CALL",
                        ),
                    ],
                )
                break


def _interpolated(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return isinstance(node.left, (ast.Constant, ast.JoinedStr)) or isinstance(
            node.right, (ast.Constant, ast.JoinedStr)
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def interpolation_sink_candidates(
    facts: FunctionFacts, checkpoint: CHECKPOINT
) -> Iterator[SemanticCandidate]:
    for node in in_scope(facts.node.body):
        checkpoint()
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func, facts.imports)
        sink = name in INJECTION_SINKS or name.rsplit(".", 1)[-1] in {
            "execute",
            "executemany",
        }
        if not sink:
            continue
        arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
        if any(_interpolated(argument) for argument in arguments):
            yield record(
                facts,
                "SEC-SEM-001",
                node.lineno,
                "A composed string reaches a command or query sink",
                [
                    _evidence(
                        facts,
                        node.lineno,
                        "Dynamic string composition is passed to an execution sink",
                        "CALL",
                    )
                ],
            )


def _zero_value(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
        and node.value == 0
    )


def _guarded_names(facts: FunctionFacts) -> set[str]:
    guarded: set[str] = set()
    for node in in_scope(facts.node.body):
        if isinstance(node, ast.Compare):
            for operand in (node.left, *node.comparators):
                if isinstance(operand, ast.Name):
                    guarded.add(operand.id)
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Name):
            guarded.add(node.test.id)
        elif (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.Not)
            and isinstance(node.operand, ast.Name)
        ):
            guarded.add(node.operand.id)
    return guarded


def division_candidates(
    facts: FunctionFacts, checkpoint: CHECKPOINT
) -> Iterator[SemanticCandidate]:
    parameters = {
        argument.arg
        for argument in (
            *facts.node.args.posonlyargs,
            *facts.node.args.args,
            *facts.node.args.kwonlyargs,
        )
    }
    guarded = _guarded_names(facts)
    for node in in_scope(facts.node.body):
        checkpoint()
        if not (isinstance(node, ast.BinOp) and isinstance(node.op, DIVISION_OPS)):
            continue
        divisor = node.right
        if _zero_value(divisor):
            yield record(
                facts,
                "BND-SEM-001",
                node.lineno,
                "A value is divided by a literal zero",
                [_evidence(facts, node.lineno, "The divisor is a constant zero")],
            )
        elif (
            isinstance(divisor, ast.Name)
            and divisor.id in parameters
            and divisor.id not in guarded
        ):
            yield record(
                facts,
                "BND-SEM-001",
                node.lineno,
                "A divisor parameter is used without a zero check",
                [
                    _evidence(
                        facts,
                        node.lineno,
                        "The divisor is a function parameter with no zero comparison",
                    )
                ],
            )


def semantic_candidates(
    data: AuditInput,
    findings: list[Finding],
    checkpoint: CHECKPOINT,
    coverage_gaps: set[str],
) -> Iterator[SemanticCandidate]:
    configs = config_index(data, checkpoint)
    catalog: dict[str, FunctionFacts] = {}
    ambiguous: set[str] = set()
    for path, text in data.texts.items():
        checkpoint()
        if not path.endswith(".py"):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            coverage_gaps.add("python_syntax_unavailable")
            continue
        name = module_name(path)
        imports = import_names(tree, name, path)
        for node in tree.body:
            if isinstance(node, FUNCTIONS):
                key = f"{name}.{node.name}"
                if key in catalog:
                    ambiguous.add(key)
                shadowed = {
                    arg.arg for arg in ast.walk(node.args) if isinstance(arg, ast.arg)
                }
                shadowed.update(
                    child.id
                    for child in in_scope(node.body)
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
                )
                catalog[key] = FunctionFacts(
                    name,
                    path,
                    node,
                    {
                        alias: value
                        for alias, value in imports.items()
                        if alias not in shadowed
                    },
                )
    for key in ambiguous:
        del catalog[key]
    referenced: set[str] = set()
    index: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.path and finding.line:
            index[finding.path].append(finding)
    for facts in catalog.values():
        checkpoint()
        ops = list(in_scope(facts.node.body))
        calls = links(facts, catalog, ops, checkpoint)
        referenced.update(f"{target.module}.{target.node.name}" for _, target in calls)
        call_sites = [call_evidence(facts, call, target) for call, target in calls]
        matching = [
            item
            for item in index[facts.path]
            if item.line is not None
            and facts.node.lineno
            <= item.line
            <= (facts.node.end_lineno or facts.node.lineno)
        ]
        for candidates in (
            branch_candidates(facts, configs, call_sites, checkpoint),
            flow_candidates(facts, ops, calls, checkpoint),
            except_candidates(facts, checkpoint),
            loop_query_candidates(facts, checkpoint),
            toctou_candidates(facts, checkpoint),
            interpolation_sink_candidates(facts, checkpoint),
            division_candidates(facts, checkpoint),
        ):
            for candidate in candidates:
                checkpoint()
                continuation: list[SemanticEvidence] = []
                first_hops = {
                    item.related_location
                    for item in candidate.evidence
                    if item.kind == "CALL" and item.related_location is not None
                }
                for _, target in calls:
                    if target.at(target.node.lineno) in first_hops:
                        target_ops = list(in_scope(target.node.body))
                        continuation.extend(
                            call_evidence(target, call, nested)
                            for call, nested in links(
                                target, catalog, target_ops, checkpoint
                            )[:4]
                        )
                    if len(continuation) >= 8:
                        break
                extra = tuple(
                    SemanticEvidence(
                        kind="DETERMINISTIC_FINDING",
                        location=facts.at(item.line),
                        detail="A deterministic scanner also reported a finding in this function",
                        related_rule_id=item.rule_id,
                    )
                    for item in matching[:8]
                    if item.line is not None
                )
                yield candidate.model_copy(
                    update={
                        "evidence": (*candidate.evidence, *continuation[:8], *extra)
                    }
                )
    for key, facts in catalog.items():
        checkpoint()
        name = facts.node.name
        if not (name.startswith("_") and not name.startswith("__")):
            continue
        if name == "main" or key in referenced or facts.node.decorator_list:
            continue
        yield record(
            facts,
            "RMV-SEM-001",
            facts.node.lineno,
            "A private module function has no local references",
            [
                _evidence(
                    facts,
                    facts.node.lineno,
                    "No statically resolved caller was found in the repository",
                )
            ],
        )
