"""Recognize deterministic FastAPI route registrations without importing the target."""

import ast
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from code_quality_harness.domain.audit import Finding

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
PATH_PARAMETER = re.compile(r"\{[^{}:]+(?::([^{}]+))?\}")


@dataclass(frozen=True)
class Route:
    path: str
    line: int
    method: str
    url: str


@dataclass
class Router:
    prefix: str
    routes: list[Route]
    mounts: list[tuple[ast.expr, str]]


def literal_string(node: ast.AST | None) -> str | None:
    return (
        node.value
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        else None
    )


def keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((item.value for item in call.keywords if item.arg == name), None)


def receivers(scope: list[ast.stmt], constructors: dict[str, str]) -> dict[str, Router]:
    result = {}
    for statement in scope:
        if (
            isinstance(statement, (ast.Assign, ast.AnnAssign))
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in constructors
        ):
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            prefix = keyword(statement.value, "prefix")
            value = "" if prefix is None else literal_string(prefix)
            if (
                len(targets) == 1
                and isinstance(targets[0], ast.Name)
                and value is not None
            ):
                result[targets[0].id] = Router(value, [], [])
    return result


def registrations(
    path: str,
    scope: list[ast.stmt],
    available: dict[str, Router],
    checkpoint: Callable[[], None],
) -> None:
    for item in scope:
        checkpoint()
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for entry in item.decorator_list:
                if (
                    not isinstance(entry, ast.Call)
                    or not isinstance(entry.func, ast.Attribute)
                    or not isinstance(entry.func.value, ast.Name)
                ):
                    continue
                router = available.get(entry.func.value.id)
                url = literal_string(
                    entry.args[0] if entry.args else keyword(entry, "path")
                )
                method = entry.func.attr
                if router is None or url is None:
                    continue
                if method in METHODS:
                    router.routes.append(Route(path, entry.lineno, method, url))
                elif method == "api_route":
                    allowed = keyword(entry, "methods")
                    if isinstance(allowed, (ast.List, ast.Tuple)):
                        router.routes.extend(
                            Route(path, entry.lineno, m.lower(), url)
                            for node in allowed.elts
                            if (m := literal_string(node)) is not None
                            and m.lower() in METHODS
                        )
        if isinstance(item, ast.Expr) and isinstance(call := item.value, ast.Call):
            if not isinstance(call.func, ast.Attribute) or not isinstance(
                call.func.value, ast.Name
            ):
                continue
            router = available.get(call.func.value.id)
            if router is None or call.func.attr != "include_router":
                continue
            target = call.args[0] if call.args else keyword(call, "router")
            prefix = keyword(call, "prefix")
            value = "" if prefix is None else literal_string(prefix)
            if target is not None and value is not None:
                router.mounts.append((target, value))


def imports(path: str, tree: ast.Module) -> dict[str, tuple[str, str]]:
    package = PurePosixPath(path).parts[:-1]
    result = {}
    for stmt in tree.body:
        if not isinstance(stmt, ast.ImportFrom):
            continue
        if stmt.level and stmt.level > len(package):
            continue
        prefix = package[: len(package) - stmt.level + 1] if stmt.level else ()
        module = ".".join((*prefix, *(stmt.module or "").split("."))).strip(".")
        for name in stmt.names:
            result[name.asname or name.name] = (module, name.name)
    return result


def fastapi_findings(
    trees: dict[str, ast.Module], checkpoint: Callable[[], None]
) -> Iterator[Finding]:
    modules: dict[str, str] = {}
    bindings = {path: imports(path, tree) for path, tree in trees.items()}
    top: dict[str, dict[str, Router]] = {}
    factories: dict[tuple[str, str], Router] = {}
    for path, tree in trees.items():
        checkpoint()
        parts = PurePosixPath(path).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        modules[".".join(parts)] = path
        if parts and parts[0] == "src":
            modules.setdefault(".".join(parts[1:]), path)
        constructors = {
            alias: symbol
            for alias, (module, symbol) in bindings[path].items()
            if module in {"fastapi", "fastapi.routing", "fastapi.applications"}
            and symbol in {"FastAPI", "APIRouter"}
        }
        top[path] = available = receivers(tree.body, constructors)
        registrations(path, tree.body, available, checkpoint)
        for node in tree.body:
            checkpoint()
            if isinstance(node, ast.FunctionDef):
                locals_ = receivers(node.body, constructors)
                registrations(path, node.body, locals_, checkpoint)
                returned = [
                    s.value.id
                    for s in node.body
                    if isinstance(s, ast.Return) and isinstance(s.value, ast.Name)
                ]
                if len(returned) == 1 and returned[0] in locals_:
                    factories[path, node.name] = locals_[returned[0]]
            if isinstance(node, ast.Expr) and isinstance(call := node.value, ast.Call):
                if (
                    isinstance(call.func, ast.Attribute)
                    and call.func.attr == "add_middleware"
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in available
                    and call.args
                    and isinstance(arg := call.args[0], ast.Name)
                    and (info := bindings[path].get(arg.id)) is not None
                    and info[1] == "CORSMiddleware"
                    and info[0]
                    in {"fastapi.middleware.cors", "starlette.middleware.cors"}
                ):
                    origins = keyword(call, "allow_origins")
                    credentials = keyword(call, "allow_credentials")
                    if (
                        isinstance(origins, (ast.List, ast.Tuple))
                        and any(literal_string(x) == "*" for x in origins.elts)
                        and isinstance(credentials, ast.Constant)
                        and credentials.value is True
                    ):
                        yield Finding(
                            scanner="architecture",
                            rule_id="CFG-CORS-WILDCARD",
                            path=path,
                            line=call.lineno,
                            summary="CORS allows wildcard origins with credentials",
                        )

    def flatten(
        path: str, router: Router, prefix: str, active: frozenset[int]
    ) -> Iterator[Route]:
        checkpoint()
        if id(router) in active:
            return
        prefix += router.prefix
        entries: list[tuple[int, Route | tuple[ast.expr, str]]] = [
            (route.line, route) for route in router.routes
        ]
        entries.extend(
            (expression.lineno, (expression, mount))
            for expression, mount in router.mounts
        )
        for _, entry in sorted(entries, key=lambda item: item[0]):
            checkpoint()
            if isinstance(entry, Route):
                yield Route(entry.path, entry.line, entry.method, prefix + entry.url)
                continue
            expression, mount = entry
            factory = isinstance(expression, ast.Call)
            ref = expression.func if isinstance(expression, ast.Call) else expression
            if not isinstance(ref, ast.Name):
                continue
            source, name = path, ref.id
            if imported := bindings[path].get(name):
                module, name = imported
                source = modules.get(module, "")
            child = (
                factories.get((source, name))
                if factory
                else top.get(source, {}).get(name)
            )
            if child is not None:
                yield from flatten(source, child, prefix + mount, active | {id(router)})

    reported: set[tuple[Route, Route]] = set()
    roots = [
        (path, router)
        for path, available in top.items()
        for router in available.values()
    ]
    roots.extend((path, router) for (path, _), router in factories.items())
    for path, router in roots:
        seen: dict[tuple[str, str], Route] = {}
        for route in flatten(path, router, "", frozenset()):
            checkpoint()
            key = (
                route.method,
                PATH_PARAMETER.sub(
                    lambda item: "{:" + (item[1] or "str") + "}", route.url
                ),
            )
            previous = seen.setdefault(key, route)
            if previous != route and (previous, route) not in reported:
                reported.add((previous, route))
                yield Finding(
                    scanner="architecture",
                    rule_id="ARC-DUPLICATE-ROUTE",
                    path=route.path,
                    line=route.line,
                    related_path=previous.path,
                    related_line=previous.line,
                    summary="Duplicate static HTTP method and route pattern",
                )
