import ast
import codecs
import json
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, TypeAdapter, ValidationError

from code_quality_harness.adapters.audit_builtin import SECRET
from code_quality_harness.domain import configuration_values
from code_quality_harness.domain.errors import ConfigurationError, StateConflict
from code_quality_harness.domain.models import Contract
from code_quality_harness.domain.patch import PatchRecord
from code_quality_harness.gateway.patch_workspace import PatchWorkspace

SettingKind = Literal["ip", "service_url", "path", "timeout", "model"]
EnvKey = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
OUTPUTS = {
    "cqh_runtime_config.py",
    "config.schema.json",
    ".env.example",
    "config.example.yaml",
    "CONFIGURATION.md",
}
IMPORT_NAME = "_cqh_read_setting"
RESERVED_ENV = {
    "PATH",
    "HOME",
    "USERPROFILE",
    "PWD",
    "TEMP",
    "TMP",
    configuration_values.CONFIG_FILE_ENV,
}
FORBIDDEN = re.compile(
    r"password|passwd|credential|secret|token|api_?key|private_?key", re.I
)
NAMES: dict[SettingKind, re.Pattern[str]] = {
    "ip": re.compile(r"(?:^|_)(?:IP|IP_ADDRESS)(?:_|$)"),
    "service_url": re.compile(r"(?:^|_)(?:URL|URI|ENDPOINT)(?:_|$)"),
    "path": re.compile(r"(?:^|_)(?:PATH|DIR|DIRECTORY)(?:_|$)"),
    "timeout": re.compile(r"(?:^|_)TIMEOUT(?:_|$)"),
    "model": re.compile(r"(?:^|_)MODEL(?:_|$)"),
}
DESCRIPTIONS: dict[SettingKind, str] = {
    "ip": "Application IP address.",
    "service_url": "HTTP(S) service base URL without credentials, query, or fragment.",
    "path": "Absolute local filesystem path.",
    "timeout": "Positive timeout in the units used by the original setting.",
    "model": "Model identifier selected by the application.",
}
EXAMPLES: dict[SettingKind, str | int] = {
    "ip": "192.0.2.1",
    "service_url": "https://example.invalid",
    "path": "/path/to/resource",
    "timeout": 30,
    "model": "example-model",
}


class ConfigurationExtraction(Contract):
    path: str
    variable: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    env_key: EnvKey
    kind: SettingKind


class SettingSpec(Contract):
    kind: SettingKind
    value_type: Literal["string", "integer", "number"]
    source: str
    variable: str


SETTINGS = TypeAdapter(dict[EnvKey, SettingSpec])


def runtime_template() -> bytes:
    return Path(configuration_values.__file__).read_bytes().rstrip() + b"\n"


def configuration_files(settings: dict[str, SettingSpec]) -> dict[str, bytes]:
    ordered = dict(sorted(settings.items()))
    properties: dict[str, object] = {}
    examples: dict[str, str | int | float] = {}
    env = ["# Generated examples. Uncomment a key only to override its source default."]
    documentation = [
        "# Configuration",
        "",
        "Precedence is environment variable, optional override file, then the original source value.",
        "Set `CQH_CONFIG_FILE` to a local override file in JSON-compatible YAML format.",
        "Copy only the keys you intend to override. Example values are synthetic.",
        "`.env.example` is documentation. Export variables through your shell or deployment tool.",
        "The repository root must be on the Python import path when loading extracted settings.",
        "",
        "| Variable | Type | Meaning | Original default |",
        "| --- | --- | --- | --- |",
    ]
    for key, spec in ordered.items():
        example: str | int | float = EXAMPLES[spec.kind]
        if spec.kind == "timeout" and spec.value_type == "number":
            example = 30.0
        examples[key] = example
        property_schema: dict[str, object] = {
            "type": spec.value_type,
            "description": DESCRIPTIONS[spec.kind],
            "examples": [example],
            "x-cqh-default-source": f"{spec.source}:{spec.variable}",
        }
        if spec.kind == "ip":
            property_schema["oneOf"] = [{"format": "ipv4"}, {"format": "ipv6"}]
        elif spec.kind == "service_url":
            property_schema["format"] = "uri"
            property_schema["pattern"] = r"^https?://[^/?#@\s]+(?:/[^?#\s]*)?$"
        elif spec.kind == "path":
            property_schema["pattern"] = r"^(?:/(?!/)|[A-Za-z]:[\\/])"
        elif spec.kind == "timeout":
            property_schema["exclusiveMinimum"] = 0
            property_schema["maximum"] = 10**12
        elif spec.kind == "model":
            property_schema["pattern"] = "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$"
        properties[key] = property_schema
        env.append(f"# {key}={example}")
        documentation.append(
            f"| `{key}` | {spec.value_type} | {DESCRIPTIONS[spec.kind]} | "
            f"Preserved in `{spec.source}` at `{spec.variable}` |"
        )
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "x-cqh-settings": {key: spec.model_dump() for key, spec in ordered.items()},
    }
    kinds = {key: (spec.kind, spec.value_type) for key, spec in ordered.items()}
    return {
        "cqh_runtime_config.py": runtime_template() + f"\nKINDS = {kinds!r}\n".encode(),
        "config.schema.json": (json.dumps(schema, indent=2) + "\n").encode(),
        "config.example.yaml": (json.dumps(examples, indent=2) + "\n").encode(),
        ".env.example": ("\n".join(env) + "\n").encode(),
        "CONFIGURATION.md": ("\n".join(documentation) + "\n").encode(),
    }


def existing_settings(files: dict[str, bytes | None]) -> dict[str, SettingSpec]:
    schema = files["config.schema.json"]
    if all(value is None for value in files.values()):
        return {}
    try:
        if schema is None:
            raise ValueError
        settings = SETTINGS.validate_python(json.loads(schema)["x-cqh-settings"])
        if configuration_files(settings) != files:
            raise ValueError
        return settings
    except (ValueError, KeyError, TypeError, ValidationError, OSError, RecursionError):
        raise StateConflict(
            "Existing configuration artifacts are not an intact managed set"
        ) from None


def assignment(tree: ast.Module, name: str) -> ast.Constant:
    candidates: list[ast.expr | None] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == name
                for target in node.targets
            ):
                if len(node.targets) != 1:
                    raise ConfigurationError(
                        "Configuration requires a single assignment target"
                    )
                candidates.append(node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            candidates.append(node.value)
    if len(candidates) != 1 or not isinstance(candidates[0], ast.Constant):
        raise ConfigurationError(
            "Configuration requires one module-level scalar literal"
        )
    return candidates[0]


def offset(lines: list[bytes], line: int, column: int = 0) -> int:
    return sum(map(len, lines[: line - 1])) + column


def add_import(source: bytes, tree: ast.Module, setting_line: int) -> bytes:
    imports = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "cqh_runtime_config"
        and node.level == 0
        and any(
            item.name == "read_setting" and item.asname == IMPORT_NAME
            for item in node.names
        )
    ]
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id == IMPORT_NAME
            and (not imports or not isinstance(node.ctx, ast.Load))
        ):
            raise ConfigurationError("Configuration helper name conflicts with source")
        if (
            isinstance(node, ast.alias)
            and (node.asname or node.name) == IMPORT_NAME
            and not any(
                node is alias for statement in imports for alias in statement.names
            )
        ):
            raise ConfigurationError("Configuration helper name conflicts with source")
        if isinstance(node, ast.arg) and node.arg == IMPORT_NAME:
            raise ConfigurationError("Configuration helper name conflicts with source")
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == IMPORT_NAME
        ):
            raise ConfigurationError("Configuration helper name conflicts with source")
    if imports:
        if len(imports) != 1 or imports[0].lineno >= setting_line:
            raise ConfigurationError("Configuration helper import is ambiguous")
        return source
    index = int(ast.get_docstring(tree) is not None)
    while (
        index < len(tree.body)
        and isinstance(node := tree.body[index], ast.ImportFrom)
        and node.module == "__future__"
    ):
        index += 1
    if index >= len(tree.body):
        raise ConfigurationError("Configuration source has no eligible statement")
    first = tree.body[index]
    line = first.lineno
    if (
        isinstance(first, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and first.decorator_list
    ):
        line = first.decorator_list[0].lineno
    point = offset(source.splitlines(keepends=True), line)
    newline = b"\r\n" if b"\r\n" in source else b"\n"
    return (
        source[:point]
        + b"from cqh_runtime_config import read_setting as _cqh_read_setting"
        + newline
        + source[point:]
    )


def extract_source(
    source: bytes, request: ConfigurationExtraction
) -> tuple[bytes, SettingSpec]:
    bom = codecs.BOM_UTF8 if source.startswith(codecs.BOM_UTF8) else b""
    body = source[len(bom) :]
    try:
        tree = ast.parse(body.decode("utf-8"))
    except (UnicodeError, SyntaxError, ValueError, RecursionError):
        raise ConfigurationError("Configuration source must be UTF-8 Python") from None
    expr = assignment(tree, request.variable)
    value = expr.value
    value_type: Literal["string", "integer", "number"] = "string"
    if request.kind == "timeout":
        value_type = "integer" if type(value) is int else "number"
    if (
        isinstance(value, str)
        and (SECRET.search(value) or FORBIDDEN.search(value))
        or not configuration_values.valid_value(value, request.kind, value_type)
    ):
        raise ConfigurationError(
            "The selected value is unsafe or incompatible with this configuration type"
        )
    if expr.end_lineno is None or expr.end_col_offset is None:
        raise ConfigurationError("Configuration literal has no source span")
    lines = body.splitlines(keepends=True)
    start = offset(lines, expr.lineno, expr.col_offset)
    end = offset(lines, expr.end_lineno, expr.end_col_offset)
    fragment = f"{IMPORT_NAME}({request.env_key!r}, ".encode() + body[start:end] + b")"
    changed = add_import(body[:start] + fragment + body[end:], tree, expr.lineno)
    try:
        ast.parse(changed.decode("utf-8"))
    except (SyntaxError, RecursionError):
        raise ConfigurationError(
            "Configuration patch would produce invalid Python"
        ) from None
    return bom + changed, SettingSpec(
        kind=request.kind,
        value_type=value_type,
        source=request.path,
        variable=request.variable,
    )


class ConfigurationRefactor:
    def __init__(self, workspace: PatchWorkspace) -> None:
        self.workspace = workspace

    def create_patch(self, request: ConfigurationExtraction) -> PatchRecord:
        if not request.path.endswith(".py") or request.path in OUTPUTS:
            raise ConfigurationError(
                "Configuration extraction requires a Python source file"
            )
        if (
            FORBIDDEN.search(request.env_key)
            or FORBIDDEN.search(request.variable)
            or request.env_key in RESERVED_ENV
            or not NAMES[request.kind].search(request.variable.upper())
        ):
            raise ConfigurationError(
                "Setting name is sensitive, reserved, or outside the selected configuration kind"
            )
        paths = OUTPUTS | {request.path}
        inputs = self.workspace.read_files(paths)
        old = inputs[request.path].bytes()
        if old is None:
            raise ConfigurationError("Configuration source is missing")
        settings = existing_settings({path: inputs[path].bytes() for path in OUTPUTS})
        if request.env_key in settings:
            raise ConfigurationError("Configuration key is already registered")
        new, spec = extract_source(old, request)
        settings[request.env_key] = spec
        replacements: dict[str, bytes | None] = dict(configuration_files(settings))
        replacements[request.path] = new
        return self.workspace.create(replacements, expected_images=inputs)
