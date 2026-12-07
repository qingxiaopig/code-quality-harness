"""Deterministic remediation recipes for the open-source autopilot.

Recipes are selected by issue rule ID and produce byte-exact replacements for a
plan task without any model involvement. Every recipe either produces a
complete, syntactically valid candidate set or returns ``None`` so the engine
can skip the task and record the reason.
"""

import ast
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from code_quality_harness.domain.errors import HarnessError
from code_quality_harness.domain.plan import ArtifactIssue, PlanTask
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.skills.code_refactor import PatchManager

# Rules remediated by letting Ruff rewrite the file deterministically.
RUFF_RULES = frozenset({"I001", "W291", "W292", "W293"})

# Configuration rules turned into os.getenv lookups.
CONFIG_RULES = frozenset(
    {
        "FIXED-ENDPOINT",
        "FIXED-PORT",
        "FIXED-IDENTITY",
        "FIXED-IP",
        "FIXED-PATH",
        "DEBUG-ENABLED",
    }
)

# Missing repository files filled from fixed templates.
DOC_RECIPES: dict[str, str] = {
    "LICENSE-MISSING": "LICENSE",
    "README-MISSING": "README.md",
    "CONTRIBUTING-MISSING": "CONTRIBUTING.md",
}

ASSIGN_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[^#]+?)\s*(?:#.*)?$"
)
BARE_EXCEPT_RE = re.compile(r"^(?P<indent>[ \t]*)except\s*:\s*(?:#.*)?$")
INLINE_FROM_RE = re.compile(
    r"^(?P<indent>[ \t]*)from\s+(?P<module>[\w.]+)\s+import\s+(?P<name>[A-Za-z_]\w*)\s*$"
)
OPTIONAL_FROM_RE = re.compile(
    r"^from\s+(?P<module>[\w.]+)\s+import\s+(?P<names>[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*$"
)

MIT_LICENSE = """MIT License

Copyright (c) 2026 The Project Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

README_TEMPLATE = """# Project

## Overview

Describe the purpose of this repository here.

## Usage

```bash
python -m <module>
```

## Development

```bash
python -m pytest
```
"""

CONTRIBUTING_TEMPLATE = """# Contributing

1. Fork the repository and create a feature branch.
2. Run `python -m pytest` before submitting changes.
3. Keep every change reproducible and reviewed.
"""

DOC_TEMPLATES: dict[str, str] = {
    "LICENSE-MISSING": MIT_LICENSE,
    "README-MISSING": README_TEMPLATE,
    "CONTRIBUTING-MISSING": CONTRIBUTING_TEMPLATE,
}


class _Edit(NamedTuple):
    line: int  # 1-based line number in the ORIGINAL text
    text: tuple[str, ...]


def _location(issue: ArtifactIssue) -> tuple[str, int] | None:
    location = issue.location
    if location is not None and location.path not in (".", None) and location.line:
        return (location.path, location.line)
    if issue.path and issue.path != "." and issue.line:
        return (issue.path, issue.line)
    return None


def _module_file(module: str) -> str:
    return PurePosixPath(*module.split(".")).with_suffix(".py").as_posix()


def _has_os_import(source: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    return any(
        isinstance(node, ast.Import) and any(alias.name == "os" for alias in node.names)
        for node in ast.walk(tree)
    )


def _insert_os_import(source: str) -> str:
    lines = source.splitlines(keepends=True)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source
    position = 0
    if (
        tree.body
        and isinstance(tree.body[0], ast.Expr)
        and isinstance(tree.body[0].value, ast.Constant)
        and isinstance(tree.body[0].value.value, str)
    ):
        position = tree.body[0].end_lineno
    # isort expects a blank line between the ``import`` and ``from`` groups, so
    # keep the injected import separated from any following import statement.
    separator = (
        "\n"
        if position < len(lines)
        and lines[position].lstrip().startswith(("import ", "from "))
        else ""
    )
    lines.insert(position, f"import os{separator}\n")
    return "".join(lines)


def _literal(value: str) -> str | int | float | bool | None:
    try:
        parsed = ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return None
    return parsed if isinstance(parsed, (bool, str, int, float)) else None


def _config_line(indent: str, name: str, literal: str | int | float | bool) -> str:
    if isinstance(literal, bool):
        default = "1" if literal else "0"
        return f'{indent}{name} = os.getenv("APP_{name}", "{default}") == "1"\n'
    return f'{indent}{name} = os.getenv("APP_{name}", {literal!r})\n'


def _source_line(images: dict[str, object], path: str, line_no: int) -> str | None:
    image = images.get(path)
    data = image.bytes() if image is not None else None  # type: ignore[attr-defined]
    if data is None:
        return None
    try:
        lines = data.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return None
    if not 1 <= line_no <= len(lines):
        return None
    return lines[line_no - 1]


def _inline_constant(images: dict[str, object], source_line: str) -> tuple[str, ...] | None:
    match = INLINE_FROM_RE.match(source_line)
    if match is None:
        return None
    module = match.group("module")
    name = match.group("name")
    image = images.get(_module_file(module))
    data = image.bytes() if image is not None else None  # type: ignore[attr-defined]
    if data is None:
        return None
    try:
        tree = ast.parse(data.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return None
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        if (
            isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name
            and isinstance(node.value, ast.Constant)
        ):
            indent = match.group("indent")
            return (
                f"{indent}{name} = {ast.unparse(node.value)}"
                f"  # inlined to break import cycle (source: {module})\n",
            )
    return None


def _optional_import(source_line: str) -> tuple[str, ...] | None:
    match = OPTIONAL_FROM_RE.match(source_line)
    if match is None:
        return None
    names = [item.strip() for item in match.group("names").split(",")]
    fallback = "".join(f"    {name} = None\n" for name in names)
    return (
        f"try:\n    {source_line.rstrip()}\n"
        f"except ImportError:  # optional private dependency\n{fallback}",
    )


def _rewrite_lines(
    source: str, edits: list[_Edit], *, suffix: str, needs_os: bool
) -> bytes | None:
    text = source
    offset = 0
    if needs_os and not _has_os_import(text):
        inserted = _insert_os_import(text)
        offset = inserted.count("\n") - text.count("\n")
        text = inserted
    lines = text.splitlines(keepends=True)
    for edit in sorted(edits, key=lambda item: -item.line):
        position = edit.line - 1 + offset
        if not 0 <= position < len(lines):
            return None
        lines[position : position + 1] = list(edit.text)
    candidate = "".join(lines)
    if suffix == ".py":
        try:
            ast.parse(candidate)
        except SyntaxError:
            return None
    return candidate.encode("utf-8")


def _ruff_executable() -> tuple[str, ...] | None:
    executable = shutil.which("ruff")
    if executable is not None:
        return (executable,)
    probe = subprocess.run(
        (sys.executable, "-m", "ruff", "--version"),
        capture_output=True,
        timeout=60,
        check=False,
    )
    return (sys.executable, "-m", "ruff") if probe.returncode == 0 else None


def _run_ruff(
    candidates: set[str],
    images: dict[str, object],
    edited: dict[str, bytes],
    rules: list[str],
) -> dict[str, bytes] | None:
    base = _ruff_executable()
    if base is None:
        return None
    python_files = sorted(
        path for path in candidates if PurePosixPath(path).suffix == ".py"
    )
    if not python_files:
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="cqh-ruff-") as temporary:
            root = Path(temporary)
            for path in python_files:
                data = edited.get(path)
                if data is None:
                    image = images.get(path)
                    data = image.bytes() if image is not None else None  # type: ignore[attr-defined]
                if data is None:
                    continue
                target = root / PurePosixPath(path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            command = (
                *base,
                "check",
                "--isolated",
                "--no-cache",
                "--select",
                ",".join(rules),
                "--fix",
                ".",
            )
            completed = subprocess.run(
                command, cwd=root, capture_output=True, timeout=120, check=False
            )
            if completed.returncode not in (0, 1):  # 1 = unfixable findings remain
                return None
            result: dict[str, bytes] = {}
            for path in python_files:
                source = root / PurePosixPath(path)
                if not source.is_file():
                    continue
                try:
                    ast.parse(source.read_bytes().decode("utf-8"))
                except (SyntaxError, UnicodeDecodeError):
                    return None
                result[path] = source.read_bytes()
            return result
    except (OSError, subprocess.SubprocessError):
        return None


def build_replacements(
    registry: SQLiteIssueRegistry,
    task: PlanTask,
    workspace: PatchManager,
) -> dict[str, bytes] | None:
    """Produce deterministic replacement bytes for a plan task, or ``None``."""
    issues = [registry.get(identifier).issue for identifier in task.issue_ids]
    candidates = set(task.scope.candidate_files)
    images = workspace.read_files(candidates)
    ruff_rules: set[str] = set()
    edits: dict[str, list[_Edit]] = {}
    needs_os: set[str] = set()
    whole_files: dict[str, bytes] = {}

    def located_image(issue: ArtifactIssue) -> tuple[str, int, str] | None:
        located = _location(issue)
        if located is None or located[0] not in candidates:
            return None
        path, line_no = located
        source_line = _source_line(images, path, line_no)
        return None if source_line is None else (path, line_no, source_line)

    for issue in issues:
        rule = issue.rule_id
        found = located_image(issue)
        if rule in DOC_RECIPES:
            filename = DOC_RECIPES[rule]
            if filename not in candidates:
                return None
            image = images.get(filename)
            if image is None or image.bytes() is not None:  # type: ignore[attr-defined]
                return None
            whole_files[filename] = DOC_TEMPLATES[rule].encode("utf-8")
            continue
        if found is None:
            return None
        path, line_no, source_line = found
        if rule in RUFF_RULES:
            ruff_rules.add(rule)
            continue
        if rule == "EMPTY-EXCEPT":
            match = BARE_EXCEPT_RE.match(source_line)
            if match is None:
                return None
            edits.setdefault(path, []).append(
                _Edit(line_no, (f"{match.group('indent')}except Exception:\n",))
            )
        elif rule in CONFIG_RULES:
            match = ASSIGN_RE.match(source_line)
            if match is None:
                return None
            literal = _literal(match.group("value"))
            if literal is None:
                return None
            edits.setdefault(path, []).append(
                _Edit(
                    line_no,
                    (
                        _config_line(
                            match.group("indent"), match.group("name"), literal
                        ),
                    ),
                )
            )
            needs_os.add(path)
        elif rule == "PRIVATE-SOURCE":
            if PurePosixPath(path).suffix == ".py":
                wrapped = _optional_import(source_line)
                if wrapped is None:
                    return None
                edits.setdefault(path, []).append(_Edit(line_no, wrapped))
            else:
                # The dependency scanner only flags private sources inside
                # dependency manifests: comment the line out so the released
                # project no longer references the private index or package.
                edits.setdefault(path, []).append(
                    _Edit(
                        line_no,
                        (
                            "# removed for open-source release "
                            f"(private dependency): {source_line.rstrip()}\n",
                        ),
                    )
                )
        elif rule == "IMPORT-CYCLE":
            # The other module of the cycle is not part of this task's
            # candidate set, so read it from the workspace when it is whitelisted.
            match = INLINE_FROM_RE.match(source_line)
            if match is None:
                return None
            dependency = _module_file(match.group("module"))
            if dependency not in images:
                try:
                    images.update(workspace.read_files({dependency}))
                except HarnessError:
                    return None
            inlined = _inline_constant(images, source_line)
            if inlined is None:
                return None
            edits.setdefault(path, []).append(_Edit(line_no, inlined))
        else:
            return None

    result: dict[str, bytes] = {}
    for path in sorted(candidates):
        image = images.get(path)
        current = image.bytes() if image is not None else None  # type: ignore[attr-defined]
        if path in whole_files:
            if whole_files[path] != current:
                result[path] = whole_files[path]
            continue
        if path in edits and current is not None:
            try:
                source = current.decode("utf-8")
            except UnicodeDecodeError:
                return None
            rewritten = _rewrite_lines(
                source,
                edits[path],
                suffix=PurePosixPath(path).suffix,
                needs_os=path in needs_os,
            )
            if rewritten is None:
                return None
            if rewritten != current:
                result[path] = rewritten

    if ruff_rules:
        ruffed = _run_ruff(candidates, images, result, sorted(ruff_rules))
        if ruffed is None:
            return None
        for path, data in ruffed.items():
            image = images.get(path)
            if data != (image.bytes() if image is not None else None):  # type: ignore[attr-defined]
                result[path] = data

    return result or None
