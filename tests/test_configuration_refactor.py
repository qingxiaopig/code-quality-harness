import json
import runpy
import shutil
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from test_patch_manager import git
from test_patch_manager import repository as repository

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.configuration_refactor import (
    OUTPUTS,
    ConfigurationExtraction,
    ConfigurationRefactor,
)

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="Git CLI unavailable"
)


def commit_settings(source: Path, content: str) -> None:
    (source / "settings.py").write_bytes(content.encode())
    git(source, "add", "settings.py")
    git(
        source,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "settings",
    )


def test_each_configuration_patch_is_individually_tested(
    repository: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    source, state = repository
    content = (
        '"""Fixture."""\nfrom __future__ import annotations\n'
        'SERVICE_IP = "10.20.30.40"\nSERVICE_URL = "https://host.fixture/v1"\n'
        'DATA_PATH = "/srv/fixture/data"\nHTTP_TIMEOUT = 15.5\n'
        'ACTIVE_MODEL = "fixture-original-model"\nSPEED_OF_LIGHT = 299792458\n'
    )
    commit_settings(source, content)
    manager = PatchManager.start(source, state, {"settings.py", *OUTPUTS})
    monkeypatch.syspath_prepend(str(manager.root))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.delenv("CQH_CONFIG_FILE", raising=False)
    expected = {
        "SERVICE_IP": "10.20.30.40",
        "SERVICE_URL": "https://host.fixture/v1",
        "DATA_PATH": "/srv/fixture/data",
        "HTTP_TIMEOUT": 15.5,
        "ACTIVE_MODEL": "fixture-original-model",
        "SPEED_OF_LIGHT": 299792458,
    }
    cases = [
        ("SERVICE_IP", "ip", "192.0.2.40", "bad-ip"),
        (
            "SERVICE_URL",
            "service_url",
            "https://other.invalid/v2",
            "https://user:fixture-secret@host.invalid",
        ),
        ("DATA_PATH", "path", "/opt/example", "relative/file"),
        ("HTTP_TIMEOUT", "timeout", "2.25", "nan"),
        ("ACTIVE_MODEL", "model", "example/new-model", "model with spaces"),
    ]
    refactor = ConfigurationRefactor(manager)
    patches = []
    for variable, kind, override, invalid in cases:
        key = "FIXTURE_" + variable
        monkeypatch.delenv(key, raising=False)
        request = ConfigurationExtraction(
            path="settings.py", variable=variable, env_key=key, kind=kind
        )
        record = refactor.create_patch(request)
        output = manager.session / "configuration.patch"
        output.write_bytes(record.diff.encode())
        git(manager.root, "apply", "--check", str(output))
        manager.apply(record.patch_id, approved_digest=record.patch_id)
        patches.append(record.patch_id)
        monkeypatch.delitem(sys.modules, "cqh_runtime_config", raising=False)
        with monkeypatch.context() as local:
            settings = manager.root / "settings.py"
            current = runpy.run_path(str(settings))
            assert {name: current[name] for name in expected} == expected
            local.setenv(key, override)
            current = runpy.run_path(str(settings))
            assert current[variable] == (
                float(override) if kind == "timeout" else override
            )
            local.setenv(key, invalid)
            with pytest.raises(ValueError) as error:
                runpy.run_path(str(settings))
            assert invalid not in str(error.value)
        schema = json.loads((manager.root / "config.schema.json").read_bytes())
        demo = yaml.safe_load((manager.root / "config.example.yaml").read_bytes())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(demo)
        assert len(demo) == len(patches)
        for path in ("config.example.yaml", ".env.example", "CONFIGURATION.md"):
            example = (manager.root / path).read_text(encoding="utf-8")
            assert (
                "10.20.30.40" not in example and "fixture-original-model" not in example
            )
    assert len(set(patches)) == 5
    file_override = manager.session / "local.yaml"
    file_override.write_text('{"FIXTURE_HTTP_TIMEOUT": 22}', encoding="utf-8")
    monkeypatch.setenv("CQH_CONFIG_FILE", str(file_override))
    assert runpy.run_path(str(manager.root / "settings.py"))["HTTP_TIMEOUT"] == 22.0
    monkeypatch.setenv("FIXTURE_HTTP_TIMEOUT", "9.75")
    assert runpy.run_path(str(manager.root / "settings.py"))["HTTP_TIMEOUT"] == 9.75
    file_override.write_text('{"unexpected": "omitted"}', encoding="utf-8")
    with pytest.raises(ValueError, match="unexpected keys"):
        runpy.run_path(str(manager.root / "settings.py"))
    for identifier in reversed(patches):
        manager.rollback(identifier, approved_digest=identifier)
    assert (manager.root / "settings.py").read_bytes() == content.encode()
    assert (source / "settings.py").read_bytes() == content.encode()
    assert all(not (manager.root / path).exists() for path in OUTPUTS)


def test_configuration_refuses_secrets_and_algorithm_constants(
    repository: tuple[Path, Path],
) -> None:
    source, state = repository
    commit_settings(
        source,
        'SERVICE_URL = "https://user:synthetic-password@host.invalid"\nSPEED_OF_LIGHT = 299792458\n',
    )
    manager = PatchManager.start(source, state, {"settings.py", *OUTPUTS})
    refactor = ConfigurationRefactor(manager)
    with pytest.raises(ConfigurationError, match="unsafe"):
        refactor.create_patch(
            ConfigurationExtraction(
                path="settings.py",
                variable="SERVICE_URL",
                env_key="FIXTURE_SERVICE_URL",
                kind="service_url",
            )
        )
    with pytest.raises(ConfigurationError, match="outside"):
        refactor.create_patch(
            ConfigurationExtraction(
                path="settings.py",
                variable="SPEED_OF_LIGHT",
                env_key="FIXTURE_PHYSICS",
                kind="timeout",
            )
        )
    assert not manager.metadata().patches
