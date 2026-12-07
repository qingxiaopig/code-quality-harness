import hashlib
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from code_quality_harness.domain.errors import ConfigurationError


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    database_path: Path = Path(".cqh/tasks.sqlite3")
    sqlite_timeout_seconds: float = Field(default=5, gt=0, le=60)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    max_read_bytes: int = Field(default=1024 * 1024, ge=1, le=16 * 1024 * 1024)
    patch_max_files: int = Field(default=64, ge=1, le=1_000_000)
    patch_max_bytes: int = Field(default=8 * 1024 * 1024, ge=1, le=1_000_000_000)

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


def load(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, object] | None = None,
) -> Settings:
    environment = os.environ if environ is None else environ
    if path is None and "CQH_CONFIG" in environment:
        path = Path(environment["CQH_CONFIG"])
    values: dict[str, object] = {}
    try:
        if path is not None:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if raw is not None:
                if not isinstance(raw, dict):
                    raise ConfigurationError("Configuration must be a mapping")
                values.update(raw)
        for field in Settings.model_fields:
            name = f"CQH_{field.upper()}"
            if name in environment:
                values[field] = environment[name]
        values.update(overrides or {})
        return Settings.model_validate(values)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError):
        raise ConfigurationError("Invalid or unreadable configuration") from None
