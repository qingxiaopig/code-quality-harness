"""Dependency-free runtime scaffold copied into an approved patch."""

import ipaddress
import json
import math
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import urlsplit

KINDS: dict[str, tuple[str, str]] = {}
CONFIG_FILE_ENV = "CQH_CONFIG_FILE"
FILE_LIMIT = 64 * 1024


def valid_value(value: object, kind: str, number_type: str) -> bool:
    if kind == "timeout":
        if number_type == "integer":
            return (
                isinstance(value, int)
                and not isinstance(value, bool)
                and 0 < value <= 10**12
            )
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and 0 < value <= 10**12
            and math.isfinite(value)
        )
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        return False
    try:
        if kind == "ip":
            return "%" not in value and bool(ipaddress.ip_address(value))
        if kind == "service_url":
            parts = urlsplit(value)
            port = parts.port
            return (
                parts.scheme in {"http", "https"}
                and bool(parts.hostname)
                and parts.username is None
                and parts.password is None
                and not parts.query
                and not parts.fragment
                and not any(char.isspace() for char in value)
                and (port is None or 1 <= port <= 65535)
            )
        if kind == "path":
            return not value.startswith(("//", "\\\\")) and (
                PurePosixPath(value).is_absolute()
                or PureWindowsPath(value).is_absolute()
            )
        if kind == "model":
            return (
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}", value) is not None
            )
    except ValueError:
        return False
    return False


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate configuration key")
        result[key] = value
    return result


def file_settings() -> dict[str, object]:
    name = os.environ.get(CONFIG_FILE_ENV)
    if name is None:
        return {}
    if name.startswith(("//", "\\\\")):
        raise ValueError("Configuration override file must be local")
    try:
        with Path(name).open("rb") as stream:
            raw = stream.read(FILE_LIMIT + 1)
        if len(raw) > FILE_LIMIT:
            raise ValueError
        values = json.loads(raw, object_pairs_hook=unique_keys)
    except (OSError, ValueError, RecursionError):
        raise ValueError("Invalid configuration override file") from None
    if not isinstance(values, dict) or any(key not in KINDS for key in values):
        raise ValueError("Configuration override file has unexpected keys")
    for key, value in values.items():
        if not valid_value(value, *KINDS[key]):
            raise ValueError("Configuration override file has an invalid value")
    return dict(values)


def read_setting(name: str, default: str | int | float) -> str | int | float:
    kind, number_type = KINDS[name]
    values = file_settings()
    value = values.get(name, default)
    if name in os.environ:
        raw = os.environ[name]
        try:
            value = (
                (int(raw) if number_type == "integer" else float(raw))
                if kind == "timeout"
                else raw
            )
        except (ValueError, OverflowError):
            raise ValueError("Invalid environment override for " + name) from None
    if not valid_value(value, kind, number_type):
        raise ValueError("Invalid configuration value for " + name)
    if (
        kind == "timeout"
        and number_type == "number"
        and isinstance(value, (int, float))
    ):
        return float(value)
    if isinstance(value, (str, int)):
        return value
    raise ValueError("Invalid configuration type for " + name)
