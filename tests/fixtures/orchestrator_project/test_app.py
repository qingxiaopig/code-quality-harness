import importlib
import os

import app
import pytest


def test_endpoint_is_configurable(monkeypatch):
    monkeypatch.setenv("APP_ENDPOINT", "https://configured.invalid/")
    importlib.reload(app)
    try:
        if app.endpoint != os.environ["APP_ENDPOINT"]:
            pytest.fail("Endpoint override was ignored")
    finally:
        monkeypatch.delenv("APP_ENDPOINT")
        importlib.reload(app)
