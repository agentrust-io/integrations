"""``online`` tests resolve the published record over the network; run them with --online."""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--online", action="store_true", help="Also resolve the published record.")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "online: resolves the published record over the network")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("--online"):
        return
    skip = pytest.mark.skip(reason="resolves over the network; run with --online")
    for item in items:
        if "online" in item.keywords:
            item.add_marker(skip)
