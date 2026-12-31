"""Fixtures for the live tier. See README.md in this directory."""
from __future__ import annotations

import os

import pytest

from tests.live.harness import PROGRAM, LiveServer, ghidra_path

REQUIRED = os.environ.get("GHIDRA_MCP_LIVE_REQUIRED") == "1"


@pytest.fixture(scope="module")
def server():
    path = ghidra_path()
    if path is None:
        message = "the live tier needs GHIDRA_INSTALL_DIR"
        # A skipped gate reads as a passing one, so CI turns the skip into a failure.
        pytest.fail(message) if REQUIRED else pytest.skip(message)
    with LiveServer(path) as running:
        yield running


@pytest.fixture
def pristine(server):
    """The server, with every edit the test makes discarded afterwards."""
    yield server
    server.reopen(PROGRAM)
