"""The mcp 2.x seams the bridge depends on, pinned in one place.

The bridge reaches past MCPServer's public API in a handful of places: the
low-level server, its session manager, the tool/prompt/resource managers, a
session's ``Connection``. A minor SDK release can move any of them, and most
uses are defensive (a ``getattr`` that degrades quietly), so the failure would
be a feature that silently stops working rather than an import error. Each
test here names one seam and what breaks without it.

The end-to-end tests drive a real in-process client in both protocol eras:
``mode="legacy"`` runs the 2025-11-25 initialize handshake over JSON-RPC, the
default ``auto`` mode negotiates 2026-07-28.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "python"))

import bridge_mcp_ghidra  # noqa: E402,F401  (registers every static tool)
from mcp import Client  # noqa: E402
from mcp.server.connection import Connection  # noqa: E402
from mcp.server.lowlevel.server import Server  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402
from mcp.server.session import ServerSession  # noqa: E402

from bridge_mcp_ghidra import server, state  # noqa: E402
from bridge_mcp_ghidra.server import mcp  # noqa: E402

PROBE = "sdk_contract_probe"


# ---------------------------------------------------------------------------
# Private attributes the bridge reads
# ---------------------------------------------------------------------------


def test_lowlevel_server_is_reachable():
    """server.py registers tools/list, resources/subscribe and capabilities on it."""
    assert isinstance(mcp._lowlevel_server, Server)
    assert server.lowlevel is mcp._lowlevel_server


def test_managers_the_bridge_reads():
    """registry/facade edit ``_tool_manager._tools``; capabilities read the other two."""
    assert isinstance(mcp._tool_manager._tools, dict)
    assert callable(mcp._prompt_manager.list_prompts)
    assert callable(mcp._resource_manager.list_resources)
    assert callable(mcp._resource_manager.list_templates)


def test_session_manager_attribute_exists():
    """cli._drop_session reads ``lowlevel._session_manager._server_instances``."""
    assert hasattr(mcp._lowlevel_server, "_session_manager")
    mcp.streamable_http_app()
    assert isinstance(mcp._lowlevel_server._session_manager._server_instances, dict)


def test_server_session_keeps_its_connection():
    """Notification targets key on ``ServerSession._connection`` (state.notification_target)."""
    assert "_connection" in ServerSession.__init__.__code__.co_names


def test_middleware_and_handler_seams():
    assert isinstance(mcp.middleware, list)
    assert server.response_size_guard in mcp.middleware
    entry = mcp._lowlevel_server.get_request_handler("tools/list")
    assert entry.handler is server._handle_list_tools
    for method in ("resources/subscribe", "resources/unsubscribe"):
        assert mcp._lowlevel_server.get_request_handler(method) is not None


def test_subscription_bus_is_the_served_one():
    assert mcp._subscriptions is state.subscription_bus


# ---------------------------------------------------------------------------
# Tool error text
# ---------------------------------------------------------------------------


def test_add_tool_is_wrapped_to_keep_error_text():
    """2.x withholds a non-ToolError exception's text; the bridge's errors are the answer."""

    def probe() -> str:
        raise ValueError("No function at 0xdead")

    mcp.add_tool(probe, name=PROBE, structured_output=False)
    try:
        tool = mcp._tool_manager._tools[PROBE]
        assert getattr(tool.fn, "_ghidra_mcp_error_text", False)
        with pytest.raises(ToolError, match="No function at 0xdead"):
            asyncio.run(tool.run({}, None))
    finally:
        mcp._tool_manager._tools.pop(PROBE, None)


# ---------------------------------------------------------------------------
# End to end, both protocol eras
# ---------------------------------------------------------------------------


async def _session_probe(mode: str):
    def probe(fail: bool = False) -> str:
        if fail:
            raise RuntimeError("Ghidra said no")
        return "ok"

    mcp.add_tool(probe, name=PROBE, structured_output=False)
    try:
        async with Client(mcp, mode=mode, cache=None) as client:
            ok = await client.call_tool(PROBE, {})
            failed = await client.call_tool(PROBE, {"fail": True})
            tools = await client.list_tools()
            return client.server_capabilities, ok, failed, tools
    finally:
        mcp._tool_manager._tools.pop(PROBE, None)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_tool_error_text_reaches_the_client(mode):
    _caps, ok, failed, _tools = asyncio.run(_session_probe(mode))
    assert ok.is_error is False and ok.content[0].text == "ok"
    assert failed.is_error is True
    assert "Ghidra said no" in failed.content[0].text


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_tools_list_and_capabilities_in_each_era(mode):
    caps, _ok, _failed, tools = asyncio.run(_session_probe(mode))
    names = {t.name for t in tools.tools}
    assert {"list_instances", "connect_instance", PROBE} <= names
    assert caps.tools is not None
    assert caps.prompts is None, "no prompts are registered, so none may be advertised"
    if mode == "legacy":
        assert caps.tools.list_changed is True
        assert caps.resources.list_changed is True
        assert caps.resources.subscribe is True


def test_legacy_session_is_targeted_through_its_connection():
    """A handshake-era tools/list registers the Connection, not the per-request session."""
    seen = []

    original = state.remember_tools_changed_session

    def spy(session):
        seen.append(state.notification_target(session))
        return original(session)

    async def body():
        async with Client(mcp, mode="legacy", cache=None) as client:
            await client.list_tools()

    state.remember_tools_changed_session = spy
    try:
        asyncio.run(body())
    finally:
        state.remember_tools_changed_session = original
    assert seen and all(isinstance(t, Connection) for t in seen)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_response_size_guard_runs_in_each_era(mode, monkeypatch):
    """The guard is middleware: prove the SDK actually runs it on both dispatch paths."""
    from bridge_mcp_ghidra import protocol_safety

    monkeypatch.setattr(protocol_safety, "MAX_MCP_MESSAGE_BYTES", 2048)

    def probe() -> str:
        return "x" * 10_000

    async def body():
        mcp.add_tool(probe, name=PROBE, structured_output=False)
        try:
            async with Client(mcp, mode=mode, cache=None) as client:
                return await client.call_tool(PROBE, {})
        finally:
            mcp._tool_manager._tools.pop(PROBE, None)

    result = asyncio.run(body())
    assert result.is_error is True
    assert result.content[0].text == protocol_safety.OVERSIZED_RESULT_MESSAGE
