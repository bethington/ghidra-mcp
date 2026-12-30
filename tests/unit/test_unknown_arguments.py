"""A tool call with an argument the tool does not have is refused, not trimmed.

The SDK's argument model ignores extra fields, so a misspelled or guessed name was dropped
before the bridge saw it: ``create_struct(category=...)`` put the struct in the wrong place and
reported success (#721). Facade mode already refused these; direct tools did not.

Driven through a real in-process client, because the drop happened inside the SDK.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "python"))

import bridge_mcp_ghidra  # noqa: E402,F401  (registers every static tool)
from bridge_mcp_ghidra import dispatch, registry, state  # noqa: E402
from bridge_mcp_ghidra.server import mcp  # noqa: E402
from mcp import Client  # noqa: E402

PROBE = "unknown_argument_probe"


@pytest.fixture
def sent(monkeypatch):
    """Register one Ghidra tool and record what the bridge sends for it."""
    calls: list[dict] = []

    def record(endpoint, data=None, query_params=None, **_):
        calls.append({**(data or {}), **(query_params or {})})
        return '{"status": "success"}'

    monkeypatch.setattr(dispatch, "dispatch_post", record)
    before = list(state._dynamic_tool_names)
    registry._register_tool_def(
        {
            "name": PROBE,
            "description": "probe",
            "endpoint": f"/{PROBE}",
            "http_method": "POST",
            "input_schema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "category_path": {"type": "string", "default": "", "aliases": ["folder_path"]},
                },
                "required": ["name"],
            },
        }
    )
    yield calls
    mcp._tool_manager._tools.pop(PROBE, None)
    state._dynamic_tool_names[:] = before


def _call(tool: str, arguments: dict):
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


def test_an_unknown_argument_is_refused_and_nothing_is_sent(sent):
    result = _call(PROBE, {"name": "Foo", "category": "/net"})

    assert result.is_error
    text = result.content[0].text
    assert "category" in text and "category_path" in text, text
    assert sent == []


def test_a_static_tool_refuses_one_too():
    result = _call("list_instances", {"projekt": "x"})

    assert result.is_error
    assert "projekt" in result.content[0].text


def test_declared_arguments_aliases_and_dry_run_still_pass(sent):
    result = _call(PROBE, {"name": "Foo", "folder_path": "/net", "dry_run": True})

    assert not result.is_error, result.content
    assert sent == [{"name": "Foo", "category_path": "/net", "dry_run": "true"}]


def test_the_schema_says_so(sent):
    async def run():
        async with Client(mcp) as client:
            return (await client.list_tools()).tools

    open_ended = [t.name for t in asyncio.run(run()) if t.input_schema.get("additionalProperties") is not False]
    assert open_ended == []
