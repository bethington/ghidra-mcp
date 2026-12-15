"""Protocol regressions exercised through a real bridge stdio subprocess."""

import asyncio
import json
import queue
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from mcp import types
from mcp.shared.exceptions import MCPError

from bridge_mcp_ghidra import transport
from bridge_mcp_ghidra.protocol_safety import response_size_guard, response_wire_size

_SERVER = r"""
import asyncio
from bridge_mcp_ghidra.server import Context, mcp

@mcp.tool(structured_output=False)
def payload(character: str, count: int, fail: bool = False) -> str:
    text = character * count
    if fail:
        raise ValueError(text)
    return text

@mcp.tool(structured_output=False)
async def slow(ctx: Context) -> str:
    await ctx.session.send_log_message(level="info", data="slow started")
    await asyncio.sleep(60)
    return "finished"

mcp.run(transport="stdio")
"""


class StdioPeer:
    def __init__(self):
        self.process = subprocess.Popen(
            [sys.executable, "-c", _SERVER],
            cwd=Path(__file__).resolve().parents[2],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.messages = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.messages.put((len(line), json.loads(line)))

    def send(self, **message):
        self.process.stdin.write((json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode())
        self.process.stdin.flush()

    def receive(self):
        return self.messages.get(timeout=10)

    def ping(self, request_id=99):
        self.send(id=request_id, method="ping")
        _, response = self.receive()
        assert response == {"jsonrpc": "2.0", "id": request_id, "result": {}}

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=10)
        self.reader.join(timeout=2)
        self.process.stdin.close()
        self.process.stdout.close()


@pytest.fixture
def peer():
    client = StdioPeer()
    try:
        client.send(
            id=1,
            method="initialize",
            params={
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "protocol-safety-test", "version": "1"},
            },
        )
        _, response = client.receive()
        assert response["id"] == 1 and "result" in response
        client.send(method="notifications/initialized")
        yield client
    finally:
        client.close()


@pytest.mark.parametrize(
    "character,count,fail",
    [
        ("x", 11 * 1024 * 1024, False),
        ('"', 6 * 1024 * 1024, False),
        ("😀", 3 * 1024 * 1024, False),
        ("x", 11 * 1024 * 1024, True),
    ],
)
def test_oversized_tool_result_is_small_error_and_session_survives(peer, character, count, fail):
    peer.send(
        id=2,
        method="tools/call",
        params={
            "name": "payload",
            "arguments": {"character": character, "count": count, "fail": fail},
        },
    )
    size, response = peer.receive()
    assert size < 10 * 1024 * 1024
    assert response["id"] == 2
    assert response["result"]["isError"] is True
    assert "not retried" in response["result"]["content"][0]["text"]
    peer.ping()


def test_small_result_is_unchanged(peer):
    text = 'hello "世界"\n'
    peer.send(
        id=2,
        method="tools/call",
        params={
            "name": "payload",
            "arguments": {"character": text, "count": 2},
        },
    )
    _, response = peer.receive()
    assert response["result"] == {"content": [{"type": "text", "text": text * 2}], "isError": False}
    peer.ping()


def test_cancelled_request_has_no_response_and_session_survives(peer):
    peer.send(id=2, method="tools/call", params={"name": "slow", "arguments": {}})
    _, started = peer.receive()
    assert started["method"] == "notifications/message"
    peer.send(method="notifications/cancelled", params={"requestId": 2, "reason": "test"})
    peer.ping()
    peer.send(method="notifications/cancelled", params={"requestId": 2})
    peer.send(method="notifications/cancelled", params={"requestId": "unknown"})
    peer.ping(100)


class _Ctx:
    """The fields of ``ServerRequestContext`` the size guard reads."""

    def __init__(self, method="tools/call", request_id="request-123", protocol_version="2025-11-25"):
        self.method = method
        self.request_id = request_id
        self.protocol_version = protocol_version


def _run_guard(result, limit, **ctx):
    async def call_next(_ctx):
        return result

    return asyncio.run(response_size_guard(_Ctx(**ctx), call_next, limit=limit))


@pytest.mark.parametrize("text", ['"\\\n' * 100, "😀世界" * 100])
def test_guard_checks_exact_serialized_boundary(text):
    """The limit is the serialized JSON-RPC line, escaping and UTF-8 included."""
    result = {"content": [{"type": "text", "text": text}], "isError": False}
    envelope = {"jsonrpc": "2.0", "id": "request-123", "result": result}
    size = len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
    assert response_wire_size("request-123", result) == size
    assert _run_guard(result, limit=size) is result
    guarded = _run_guard(result, limit=size - 1)
    assert guarded["isError"] is True
    assert "not retried" in guarded["content"][0]["text"]


@pytest.mark.parametrize(
    "protocol_version,result_type",
    [("2025-11-25", None), ("2026-07-28", "complete")],
)
def test_oversized_tool_result_matches_each_protocol_era(protocol_version, result_type):
    """A middleware result skips the SDK serializer, so the modern ``resultType`` is added here."""
    guarded = _run_guard({"content": [{"type": "text", "text": "x" * 5000}]}, 1000, protocol_version=protocol_version)
    assert guarded.get("resultType") == result_type
    assert guarded["isError"] is True


def test_non_tool_response_is_bounded_as_a_protocol_error():
    with pytest.raises(MCPError) as raised:
        _run_guard({"tools": ["x" * 10000]}, 1000, method="tools/list")
    assert raised.value.error.code == types.INTERNAL_ERROR
    assert len(raised.value.error.message) < 1000


def test_notification_passes_through_untouched():
    """No request id means no response to replace."""
    result = {"data": "x" * 10000}
    assert _run_guard(result, 1000, request_id=None) is result


def test_guard_is_installed_on_the_bridge_server():
    from bridge_mcp_ghidra.server import mcp

    assert response_size_guard in mcp.middleware


@pytest.mark.parametrize("declared_length", [100, None])
def test_http_buffer_limit_closes_connection(declared_length):
    connection = Mock()
    response = connection.getresponse.return_value
    response.length = declared_length
    response.read.return_value = b"x" * 11
    with patch.object(transport, "MAX_HTTP_RESPONSE_BYTES", 10):
        with pytest.raises(transport.ResponseTooLargeError):
            transport._request_over_connection(connection, "POST", "/write", None, {})
    connection.close.assert_called_once()
    if declared_length is None:
        response.read.assert_called_once_with(11)
    else:
        response.read.assert_not_called()


def test_short_http_body_remains_outcome_unknown():
    connection = Mock()
    response = connection.getresponse.return_value
    response.length = 20
    response.read.return_value = b"partial"
    with pytest.raises(transport.RequestOutcomeUnknownError):
        transport._request_over_connection(connection, "POST", "/write", None, {})
    connection.close.assert_called_once()
