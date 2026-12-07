"""Bridge-local guard on the size of MCP responses.

OpenCode's stdio reader stops at 10 MiB and drops the whole connection when a
single message exceeds it. A Ghidra result can be larger than that (a bulk
decompile, an unpaged listing), so responses are measured as they leave the
handler chain and an oversized one is replaced by an explicit error.

With mcp 1.x this wrapped the write stream handed to ``Server.run`` and also
replaced the SDK's request responders, because 1.28 answered requests after
they were cancelled. In 2.x a cancelled request is never answered by the SDK
itself (``JSONRPCDispatcher``: "the handler's eventual result or error is
dropped, not written"), so that half is gone. The size guard is now a
``Server.middleware`` entry: it sees every request on every transport and in
both protocol eras. A stream wrapper could not do that in 2.x, where a
2026-07-28 request is dispatched without the handshake-era ``Server.run``
loop the 1.x wrapper hooked.

What it does not cover: server-initiated notifications. The bridge's own are
a URI or an empty body, far below the limit, and a notification has no request
to fail.
"""

from __future__ import annotations

import json
from typing import Any

from mcp import types
from mcp.shared.exceptions import MCPError
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from .config import logger

# OpenCode's stdio reader stops at 10 MiB. Leave room for transport buffering;
# measure the serialized message, not text that JSON escaping can double.
MAX_MCP_MESSAGE_BYTES = 8 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024

OVERSIZED_RESULT_MESSAGE = (
    "Ghidra result exceeds the bridge's response size limit. "
    "Request a smaller page or narrower selection, or use a file export where available. "
    "The operation may already have completed in Ghidra and was not retried; "
    "verify its state before repeating a write. No partial result was returned."
)


def response_wire_size(request_id: Any, result: dict[str, Any]) -> int:
    """Bytes the JSON-RPC response carrying ``result`` occupies on the wire.

    Serialized the way the dispatcher writes it (compact, non-ASCII kept as
    UTF-8) plus one byte for the stdio newline framing, so escaping that
    doubles a string's length is counted rather than missed.
    """
    envelope = {"jsonrpc": "2.0", "id": request_id, "result": result}
    wire = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), default=str)
    return len(wire.encode("utf-8")) + 1


def oversized_tool_result(protocol_version: str | None) -> dict[str, Any]:
    """The ``tools/call`` result sent in place of an oversized one.

    A tool error rather than a JSON-RPC error: the call reached the tool and the
    model should read why it got nothing back. Returned in wire form because a
    middleware result bypasses the SDK's own serializer, so the 2026-07-28
    ``resultType`` it would have stamped is added here.
    """
    result = types.CallToolResult(
        content=[types.TextContent(type="text", text=OVERSIZED_RESULT_MESSAGE)],
        is_error=True,
    ).model_dump(by_alias=True, mode="json", exclude_none=True)
    if protocol_version in MODERN_PROTOCOL_VERSIONS:
        result["resultType"] = "complete"
    else:
        result.pop("resultType", None)
    return result


async def response_size_guard(ctx, call_next, limit: int | None = None):
    """``Server.middleware``: replace a response that would exceed the limit."""
    result = await call_next(ctx)
    if ctx.request_id is None or not isinstance(result, dict):
        return result
    cap = MAX_MCP_MESSAGE_BYTES if limit is None else limit
    size = response_wire_size(ctx.request_id, result)
    if size <= cap:
        return result
    logger.warning("Blocked oversized MCP response to %s (%d bytes; limit %d)", ctx.method, size, cap)
    if ctx.method == "tools/call":
        return oversized_tool_result(ctx.protocol_version)
    raise MCPError(code=types.INTERNAL_ERROR, message=OVERSIZED_RESULT_MESSAGE)
