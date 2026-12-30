"""The MCPServer singleton, its capability hooks and its request middleware.

Built on the mcp 2.x SDK. Three things here replace 1.x monkey-patches with the
seams 2.x provides:

- ``tools/list`` is a low-level request handler registered through
  ``add_request_handler``, so capturing the caller for ``tools/list_changed``
  and optional pagination no longer wrap FastMCP's private decorator.
- The current request is published to a ContextVar by a ``Server.middleware``
  entry. 1.x kept a ``request_context`` ContextVar on the low-level server that
  resource functions and subscription handlers read; 2.x passes the context to
  handlers instead and has no such global, so the bridge keeps its own.
- The response-size guard is a middleware too (see ``protocol_safety``), so it
  covers every transport and both protocol eras instead of only the write
  streams ``Server.run`` happened to be handed.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
from dataclasses import dataclass
from typing import Any

from mcp import types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel.server import NotificationOptions
from mcp.server.mcpserver import Context, MCPServer  # noqa: F401  (Context re-exported)
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import create_model, model_validator

# `state` imports only from `config`, so this cannot cycle back through here.
from . import state as _state
from .protocol_safety import response_size_guard

# The MCP server singleton. All static and dynamically registered tools attach
# to this object. The subscription bus lives in `state` so worker threads can
# publish 2026-07-28 `subscriptions/listen` events without importing this module.
mcp = MCPServer("ghidra-mcp", subscriptions=_state.subscription_bus)

# The low-level server behind MCPServer. 2.x exposes no public accessor for it,
# and the bridge needs it for exactly three things: registering request handlers
# (`add_request_handler`, public on the low-level class), reading which handlers
# exist, and refining advertised capabilities. Every access goes through this
# name so a rename in the SDK breaks one line, and
# tests/unit/test_mcp_sdk_contract.py fails loudly if it does.
lowlevel = mcp._lowlevel_server


@dataclass
class TransportOptions:
    """Streamable-HTTP options the CLI sets before the transport app is built.

    1.x kept these on ``FastMCP.settings``; 2.x takes them as arguments to
    ``streamable_http_app()``. Capability advertisement and the subscription
    handlers also need ``stateless_http``, so it lives here rather than only in
    the call that builds the app.
    """

    json_response: bool = False
    stateless_http: bool = False
    # None lets the SDK choose: DNS-rebinding protection on for a loopback bind.
    transport_security: TransportSecuritySettings | None = None


transport_options = TransportOptions()


# ---------------------------------------------------------------------------
# Current request
# ---------------------------------------------------------------------------

_current_request: contextvars.ContextVar[ServerRequestContext[Any, Any] | None] = contextvars.ContextVar(
    "ghidra_mcp_current_request", default=None
)


def current_request() -> ServerRequestContext[Any, Any] | None:
    """The in-flight MCP request's context, or None outside a request."""
    return _current_request.get()


async def _request_context_middleware(ctx: ServerRequestContext[Any, Any], call_next):
    # Notifications carry no request id and no response stream; nothing reads
    # the current request for them, so they pass straight through.
    if ctx.request_id is None:
        return await call_next(ctx)
    _state.remember_server_loop()
    token = _current_request.set(ctx)
    try:
        return await call_next(ctx)
    finally:
        _current_request.reset(token)


# Appended after the SDK's own OpenTelemetry and request-state middleware, so
# both of these see the handler's wire-shaped result and the SDK still records
# a replaced oversized response in its span.
mcp.middleware.append(_request_context_middleware)
mcp.middleware.append(response_size_guard)


# ---------------------------------------------------------------------------
# Tool errors keep their text
# ---------------------------------------------------------------------------
#
# mcp 1.x turned any exception a tool raised into an isError result carrying the
# exception's message. 2.x does that only for `ToolError`; anything else is a
# "crash" whose text is withheld, so the model would read a bare
# "Error executing tool connect_instance" where it used to read "No Ghidra
# instance found for project 'x'". The bridge's failures are anticipated by
# construction — Ghidra's own error bodies, bad addresses, a project that is not
# open — and the message is the whole point of reporting them, so every tool is
# registered through a wrapper that re-raises a plain exception as ToolError with
# its text intact. MCPError (a protocol error) and cancellation pass through.

_sdk_add_tool = mcp.add_tool


def _preserve_error_text(fn):
    if getattr(fn, "_ghidra_mcp_error_text", False):
        return fn

    def _as_tool_error(exc: Exception) -> ToolError:
        return ToolError(str(exc) or type(exc).__name__)

    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except (ToolError, MCPError):
                raise
            except Exception as exc:
                raise _as_tool_error(exc) from exc

    else:

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except (ToolError, MCPError):
                raise
            except Exception as exc:
                raise _as_tool_error(exc) from exc

    wrapper._ghidra_mcp_error_text = True
    return wrapper


def _refuse_unknown_arguments(tool) -> None:
    """Make a call that names an argument `tool` does not have an error.

    The SDK's argument model ignores extra fields, so a misspelled argument was
    dropped and the call reported success (#721).
    """
    model = tool.fn_metadata.arg_model
    known = {field.alias or name for name, field in model.model_fields.items()}

    def check(cls, data):
        unknown = sorted(set(data) - known) if isinstance(data, dict) else []
        if unknown:
            valid = f"Valid parameters: {', '.join(sorted(known))}" if known else "It takes no parameters."
            raise ValueError(f"Unknown parameter(s) for {tool.name}: {', '.join(unknown)}. Nothing was done. {valid}")
        return data

    tool.fn_metadata.arg_model = create_model(
        model.__name__,
        __base__=model,
        __validators__={"refuse_unknown_arguments": model_validator(mode="before")(classmethod(check))},
    )
    tool.parameters = {**tool.parameters, "additionalProperties": False}


def _add_tool(fn, name=None, *args, **kwargs):
    fn = _preserve_error_text(fn)
    result = _sdk_add_tool(fn, name, *args, **kwargs)
    _refuse_unknown_arguments(mcp._tool_manager._tools[name or fn.__name__])
    return result


# MCPServer.tool() registers through self.add_tool, so this one assignment covers
# the decorator form, the static tools, the debugger and facade surfaces and the
# dynamically registered Ghidra tools alike.
mcp.add_tool = _add_tool


def is_modern(protocol_version: str | None) -> bool:
    """True for the 2026-07-28+ per-request-envelope protocol era."""
    return protocol_version in MODERN_PROTOCOL_VERSIONS


# ---------------------------------------------------------------------------
# Capabilities
# ---------------------------------------------------------------------------

_orig_get_capabilities = lowlevel.get_capabilities


def _get_capabilities(
    notification_options: NotificationOptions | None = None,
    experimental_capabilities: dict[str, dict[str, Any]] | None = None,
    extensions: dict[str, dict[str, Any]] | None = None,
    *,
    protocol_version: str | None = None,
) -> types.ServerCapabilities:
    """Advertise list_changed, and only the resource/prompt features that exist.

    ``create_initialization_options`` (the handshake era) and
    ``server/discover`` (2026-07-28) both derive capabilities here, so one hook
    covers both. The handshake era takes its ``listChanged`` flags from
    ``NotificationOptions``, which the SDK's own callers never set: without
    this the bridge would advertise ``listChanged: false`` and then send
    ``tools/list_changed`` anyway after every dynamic registration.
    """
    capabilities = _orig_get_capabilities(
        NotificationOptions(tools_changed=True, resources_changed=True),
        experimental_capabilities,
        extensions,
        protocol_version=protocol_version,
    )
    _adjust_capabilities(capabilities, protocol_version)
    return capabilities


def _adjust_capabilities(capabilities: types.ServerCapabilities, protocol_version: str | None = None) -> None:
    """Drop empty prompt/resource capabilities; gate ``subscribe`` on delivery.

    MCPServer registers list handlers for prompts and resources unconditionally,
    so a stock handshake claims both and then answers with empty arrays. Gate on
    emptiness for the whole capability. In the handshake era, ``subscribe`` is
    on only when a ``resources/subscribe`` handler is registered and the
    transport keeps a session to deliver ``resources/updated`` on. In the
    2026-07-28 era the SDK derives ``subscribe`` and ``listChanged`` from
    ``subscriptions/listen`` being served, which is the truth there, so they are
    left alone.
    """
    if not mcp._prompt_manager.list_prompts():
        capabilities.prompts = None
    resources = mcp._resource_manager.list_resources()
    templates = mcp._resource_manager.list_templates()
    if not resources and not templates:
        capabilities.resources = None
        return
    if is_modern(protocol_version):
        return
    if capabilities.resources is None:
        capabilities.resources = types.ResourcesCapability(subscribe=False, list_changed=True)
    else:
        capabilities.resources.list_changed = True
    subscribe_handler = lowlevel.get_request_handler("resources/subscribe") is not None
    capabilities.resources.subscribe = bool(subscribe_handler and not transport_options.stateless_http)


lowlevel.get_capabilities = _get_capabilities


# ---------------------------------------------------------------------------
# tools/list
# ---------------------------------------------------------------------------

_tools_page_size: int | None = None


def enable_tool_pagination(page_size: int) -> None:
    """Serve `tools/list` in pages of ``page_size``.

    Off unless asked for, and that is not timidity: pagination is optional in the
    spec, a client that ignores ``nextCursor`` sees only the first page, and this
    server exposes ~250 tools. Claude Code, for instance, has explicit cursor
    loops for ``resources/list`` and ``skills/list`` but none for ``tools/list``,
    so defaulting this on would hide most of the toolset from it. Turn it on for
    a client that cannot take a single ~100KB response (159 tools measured at
    98,834 bytes).

    The cursor is the last name returned, over a name-sorted list, rather than an
    index: the tool list is not fixed here — ``load_tool_group`` and a reconnect
    both rewrite it — and an index cursor would then skip or repeat entries.
    Resuming after a name works even if that tool has since been unloaded, so a
    stale cursor degrades to a correct continuation instead of an error.
    """
    global _tools_page_size
    if page_size < 1:
        raise ValueError(f"tools/list page size must be at least 1, got {page_size}")
    _tools_page_size = page_size


def disable_tool_pagination() -> None:
    """Serve the whole tool list in one response (the default)."""
    global _tools_page_size
    _tools_page_size = None


async def _handle_list_tools(
    ctx: ServerRequestContext[Any, Any], params: types.PaginatedRequestParams | None
) -> types.ListToolsResult:
    # Capture the client the first time it lists tools.
    #
    # Advertising listChanged is only half of it: something has to hold a
    # reference to the client so a background thread can actually send the
    # notification. That reference used to be captured only inside
    # connect_instance/load_tool_group/unload_tool_group/import_file, i.e. only
    # after the client called one of those tools -- which it never does when the
    # tools it wants are the ones still missing. tools/list is the one request
    # every MCP client issues right after connecting, so capturing here
    # guarantees a target exists before the auto-connect retry thread can succeed.
    _state.remember_tools_changed_session(ctx.session)
    tools = await mcp.list_tools()
    page_size = _tools_page_size
    if page_size is None:
        return types.ListToolsResult(tools=tools)
    tools = sorted(tools, key=lambda t: t.name)
    cursor = params.cursor if params else None
    if cursor:
        tools = [tool for tool in tools if tool.name > cursor]
    page = tools[:page_size]
    remaining = len(tools) > page_size
    return types.ListToolsResult(tools=page, next_cursor=page[-1].name if (page and remaining) else None)


lowlevel.add_request_handler("tools/list", types.PaginatedRequestParams, _handle_list_tools)
