"""MCP resource subscriptions and invalidation emit helpers.

Commit 5 wires subscribe/unsubscribe and the capability flags. Commit 6 hooks
writes to call :func:`emit_resource_updated` / :func:`emit_resource_list_changed`.
Nothing here talks to Ghidra — it only tracks which clients already know a URI
and how to reach them over the active transport.

Two protocol eras are served at once (mcp 2.x is dual-era):

- Handshake-era clients (2025-11-25 and earlier) call ``resources/subscribe``
  and receive ``notifications/resources/updated`` on their connection. They are
  tracked in ``state``'s interest registry, keyed on their Connection.
- 2026-07-28 clients open a ``subscriptions/listen`` stream naming the URIs they
  want. MCPServer serves those streams from ``state.subscription_bus``, which
  filters per stream, so every change is also published there unconditionally.
"""

from __future__ import annotations

from mcp import types
from mcp.shared.exceptions import MCPError

from . import state
from .config import logger
from .server import current_request, lowlevel, transport_options


def _current_session():
    """Session for the in-flight MCP request, or None outside a request."""
    ctx = current_request()
    return ctx.session if ctx is not None else None


def _current_request_id():
    ctx = current_request()
    return ctx.request_id if ctx is not None else None


def note_resource_read(uri: str) -> None:
    """Record that the current client has read ``uri`` (cache interest)."""
    session = _current_session()
    if session is None:
        return
    state.remember_resource_interest(session, uri=str(uri), read=True)
    from . import change_poller

    change_poller.kick()


def _subscriptions_supported() -> bool:
    """False under ``--stateless-http``: there is no session to hang a sub on."""
    return not transport_options.stateless_http


async def _on_subscribe(ctx, params: types.SubscribeRequestParams) -> types.EmptyResult:
    if not _subscriptions_supported():
        raise MCPError(
            code=types.INVALID_REQUEST,
            message="resources/subscribe is unavailable under --stateless-http "
            "(no durable session to deliver resources/updated on)",
        )
    if state.notification_target(ctx.session) is None:
        # Unreachable on the wire: the SDK refuses resources/subscribe on a
        # 2026-07-28 connection before dispatch. Kept so a direct call cannot
        # record a subscription nothing would ever deliver.
        raise MCPError(
            code=types.INVALID_REQUEST,
            message="resources/subscribe requires a handshake-era session; use subscriptions/listen",
        )
    state.remember_resource_interest(ctx.session, uri=str(params.uri), subscribed=True)
    logger.debug("Resource subscribed: %s", params.uri)
    from . import change_poller

    change_poller.kick()
    return types.EmptyResult()


async def _on_unsubscribe(ctx, params: types.UnsubscribeRequestParams) -> types.EmptyResult:
    state.forget_resource_subscription(ctx.session, str(params.uri))
    logger.debug("Resource unsubscribed: %s", params.uri)
    return types.EmptyResult()


lowlevel.add_request_handler("resources/subscribe", types.SubscribeRequestParams, _on_subscribe)
lowlevel.add_request_handler("resources/unsubscribe", types.UnsubscribeRequestParams, _on_unsubscribe)


def _is_current_client(target) -> bool:
    session = _current_session()
    return session is not None and state.notification_target(session) is target


async def _send(target, notification, related_request_id) -> None:
    """Send to one client, riding the current request's stream when it is theirs.

    The request-scoped channel matters on streamable HTTP: a notification sent
    without it goes to the standalone GET stream, which a POST-only client never
    opens (the same trap as progress). It is only correct for the client that
    made the current request — routing another client's notice onto this
    request's stream would deliver it to the wrong peer — so every other client
    gets its connection's standalone channel.
    """
    if related_request_id is not None and _is_current_client(target):
        await _current_session().send_notification(notification, related_request_id=related_request_id)
        return
    if state.is_connection(target):  # typed send_* methods there take no notification object
        data = notification.model_dump(by_alias=True, mode="json", exclude_none=True)
        await target.notify(data["method"], data.get("params"))
        return
    await target.send_notification(notification)


async def _send_updated(target, uri: str, related_request_id) -> None:
    notification = types.ResourceUpdatedNotification(params=types.ResourceUpdatedNotificationParams(uri=uri))
    await _send(target, notification, related_request_id)


async def _send_list_changed(target, related_request_id) -> None:
    await _send(target, types.ResourceListChangedNotification(), related_request_id)


async def emit_resource_updated(
    uri: str,
    *,
    related_request_id=None,
    only_known: bool = True,
) -> int:
    """Notify interested clients that ``uri``'s body changed.

    Returns the number of handshake-era clients successfully notified (listen
    streams are published to as well, and filter for themselves). When called
    inside a tool handler on streamable-HTTP, pass ``related_request_id``
    (usually the tool request's id) so the notification rides that POST's SSE
    stream.
    """
    uri_s = str(uri)
    rid = related_request_id if related_request_id is not None else _current_request_id()
    targets = state.iter_resource_interest(uri=uri_s if only_known else None)
    sent = 0
    for _loop, target, _entry in targets:
        try:
            await _send_updated(target, uri_s, rid)
            sent += 1
        except Exception as e:
            logger.debug("resources/updated to client failed: %s", e)
            state.drop_resource_interest(target)
    await state.publish_event(state.resource_updated_event(uri_s))
    return sent


async def emit_resource_list_changed(*, related_request_id=None) -> int:
    """Tell interested clients to re-fetch ``resources/list`` / templates."""
    rid = related_request_id if related_request_id is not None else _current_request_id()
    # Any client that has touched a resource cares about listing churn (rename
    # of an index row, new program, etc.).
    targets = state.iter_resource_interest()
    sent = 0
    for _loop, target, _entry in targets:
        try:
            await _send_list_changed(target, rid)
            sent += 1
        except Exception as e:
            logger.debug("resources/list_changed to client failed: %s", e)
            state.drop_resource_interest(target)
    await state.publish_event(state.resources_list_changed_event())
    return sent


def notify_resource_updated_from_worker(uri: str) -> int:
    """Worker-thread variant for the change-token poller (no request to hitch to)."""
    uri_s = str(uri)
    sent = 0
    for loop, target, _entry in state.iter_resource_interest(uri=uri_s):
        ok = state.schedule_on_session_loop(loop, _send_updated(target, uri_s, None))
        if ok:
            sent += 1
        else:
            state.drop_resource_interest(target)
    state.publish_event_from_worker(state.resource_updated_event(uri_s))
    return sent


def notify_resource_list_changed_from_worker() -> int:
    sent = 0
    for loop, target, _entry in state.iter_resource_interest():
        ok = state.schedule_on_session_loop(loop, _send_list_changed(target, None))
        if ok:
            sent += 1
        else:
            state.drop_resource_interest(target)
    state.publish_event_from_worker(state.resources_list_changed_event())
    return sent
