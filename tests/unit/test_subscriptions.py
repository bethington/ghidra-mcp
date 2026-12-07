"""Unit tests for resource subscription bookkeeping and capability flags."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "python"))

from mcp import types  # noqa: E402
from mcp.server.connection import Connection  # noqa: E402
from mcp.shared.exceptions import MCPError  # noqa: E402

from bridge_mcp_ghidra import server, state  # noqa: E402
from bridge_mcp_ghidra.server import lowlevel, mcp, transport_options  # noqa: E402
import bridge_mcp_ghidra.resources  # noqa: F401,E402
import bridge_mcp_ghidra.subscriptions as subscriptions  # noqa: E402


def _run(coro):
    return asyncio.run(coro)


class _Session:
    """Plain instance that supports weakrefs (unlike ``object()``)."""

    pass


class TestResourceInterestBookkeeping(unittest.TestCase):
    def setUp(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()

    def tearDown(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()

    def test_remember_read_and_subscribe_are_tracked_separately(self):
        session = _Session()

        async def body():
            state.remember_resource_interest(
                session, uri="ghidra://function/ls/001f4000", read=True
            )
            state.remember_resource_interest(
                session, uri="ghidra://programs", subscribed=True
            )
            known = state.known_resource_uris(session)
            self.assertEqual(
                known,
                {"ghidra://function/ls/001f4000", "ghidra://programs"},
            )
            entry = state._resource_interest[id(session)]
            self.assertIn("ghidra://programs", entry.subscribed_uris)
            self.assertNotIn("ghidra://programs", entry.read_uris)
            state.forget_resource_subscription(session, "ghidra://programs")
            self.assertNotIn("ghidra://programs", entry.subscribed_uris)
            # Read interest survives unsubscribe.
            self.assertIn("ghidra://function/ls/001f4000", entry.read_uris)

        _run(body())

    def test_iter_filters_to_known_uri(self):
        session_a = _Session()
        session_b = _Session()

        async def body():
            state.remember_resource_interest(
                session_a, uri="ghidra://function/ls/aa", read=True
            )
            state.remember_resource_interest(
                session_b, uri="ghidra://function/ls/bb", read=True
            )
            hits = state.iter_resource_interest(uri="ghidra://function/ls/aa")
            self.assertEqual(len(hits), 1)
            self.assertIs(hits[0][1], session_a)

        _run(body())

    def test_weakref_drops_dead_session(self):
        async def body():
            session = _Session()
            state.remember_resource_interest(
                session, uri="ghidra://programs", read=True
            )
            self.assertEqual(len(state._resource_interest), 1)
            del session
            import gc

            gc.collect()
            self.assertEqual(len(state._resource_interest), 0)

        _run(body())


class TestCapabilityPatch(unittest.TestCase):
    """Capabilities come from the ``get_capabilities`` hook, in both protocol eras."""

    def tearDown(self):
        transport_options.stateless_http = False

    def test_handshake_era_advertises_subscribe_and_list_changed(self):
        transport_options.stateless_http = False
        caps = lowlevel.get_capabilities(protocol_version="2025-11-25")
        self.assertIsNotNone(caps.resources)
        self.assertTrue(caps.resources.subscribe)
        self.assertTrue(caps.resources.list_changed)
        self.assertTrue(caps.tools.list_changed)
        self.assertIsNotNone(lowlevel.get_request_handler("resources/subscribe"))
        self.assertIsNotNone(lowlevel.get_request_handler("resources/unsubscribe"))

    def test_initialize_options_carry_the_same_capabilities(self):
        """``create_initialization_options`` is what the handshake actually sends."""
        caps = lowlevel.create_initialization_options().capabilities
        self.assertTrue(caps.tools.list_changed)
        self.assertTrue(caps.resources.list_changed)

    def test_stateless_disables_subscribe_flag(self):
        transport_options.stateless_http = True
        caps = lowlevel.get_capabilities(protocol_version="2025-11-25")
        self.assertFalse(caps.resources.subscribe)
        self.assertTrue(caps.resources.list_changed)

    def test_modern_era_is_left_to_the_sdk(self):
        """2026-07-28 derives subscribe/listChanged from subscriptions/listen being served."""
        caps = lowlevel.get_capabilities(protocol_version="2026-07-28")
        self.assertIsNotNone(caps.resources)

    def test_no_prompts_capability_without_prompts(self):
        self.assertIsNone(lowlevel.get_capabilities(protocol_version="2025-11-25").prompts)


class _Ctx:
    def __init__(self, session):
        self.session = session


class TestSubscribeHandlers(unittest.TestCase):
    def setUp(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()
        transport_options.stateless_http = False

    def tearDown(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()
        transport_options.stateless_http = False
        from bridge_mcp_ghidra import change_poller

        change_poller.stop()

    def test_subscribe_records_interest(self):
        session = _Session()

        async def body():
            with patch("bridge_mcp_ghidra.change_poller.kick"):
                await subscriptions._on_subscribe(
                    _Ctx(session), types.SubscribeRequestParams(uri="ghidra://function/ls/001f4000")
                )
            entry = state._resource_interest[id(session)]
            self.assertIn("ghidra://function/ls/001f4000", entry.subscribed_uris)

        _run(body())

    def test_unsubscribe_forgets_interest(self):
        session = _Session()

        async def body():
            with patch("bridge_mcp_ghidra.change_poller.kick"):
                await subscriptions._on_subscribe(_Ctx(session), types.SubscribeRequestParams(uri="ghidra://programs"))
            await subscriptions._on_unsubscribe(_Ctx(session), types.UnsubscribeRequestParams(uri="ghidra://programs"))
            entry = state._resource_interest[id(session)]
            self.assertNotIn("ghidra://programs", entry.subscribed_uris)

        _run(body())

    def test_subscribe_refused_when_stateless(self):
        transport_options.stateless_http = True

        async def body():
            with self.assertRaises(MCPError):
                await subscriptions._on_subscribe(_Ctx(_Session()), types.SubscribeRequestParams(uri="ghidra://programs"))

        _run(body())

    def test_subscribe_refused_for_a_modern_session(self):
        """Nothing would deliver it: modern clients use subscriptions/listen."""
        session = _Session()
        session.protocol_version = "2026-07-28"

        async def body():
            with self.assertRaises(MCPError):
                await subscriptions._on_subscribe(_Ctx(session), types.SubscribeRequestParams(uri="ghidra://programs"))
            self.assertEqual(len(state._resource_interest), 0)

        _run(body())


class TestNotificationTarget(unittest.TestCase):
    """A handshake-era client is keyed on its Connection; a modern one is not tracked."""

    def test_modern_session_has_no_target(self):
        session = _Session()
        session.protocol_version = "2026-07-28"
        self.assertIsNone(state.notification_target(session))

    def test_session_without_connection_is_its_own_target(self):
        session = _Session()
        self.assertIs(state.notification_target(session), session)

    def test_mock_session_is_not_mistaken_for_a_connection(self):
        """A MagicMock answers ``_connection``; the type check must not be fooled."""
        session = MagicMock()
        self.assertIs(state.notification_target(session), session)
        self.assertFalse(state.is_connection(session._connection))

    def test_real_session_resolves_to_its_connection(self):
        conn = MagicMock(spec=Connection)
        session = _Session()
        session.protocol_version = "2025-11-25"
        session._connection = conn
        self.assertIs(state.notification_target(session), conn)

    def test_connection_target_is_sent_with_notify(self):
        conn = MagicMock(spec=Connection)
        conn.notify = AsyncMock()

        async def body():
            await subscriptions._send_updated(conn, "ghidra://programs", None)

        _run(body())
        conn.notify.assert_awaited_once_with("notifications/resources/updated", {"uri": "ghidra://programs"})


class TestSubscriptionBus(unittest.TestCase):
    """Every change is also published for 2026-07-28 ``subscriptions/listen`` streams."""

    def setUp(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()

    def test_emit_resource_updated_publishes_to_the_bus(self):
        with patch.object(state.subscription_bus, "publish", new=AsyncMock()) as publish:
            _run(subscriptions.emit_resource_updated("ghidra://programs"))
        event = publish.await_args.args[0]
        self.assertEqual(event, state.resource_updated_event("ghidra://programs"))

    def test_emit_list_changed_publishes_to_the_bus(self):
        with patch.object(state.subscription_bus, "publish", new=AsyncMock()) as publish:
            _run(subscriptions.emit_resource_list_changed())
        self.assertEqual(publish.await_args.args[0], state.resources_list_changed_event())

    def test_publish_failure_never_reaches_the_caller(self):
        with patch.object(state.subscription_bus, "publish", new=AsyncMock(side_effect=RuntimeError("boom"))):
            self.assertEqual(_run(subscriptions.emit_resource_updated("ghidra://programs")), 0)

    def test_bus_is_the_one_mcpserver_serves(self):
        self.assertIs(mcp._subscriptions, state.subscription_bus)


class TestEmitUpdated(unittest.TestCase):
    def setUp(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()

    def tearDown(self):
        with state._resource_interest_lock:
            state._resource_interest.clear()

    def test_emit_uses_related_request_id_and_skips_unknown_uris(self):
        session = MagicMock(spec=["send_notification"])
        session.send_notification = AsyncMock()

        async def body():
            state.remember_resource_interest(
                session, uri="ghidra://function/ls/known", read=True
            )
            # The request-scoped channel is only correct for the client that
            # made the current request, so that request must be this session's.
            token = server._current_request.set(SimpleNamespace(session=session, request_id="req-1"))
            try:
                n = await subscriptions.emit_resource_updated(
                    "ghidra://function/ls/known",
                    related_request_id="req-1",
                )
            finally:
                server._current_request.reset(token)
            self.assertEqual(n, 1)
            session.send_notification.assert_awaited()
            kwargs = session.send_notification.await_args.kwargs
            self.assertEqual(kwargs.get("related_request_id"), "req-1")

            session.send_notification.reset_mock()
            n2 = await subscriptions.emit_resource_updated(
                "ghidra://function/ls/unknown",
                related_request_id="req-2",
            )
            self.assertEqual(n2, 0)
            session.send_notification.assert_not_awaited()

        _run(body())

    def test_another_clients_notice_never_rides_this_request(self):
        """Routing B's notice onto A's request stream would deliver it to A."""
        mine = MagicMock(spec=["send_notification"])
        theirs = MagicMock(spec=["send_notification"])
        theirs.send_notification = AsyncMock()

        async def body():
            state.remember_resource_interest(theirs, uri="ghidra://programs", read=True)
            token = server._current_request.set(SimpleNamespace(session=mine, request_id="req-a"))
            try:
                await subscriptions.emit_resource_updated("ghidra://programs", related_request_id="req-a")
            finally:
                server._current_request.reset(token)

        _run(body())
        theirs.send_notification.assert_awaited_once()
        self.assertNotIn("related_request_id", theirs.send_notification.await_args.kwargs)

    def test_emit_sends_zero_for_unread_uri_when_only_known(self):
        """Unread URIs get zero notifications under only_known=True.

        This is deliberate, not a gap: resources/updated exists to invalidate
        a cached resources/read. A URI no session has read has nothing to
        invalidate, so fan-out is wasted work and trains clients to treat
        push as discovery. only_known=True is the default; flipping it to
        notify every connected session about unread checkout/function URIs
        would look like a "fix" and silently reintroduce notification
        storms. Reading a URI registers interest and kicks the poller —
        that is the discovery path.
        """
        session = MagicMock(spec=["send_notification"])
        session.send_notification = AsyncMock()

        async def body():
            # Interest in an unrelated URI must not leak notifications to
            # an unread checkout URI.
            state.remember_resource_interest(
                session, uri="ghidra://programs", read=True
            )
            n = await subscriptions.emit_resource_updated(
                "ghidra://decompile-tree/tree_unread",
                only_known=True,
            )
            self.assertEqual(n, 0)
            session.send_notification.assert_not_awaited()

        _run(body())


if __name__ == "__main__":
    unittest.main()
