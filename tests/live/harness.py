"""One private headless server for a test module, driven through the real bridge.

Nothing here can reach a Ghidra you have open. The server is started from this checkout's
build output by ``tools/run_headless_for_tests.py`` (own settings, project, socket directory
and port), and the bridge is pinned to its URL: without ``GHIDRA_MCP_PIN_URL`` the bridge
prefers a local Ghidra's socket, and these tests write.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from tests.conformance.mcp_client import ToolResult, bridge_transport
from tools import run_headless_for_tests as headless

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCHMARK = REPO_ROOT / "tests" / "fixtures" / "benchmark"
PROGRAM = "/Benchmark.dll"
BINARIES = ("Benchmark.dll", "BenchmarkDebug.exe")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LiveServer:
    """A running server plus a bridge connected to it. Use as a context manager."""

    def __init__(self, ghidra_path: str):
        self.ghidra_path = ghidra_path
        self.scratch = Path(tempfile.mkdtemp(prefix="ghidra-mcp-live-"))
        self.binary = BENCHMARK / BINARIES[0]
        self.url = ""
        self.bridge = None

    def __enter__(self) -> "LiveServer":
        port = _free_port()
        args = ["start", "--ghidra-path", self.ghidra_path, "--scratch", str(self.scratch),
                "--port", str(port)]
        for name in BINARIES:
            args += ["--import", str(BENCHMARK / name)]
        try:
            if headless.main(args) != 0:
                raise RuntimeError("the headless server did not start; its log tail is on stderr")
            self.url = f"http://127.0.0.1:{port}"
            kind = self.http("GET", "/check_connection").get("server_kind")
            if kind != "headless":
                raise RuntimeError(f"{self.url} is a {kind!r} server; refusing to write to it")
            self.connect_bridge()
            # An import leaves analysis state in memory that a saved program does not have.
            # Start every test from a program opened from disk, as a user's is.
            for name in BINARIES:
                self.reopen("/" + name)
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def reopen(self, program: str) -> None:
        """Close without saving and open again: every unsaved edit is gone."""
        self.ok("close_program", name=program, save=False)
        self.ok("open_program", path=program)

    def connect_bridge(self) -> None:
        self.bridge = bridge_transport(str(REPO_ROOT), ghidra_url=self.url)
        self.bridge.env["GHIDRA_MCP_PIN_URL"] = "1"
        self.bridge.start()

    def __exit__(self, *exc) -> None:
        if self.bridge is not None:
            self.bridge.stop()
        if headless.main(["stop", "--scratch", str(self.scratch)]) == 0:
            shutil.rmtree(self.scratch, ignore_errors=True)

    # ------------------------------------------------------------------ calls

    def call(self, tool: str, **args: Any) -> ToolResult:
        """Call a tool as an MCP client does: through the bridge."""
        return self.bridge.call_tool(tool, args, timeout=120)

    def ok(self, tool: str, **args: Any) -> dict[str, Any]:
        """Call a tool that must succeed, and return its JSON object."""
        result = self.call(tool, **args)
        body = result.json()
        assert not result.is_error and isinstance(body, dict) and not body.get("error"), (
            f"{tool}({args}) failed: {result.text[:600]}")
        return body

    def http(self, method: str, path: str, **params: Any) -> dict[str, Any]:
        """Read the server directly, so an observation does not depend on the bridge."""
        url = self.url + path + ("?" + urllib.parse.urlencode(params) if params else "")
        request = urllib.request.Request(url, method=method)
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.loads(response.read().decode("utf-8"))

    def change_token(self, program: str = PROGRAM) -> str:
        """The program's change token. Moves on every database change, never on a read."""
        return self.http("GET", "/get_change_token", program=program)["token"]


def ghidra_path() -> str | None:
    return os.environ.get("GHIDRA_INSTALL_DIR") or None
