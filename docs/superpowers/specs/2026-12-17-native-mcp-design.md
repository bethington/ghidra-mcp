# Native MCP in Ghidra (#114) — design

Status: draft for approval · Target: 8.0 · Issue: #114 · Date: 2026-12-17

## Why

End users should not have to install Python to use Ghidra MCP. Today every
MCP client reaches Ghidra through the Python bridge (`bridge_mcp_ghidra`,
~8,200 lines in 22 modules), so a working setup needs a Python interpreter,
`uv` or `pip`, and the bridge wheel, on top of Ghidra itself. That is the one
reason for this work (decided by Ben, 2026-12-17). Lower latency or a smaller
Docker setup may follow, but they are not what this is for and do not decide
any trade-off below.

Every end user already has a JDK: Ghidra 12.2 requires Java 25. Java is the
runtime the replacement can rely on.

## Goals

- An end user installs the Ghidra extension and points an MCP client at it,
  with nothing else to install.
- It works for the **GUI plugin** and the **headless server** alike. Most end
  users run the GUI plugin, so a headless-only answer would miss the goal (this
  is a change from #114's "headless first").
- It works with clients that can only start a local process (stdio) and with
  clients that can connect to a URL (Streamable HTTP).
- The Python bridge is **removed in 8.0** (decided by Ben, 2026-12-17), once
  the native server passes the gate below. One MCP implementation, no Python
  in the product.
- Same tool surface, same results: the #553 conformance corpus
  (`tests/conformance/`) passes against the native server with no snapshot
  drift other than differences reviewed and accepted one by one.

## Non-goals

- Changing the plain HTTP API on :8089 or the UDS socket (kept, decided by
  Ben). #114 promised publicly that it stays; it is generated from the same
  annotations as the MCP tools, so it costs almost nothing; and fun-doc, the
  integration suite, the deploy/release regression tier and its evidence gate,
  `tools/` scripts and the Docker healthcheck all depend on it.
- New tools or changed tool behaviour. This moves where MCP is spoken, nothing
  else.
- Lower latency as a requirement.

## Anti-goals (would make this a failure even if it works)

- A native server that silently behaves differently from the bridge: a missing
  guard, a dropped resource notification, a different error shape. The corpus
  diff is the gate precisely because a reimplementation breaks what nobody
  wrote down.
- A new dependency stack inside Ghidra's JVM that clashes with what Ghidra
  ships (see Constraints).
- A launcher that needs its own install step, or its own JRE.
- Weaker security than the bridge on any transport.

## Constraints

- Java 25, Ghidra 12.2. Both servers share one HTTP stack today:
  `McpHttpServer` (JDK `com.sun.net.httpserver` on TCP 8089 with fallback
  through the next ports, plus a Unix socket `ghidra-<pid>.sock`). The native
  endpoint must live there so GUI and headless get it from one code path.
- Ghidra bundles Gson and slf4j 1.7.25, and no Jackson. The extension's own
  `lib/` must not drag in libraries that collide with those.
- The official Java MCP SDK (2.2.1, 2026-12-10) does not fit:
  - its HTTP transports need a Jakarta Servlet container (Jetty); it has no
    `com.sun.net.httpserver` transport (SDK issue #1386);
  - it requires Jackson and slf4j 2.x;
  - its stable server stops at protocol 2025-11-25, and 2026-07-28 is in a
    separate server whose API may change until 3.0;
  - it has no `tools/list` pagination and no cancellation handling, both of
    which the bridge has today.
- The conformance harness already expects this endpoint: `mcp_client.py` has a
  stub `StreamableHttpTransport` and the README names the Java-native `/mcp`
  endpoint as the planned second target. Its client only speaks protocol
  `2024-11-05`, in full (non-lazy) mode, while the bridge also serves the
  2026-07-28 per-request protocol (`protocol_safety.py`, `server.py`).

## Approaches considered

1. **Native `/mcp` in `McpHttpServer` plus a small Java stdio launcher.**
   *Chosen.* Real native MCP for GUI and headless; every client works; the
   launcher runs on the JDK the user already has. Cost: the bridge's behaviour
   is rebuilt in Java, which is large and is why the corpus gate exists.
2. **Native `/mcp` only, no launcher.** Less to build, but only clients that
   can reach a local HTTP server without an extra tool would work. Not
   verified for Claude Desktop or Cursor, so it risks leaving those users
   needing a helper again, which defeats the goal.
3. **Ship the Python bridge as standalone per-platform executables**
   (PyInstaller or a bundled uv Python). Meets the goal with no rewrite, but it
   is not native MCP, adds three platform builds to sign and release, and
   unsigned PyInstaller executables are commonly flagged by Windows antivirus.
   Kept as the fallback if approach 1 stalls.

## Design

### Shape

```text
MCP client ──stdio──▶ ghidra-mcp-stdio.jar ──HTTP (UDS or TCP)──▶ /mcp ┐
MCP client ──Streamable HTTP─────────────────────────────────────▶ /mcp ┤ McpHttpServer
scripts, fun-doc ──plain HTTP────────────────────────────────▶ /<tool> ┘ (GUI or headless)
```

### Server side: the `/mcp` endpoint (in Ghidra's JVM)

- A new route on `McpHttpServer`, served on both TCP and the Unix socket and
  behind the same auth guard as every other route.
- MCP's JSON-RPC and the Streamable HTTP transport are **written by hand on the
  existing HTTP server with Gson** rather than taken from the Java SDK (my
  call, for the reasons under Constraints). The protocol surface the bridge
  uses is small: `initialize`, `ping`, `tools/list` (paginated), `tools/call`,
  `resources/*` including subscribe, `notifications/*`, cancellation and
  progress.
- Tools come from the same `AnnotationScanner` that already builds
  `/mcp/schema`, so `/mcp` and the plain routes cannot drift apart. A
  `tools/call` dispatches in-process to the same handler the plain route uses;
  no HTTP round trip.
- Everything the bridge does today on the server's behalf moves here. The
  bridge module that does it today is the specification, and its unit tests
  are the first source of Java test cases:

  | Behaviour | Bridge module today |
  | --- | --- |
  | Lazy tool groups, `list_tool_groups` / `load_tool_group` / `unload_tool_group`, `tools/list_changed` | `registry.py`, `static_tools.py` |
  | Facade mode | `facade.py` |
  | `check_tools`, `search_tools` | `static_tools.py` |
  | Argument validation and coercion | `validation.py`, `schema.py` |
  | Result rendering, `isError`, structured content | `render.py`, `dispatch.py` |
  | Resources, subscriptions, change polling and invalidation after writes | `resources.py`, `subscriptions.py`, `change_poller.py`, `invalidation.py` |
  | 8 MiB response cap, concurrency limit, cancellation, progress | `transport.py`, `dispatch.py` |
  | Bearer token, DNS-rebinding/Origin check, session guard, `--json-response` / `--stateless-http`, tools page size | `cli.py` |
  | `import_file` | `static_tools.py` |

### Per-session settings (my call)

The bridge takes its modes as process flags, so each client chooses for
itself: `--expose full|facade`, `--lazy`/`--no-lazy` and `--default-groups`,
`--tools-page-size`, `--json-response`, `--stateless-http`, `--project`. One
Ghidra JVM now serves every client, so these become **per-session choices made
at connect time**, with server-wide defaults from the environment (and later
from the #636 settings stack). A direct Streamable HTTP client chooses them as
query parameters on its `/mcp` URL; the launcher takes the same names as
command-line flags and forwards them. Two clients can keep running in
different modes, as they can today.

Facade mode's `ghidra_status` and `ghidra_connect` wrap `list_instances` and
`connect_instance`, which the launcher owns (below). In facade mode the
launcher answers those two facade tools itself as well, so facade spans the
two processes exactly where instance selection does and nowhere else.

### Client side: `ghidra-mcp-stdio.jar` (the launcher)

- A small, dependency-free Java program shipped inside the extension zip and
  run with Ghidra's own JDK. Configuring a client is one `java -jar <path>`
  entry; the docs give the exact path per platform.
- It owns only what cannot live in Ghidra:
  - stdio framing to and from the client;
  - instance discovery and selection — the same rules as the bridge's
    `discovery.py` (scan the socket directories for `ghidra-<pid>.sock`, then
    the TCP range from 8089), including the pin rule that `GHIDRA_MCP_URL`
    outranks a local socket (`url_is_pinned`);
  - `list_instances` and `connect_instance`, which it answers itself and
    splices into the server's `tools/list`;
  - relaying everything else to `/mcp` unchanged, including server-sent
    notifications.
- It holds no tool logic, so a new server tool never needs a launcher release.
- Switching instance mid-session (my call): it initializes a session on the
  new server with the same settings, replays the loaded tool groups and the
  resource subscriptions, and sends the client `tools/list_changed`. That is
  the only session state it keeps; nothing breaks for the user on a switch.

### Debugger tools (decided by Ben)

The 22 bridge proxies (`debugger.py`, forwarding to `GHIDRA_DEBUGGER_URL`) are
not migrated wholesale. Instead:

- The generic capabilities `DebuggerService` (Ghidra's own debugger via
  TraceRmi) lacks are ported into it: **attach/detach**, **non-stopping
  tracing** (the `trace_function` / `trace_stop` / `trace_log` / `trace_list`
  family) and **watchpoints** (`watch_memory` / `watch_stop` / `watch_log`).
- The proxies whose names clash with a `DebuggerService` tool are retired, so
  there is one debugger backend: `status`, `modules`, `set_breakpoint`,
  `remove_breakpoint`, `list_breakpoints`, `registers`, `read_memory`,
  `stack_trace`.
- The rest (`continue`, `step_into`, `step_over`, `resolve_ordinal`,
  `read_args`) are dropped with the bridge (my call, from "port only the
  generic gaps"): `continue` and the steps duplicate `DebuggerService`'s
  `resume` and `step` under other names, and `resolve_ordinal` / `read_args`
  are served by the debugger server in `d2-game-exe` itself.
- `DebuggerService` is GUI-only, so native debugger tools exist on the GUI
  server only, as today.
- The corpus's 18 `debugger_*` cases are rewritten against the native tools
  where a native tool exists; the remainder are an accepted, listed
  difference.

### The Python bridge

- **Frozen while the native server is built** (decided by Ben): bug fixes
  only, so nothing is built twice and the corpus compares against a fixed
  reference.
- **Removed in 8.0** (decided by Ben) by the last PR of this work, after the
  gate passes. That PR deletes `python/bridge_mcp_ghidra/`, its unit tests, the
  wheel and console script and their release/CI steps, and moves what depended
  on the bridge to `/mcp` or the launcher: `tools/bridge_via_tunnel.py` (native
  MCP over HTTP goes through a tunnel as-is), the Docker compose's bridge
  sidecar, the setup guide, README and `CLAUDE.md`.
- 8.0's release notes name the removal as a breaking change, with the
  launcher configuration that replaces each bridge setup.
- Docs and the setup guide lead with the launcher; the bridge moves to a
  "Python bridge (alternative)" section.

### Verification

- Unit tests in Java for the protocol layer and for each behaviour in the
  table, ported from the bridge's tests where they exist.
- `StreamableHttpTransport` in `tests/conformance/mcp_client.py` gets
  implemented, and a stdio transport that launches the jar is added.
- The corpus is **extended** as part of this work (decided by Ben) to cover
  what it cannot see today: lazy groups and `tools/list_changed`, facade mode,
  `tools/list` pagination, resources, subscriptions and invalidation after
  writes, cancellation and progress, the 8 MiB cap, the session guard, and the
  2026-07-28 protocol. Each new case must pass against the (frozen) bridge
  first, so it records today's behaviour rather than the new code's.
- The gate: the full corpus (`read`, `write`, snapshots) run against the
  bridge, against native `/mcp` over HTTP, and against the launcher over stdio.
  The three must match, or each difference is reviewed and accepted in the
  corpus.
- Live check on both servers, and with at least Claude Code and Claude Desktop
  configured through the launcher only, on a machine with no Python on PATH.

## Left to the builder

- How the launcher speaks HTTP over the Unix socket (the JDK's HTTP client does
  not support UDS; a minimal HTTP/1.1 client over `SocketChannel` is the
  expected route) and how it falls back to TCP.
- Package layout for the protocol layer, and whether the launcher is a
  separate Gradle/Maven module or a second jar from the same build.
- How cancellation reaches a running tool body (most service methods are not
  interruptible; at minimum the response must be dropped and the slot freed,
  as the bridge does).
- Which protocol versions to negotiate: every version the bridge accepts
  today, including 2026-07-28, so no client regresses.
- Splitting the work into PRs; the corpus gate applies to the last one.
