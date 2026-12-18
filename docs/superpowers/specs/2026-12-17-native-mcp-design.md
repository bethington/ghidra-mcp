# Native MCP in Ghidra (#114) — design

Status: draft for approval · Preview: 7.4 · Bridge removal: 8.0 ·
Issue: #114 · Date: 2026-12-17, revised 2026-12-18 after design review

## Why

End users should not have to install Python to use Ghidra MCP. Today every
MCP client reaches Ghidra through the Python bridge (`bridge_mcp_ghidra`,
8,216 lines in 22 modules), so a working setup needs a Python interpreter,
`uv` or `pip`, and the bridge wheel, on top of Ghidra itself. That is the one
reason for this work (decided by Ben, 2026-12-17). Lower latency or a smaller
Docker setup may follow, but they are not what this is for and do not decide
any trade-off below.

The end state: launch Ghidra, point the MCP client at it, nothing else to
install or start.

## Goals

- An end user installs the Ghidra extension and points an MCP client at it,
  with nothing else to install.
- It works for the **GUI plugin** and the **headless server** alike. Most end
  users run the GUI plugin, so a headless-only answer would miss the goal (a
  change from #114's "headless first").
- It works with clients that can only start a local process (stdio) and with
  clients that can connect to a URL (Streamable HTTP).
- Same tool surface, same results: the conformance corpus
  (`tests/conformance/`), extended as described below, passes against the
  native server with no drift other than differences reviewed and accepted one
  by one.
- The Python bridge is **removed in 8.0** (decided by Ben), after native MCP
  has shipped beside it as a preview in a 7.x minor and passed the gate.

## Non-goals

- Changing the plain HTTP API on :8089 or the Unix socket (kept, decided by
  Ben). #114 promised publicly that it stays; it is generated from the same
  annotations as the MCP tools, so it costs almost nothing; and fun-doc, the
  integration suite, the deploy/release regression tier and its evidence gate,
  `tools/` scripts and the Docker healthcheck all depend on it.
- New tools or changed tool behaviour. This moves where MCP is spoken, nothing
  else. (The debugger port below is separate work for that reason.)
- Lower latency as a requirement.

## Anti-goals (would make this a failure even if it works)

- A native server that silently behaves differently from the bridge: a missing
  guard, a dropped notification, a different error shape.
- A session that breaks where the bridge's would not (Ghidra restart, tool
  window closed, server restarted).
- A new dependency stack inside Ghidra's JVM that clashes with what Ghidra
  ships.
- A launcher that needs its own install step, its own JRE, or a client config
  that breaks on every Ghidra upgrade.
- Weaker security than the bridge on any transport.
- A client silently writing to a different Ghidra than it meant to.

## Constraints (verified against the code)

- Java 25, Ghidra 12.2. Both servers share one HTTP stack, `McpHttpServer`:
  JDK `com.sun.net.httpserver` on TCP (8089, falling back through the next
  ports) plus a Unix socket `ghidra-<pid>.sock` served by the project's own
  `UdsHttpServer`.
- **The Unix socket cannot stream today.** `UdsHttpExchange` buffers the whole
  response in a `ByteArrayOutputStream`, writes it in `close()` with a fixed
  `Content-Length` and `Connection: close`; `UdsHttpServer` serves one request
  per connection, with no chunked encoding, keep-alive or flush.
- **The GUI server has 3 worker threads** (`ServerManager.GUI_WORKERS = 3`),
  one pool shared by both transports, and tool bodies run on them.
- **The server is replaced, not just restarted, more often than it looks:**
  closing the tool window that owns it (`ServerManager` re-binds to another
  window), Tools > GhidraMCP > Stop/Restart, and a Ghidra restart all stop one
  `McpHttpServer` and start a new one, possibly on a different port.
- Ghidra bundles Gson 2.13.2 and slf4j 1.7.25, and no Jackson. Ghidra does not
  bundle a JDK.
- The official Java MCP SDK (2.2.1) does not fit: its HTTP transports need a
  Jakarta Servlet container; it needs Jackson and slf4j 2.x; its stable server
  stops at protocol 2025-11-25; it has no `tools/list` pagination or
  cancellation handling. (From the SDK's docs and issue tracker, 2026-12-17.)
- The bridge serves two protocol eras: the session-based 2025-11-25 family and
  the **sessionless** 2026-07-28 per-request protocol (`server/discover`,
  `subscriptions/listen`, `resultType`; see `protocol_safety.py`,
  `server.py`, `subscriptions.py`). Much of the protocol handling is done by
  the Python `mcp` SDK and does not appear in the bridge's own code.
- The conformance client (`tests/conformance/mcp_client.py`) implements only
  `tools/list` and `tools/call`, speaks only protocol 2024-11-05, and runs the
  bridge with `--no-lazy`.

## Evidence gathered before planning (2026-12-18)

### Which clients can use a local URL directly

From each vendor's own docs, checked 2026-12-18 (not yet tried against 8089):

| Client | Direct `http://127.0.0.1:8089/mcp` | Config key |
| --- | --- | --- |
| Claude Code | yes, headers supported | `claude mcp add --transport http …` / `.mcp.json` `"type":"http"` |
| Cursor | yes | `mcp.json` `"url"` + `"headers"` |
| VS Code (Copilot) | yes | `.vscode/mcp.json` `"type":"http"` |
| Windsurf | yes | `"serverUrl"` + `"headers"` |
| Cline | yes | `"type":"streamableHttp"` (without it, legacy SSE) |
| Continue | yes | `type: streamable-http` |
| Zed | yes (only https examples) | `context_servers` `"url"` |
| Codex CLI | yes | `[mcp_servers.x] url = …`, `bearer_token_env_var` |
| Gemini CLI | yes | `"httpUrl"` (`"url"` means SSE) |
| **Claude Desktop** | **no** | custom connectors connect from Anthropic's cloud and cannot reach 127.0.0.1; `claude_desktop_config.json` documents stdio only, and a user report says a `url` entry wiped the section |

Consequence: **the URL is the main path for most clients, and the launcher is
required for Claude Desktop**, likely the largest single group of end users.
Both stay in scope. "Copy MCP client config" offers a per-client choice and
emits each client's own key names (`url`, `serverUrl`, `httpUrl`,
`"type":"http"`, `"type":"streamableHttp"`), since they differ.

### Streaming spike on the JDK HTTP server

A throwaway single-file server (`com.sun.net.httpserver`, virtual-thread
executor, Gson, ~150 lines, hand-written protocol) was driven by the official
Python MCP SDK client (`mcp` 1.28.1, Streamable HTTP), negotiating protocol
2025-11-25. Results:

- `initialize`, session header, `tools/list`, `tools/call` all interoperate.
- A `tools/call` answered as an SSE stream (`sendResponseHeaders(200, 0)`,
  chunked, flush per event) delivered **8 progress notifications 1.00 s apart
  in real time**, then the result: no buffering.
- The client's GET stream received a server-pushed `tools/list_changed` and
  stayed open ~85 s, including 40 s with no traffic.
- A call that wrote **nothing for 45 s** completed normally: the JDK server's
  defaults (`sun.net.httpserver.idleInterval` and `maxRspTime` unset) do not
  close an active or silent response.
- Found: the server notices a vanished client only when it next writes, so the
  spike's GET handler outlived the client's `DELETE`. The real implementation
  must end a session's streams on `DELETE` and write a periodic SSE comment
  heartbeat so dead streams are detected and their threads freed.

The hand-written-protocol choice and the JDK server hold. The risk that
remains is the Unix socket, which the spike did not touch (see Transport
groundwork).

## Approaches considered

1. **Native `/mcp` in `McpHttpServer` plus a small Java stdio launcher.**
   *Chosen by Ben.* Real native MCP for GUI and headless; every client works;
   the launcher runs on Java the user already has. Cost: the bridge's
   behaviour is rebuilt in Java, which is why the corpus gate exists.
2. **Native `/mcp` only, no launcher.** Only clients that can reach a local
   HTTP server without an extra tool would work; unverified for Claude Desktop
   and Cursor.
3. **Ship the Python bridge as standalone per-platform executables**
   (PyInstaller or a bundled uv Python). No rewrite, but not native MCP; three
   platform builds to sign; unsigned PyInstaller executables are commonly
   flagged by Windows antivirus. The fallback if approach 1 stalls: if the
   preview has not passed the gate by the time 8.0 is otherwise ready, 8.0
   ships without removing the bridge rather than with a half-finished native
   server (my call).

## Design

### Shape

```text
MCP client ──stdio──▶ ghidra-mcp-stdio.jar ──HTTP (UDS, else TCP)──▶ /mcp ┐
MCP client ──Streamable HTTP──────────────────────────────────────▶ /mcp ┤ McpHttpServer
scripts, fun-doc ──plain HTTP─────────────────────────────────▶ /<tool> ┘ (GUI or headless)
```

### Transport groundwork (first server PRs)

- **Streaming on the Unix socket.** `UdsHttpServer` / `UdsHttpExchange` gain
  chunked responses, flush and keep-alive, with their own tests. This lands
  before `/mcp`: the launcher prefers the socket, and without streaming stdio
  users would lose `tools/list_changed`, `resources/updated` and the progress
  heartbeat that keeps a long call alive past a client's idle timer
  (`registry.py`).
- **`/mcp` gets its own executor** (virtual threads), separate from the
  3-thread GUI pool, so open streams never starve plain routes, `ping` or
  `notifications/cancelled`. Tool execution through `/mcp` is bounded by a
  semaphore, default 4 like the bridge's `GHIDRA_MCP_MAX_CONCURRENT_REQUESTS`.
  Long-lived streams are excluded from the activity and slow-request
  accounting and are closed promptly on `stop()`. Streams end on the session's
  `DELETE` and carry a periodic SSE comment heartbeat, because a write is the
  only way the JDK server learns a client has gone (found in the spike).
- `/mcp` is matched exactly on both transports (the Unix socket's prefix
  matching must not route `/mcpX` to it).

### Server side: the `/mcp` endpoint (in Ghidra's JVM)

- MCP's JSON-RPC and the Streamable HTTP transport are **written by hand on the
  existing HTTP server with Gson**, not taken from the Java SDK (my call, see
  Constraints).
- The protocol surface is listed per version and tested against the MCP
  specification as well as through the corpus:
  - 2025-11-25 family: `initialize`, `notifications/initialized`, `ping`,
    `tools/list` (paginated), `tools/call`, `resources/list`,
    `resources/templates/list`, `resources/read`, `resources/subscribe` /
    `unsubscribe`, `notifications/tools/list_changed`,
    `notifications/resources/updated`, `notifications/cancelled`,
    `notifications/progress`; GET stream for server-sent messages; session id
    header; `MCP-Protocol-Version` header.
  - 2026-07-28: the per-request protocol as the bridge serves it today,
    including `server/discover`, `subscriptions/listen` and `resultType`.
  - Every version the bridge negotiates today is accepted, so no client
    regresses. The builder confirms the exact list from the bridge and the
    Python SDK it pins.
- Tools come from the same `AnnotationScanner` that builds `/mcp/schema`. A
  `tools/call` dispatches in-process to the same handler the plain route uses.
  Hand-registered routes are not reachable that way today: `/open_project` is a
  raw `HttpExchange` handler, and `/check_connection`, `/mcp/health` and
  `/mcp/schema` are advertised as tools through `ManualToolDescriptors`. The
  builder converts `/open_project` to an `@McpTool` (or adds an in-memory
  exchange adapter) and keeps the identity routes callable as tools, as they
  are through the bridge.
- In-process calls get the **per-endpoint timeouts** the bridge applies today
  (`dispatch.py`), so a hung decompile returns an error instead of hanging the
  call forever.
- **Sessions live outside `McpHttpServer`** (in `ServerManager` or another
  JVM-wide holder), so closing a tool window or Stop/Restart does not lose
  them. A Ghidra restart still does; the launcher covers that (below), and URL
  clients re-initialize on a 404 as the MCP specification requires.
- `serverInfo` carries the instance's pid, project and server kind.
- **Project check:** `/mcp?project=<name>` is checked against the instance's
  project at initialize (and on every request in the sessionless protocol) and
  fails closed on a mismatch — the check the bridge's `connect.py` does today.
  This is what stops a URL client from writing to whichever Ghidra holds 8089
  after a restart.

### What moves from the bridge

The bridge module is the specification and its unit tests are the first source
of Java test cases. Before implementation the builder walks **every** module
and its tests and completes this table; the rows below are known, not
exhaustive.

| Behaviour | Bridge module today | Native home |
| --- | --- | --- |
| Lazy tool groups, `list_tool_groups` / `load_tool_group` / `unload_tool_group`, `tools/list_changed` | `registry.py`, `static_tools.py` | server (per session) |
| Expose modes: full, facade, hybrid | `facade.py`, `cli.py` | server (per session) |
| `check_tools`, `search_tools` | `static_tools.py` | server |
| Argument validation and coercion, incl. `batch_set_comments` | `validation.py`, `schema.py`, `dispatch.py` | server |
| Result rendering, `isError`, structured content | `render.py`, `dispatch.py` | server |
| Resources, subscriptions, change polling, invalidation after writes | `resources.py`, `subscriptions.py`, `change_poller.py`, `invalidation.py` | server |
| 8 MiB response cap, concurrency limit, per-endpoint timeouts, cancellation, progress | `transport.py`, `dispatch.py` | server |
| Capability negotiation, both protocol eras | `server.py`, `state.py`, `protocol_safety.py` | server |
| Bearer token, Origin check, session guard, JSON-response / stateless options, page size | `cli.py` | server |
| Project verification, fail closed | `connect.py` | server (`?project=`) and launcher |
| `import_file` | `static_tools.py` | server |
| Instance discovery and pinning, `list_instances`, `connect_instance` | `discovery.py`, `static_tools.py` | launcher |
| Debugger proxies | `debugger.py` | see Debugger tools |

### Per-session settings (my call)

The bridge takes its modes as process flags (`--expose full|facade|hybrid`,
`--lazy`/`--no-lazy`, `--default-groups`, `--tools-page-size`,
`--json-response`, `--stateless-http`, `--project`), so each client chooses for
itself. One Ghidra JVM now serves every client, so:

- For **session-based** protocol versions they are per-session choices made at
  initialize, with server-wide defaults from the environment (later from the
  #636 settings stack). A URL client sets them as query parameters on its
  `/mcp` URL; the launcher takes the same names as flags and forwards them.
- For the **sessionless** 2026-07-28 protocol there is no session to hold
  them, so the per-client state (loaded groups, expose mode) lives in the
  launcher, which presents the right tool list to its client; URL clients on
  that protocol get the server defaults.
- **Security settings are never URL parameters.** Nothing in the URL can turn
  sessions or guards off; `stateless`/`json-response` are server-side settings
  only.
- In facade mode the launcher answers `ghidra_status` and `ghidra_connect`
  itself, since it owns instance selection; facade spans the two processes
  exactly there and nowhere else.

### Client side: `ghidra-mcp-stdio.jar` (the launcher)

- A small, dependency-free Java program shipped in the extension zip,
  **compiled for Java 17** so an older `java` still runs it.
- **Tools > GhidraMCP > Copy MCP client config** writes a ready-made client
  entry to the clipboard with absolute paths: Ghidra's running `java.home` and
  the launcher jar. Ghidra copies the jar on start to a location that does not
  change with the Ghidra version (under the user's Ghidra settings
  directory, not the versioned extension folder), so a Ghidra upgrade does not
  break client configs. The menu item also shows the `/mcp` URL for URL
  clients.
- It owns only what cannot live in Ghidra:
  - stdio framing to and from the client;
  - instance discovery with the bridge's rules (`discovery.py`): scan the
    socket directories for `ghidra-<pid>.sock`, then the TCP range from 8089.
    **A local socket wins over `GHIDRA_MCP_URL`** unless
    `GHIDRA_MCP_PIN_URL=1`, which makes `GHIDRA_MCP_URL` the only target
    (`url_is_pinned`);
  - `list_instances` and `connect_instance`, answered locally and spliced into
    the server's `tools/list`;
  - the project check from `connect.py`, fail closed;
  - relaying everything else to `/mcp` unchanged, including server-sent
    messages; per-client state for the sessionless protocol (above).
- Prefers the Unix socket; falls back to TCP. Both stream (see groundwork).
- **Reconnect is one code path:** an instance switch, a 404 for an unknown
  session, or a dropped connection all do the same thing — initialize on the
  (new) server with the same settings, replay loaded groups and resource
  subscriptions, send the client `tools/list_changed`. A Ghidra restart is
  therefore invisible to a stdio client, as it is with the bridge today.
- It holds no tool logic, so a new server tool never needs a launcher release.

### Security of `/mcp`

- Same auth guard as every route, plus: require `Content-Type:
  application/json` on POST and a matching `Accept`; an **exact** Origin
  allow-list (not "any loopback origin"); proper answers to CORS preflight,
  including when a token is set, so browser clients such as MCP Inspector
  keep working.
- The bridge's own inbound token (`GHIDRA_MCP_INBOUND_TOKEN`) goes away with
  the bridge; Ghidra's `GHIDRA_MCP_AUTH_TOKEN` is the one token. The docs show
  how to set it for a GUI started from a shortcut.
- The bridge's security tests (`tests/unit/test_bridge_cli.py`) are ported to
  Java.

### Debugger tools (decided by Ben; separate work, not on the gate)

- Port the generic capabilities `DebuggerService` lacks: attach/detach,
  non-stopping tracing, watchpoints. These are new tools, so this is its own
  work stream and does not block the bridge removal.
- Retire the bridge proxies whose names clash with `DebuggerService`
  (`status`, `modules`, `set_breakpoint`, `remove_breakpoint`,
  `list_breakpoints`, `registers`, `read_memory`, `stack_trace`); the rest
  (`continue`, `step_into`, `step_over`, `resolve_ordinal`, `read_args`) go
  with the bridge (my call).
- Consequence to state in the 8.0 notes: if the port has not landed by 8.0,
  attach, tracing and watchpoints are unavailable through MCP until it does.
- `DebuggerService` is GUI-only. Ghidra's own Windows debugger agent (dbgeng)
  is Python, so debugger users still need Python for that agent, whatever MCP
  does.
- The corpus's 18 `debugger_*` cases are rewritten against native tools where
  one exists; the rest are a listed, accepted difference.

### The Python bridge

- **Frozen** from the start of this work (decided by Ben): bug fixes only.
- **7.4 preview** (7.3 is already scoped; decided by Ben): native `/mcp` and
  the launcher ship beside the bridge, marked preview. Docs lead with the
  bridge; native is opt-in.
- **Preview feedback** (decided by Ben):
  - one pinned GitHub issue, "Native MCP preview feedback", linked from the
    release notes, the README and the "Copy MCP client config" dialog, so
    reports land in one place; any text posted there by the agent goes
    through reviewed posting;
  - a short "Try the native MCP preview" section in the README: what it is,
    how to configure a client with the menu item, how to go back to the
    bridge, and where to report;
  - the 8.0 removal proceeds only after the preview has been out for at least
    one release cycle and its open reports are triaged (my call on the
    threshold).
- **8.0:** once the gate passes, the last PR deletes `python/bridge_mcp_ghidra/`,
  its unit tests, the wheel and console script and their CI/release steps, and
  moves what depended on it: `tools/bridge_via_tunnel.py` (a port forward plus
  the `/mcp` URL), the Docker compose's bridge sidecar, the setup guide,
  README and `CLAUDE.md`. The 8.0 notes name the removal as a breaking change
  with the launcher configuration that replaces each bridge setup.

### Cleanup that ships with the removal (decided by Ben, 2026-12-18)

"JVM-only" holds for end users, not the repository: `tools/` (9,548 lines:
`tools.setup`, the release gate, the audits) and the Python test tiers stay as
maintainer tooling and are not ported.

**Removal work** (mechanical, all in the 8.0 removal):

- Delete `python/bridge_mcp_ghidra/`, `docker/Dockerfile.bridge`, the
  compose bridge sidecar and `tools/bridge_via_tunnel.py`; drop the wheel build
  and the wheel install text from `release.yml`, `pre-release.yml` and
  `ghidra-mcp-setup.ps1`.
- Drop or port the 28 of 56 `tests/unit/` files that import the bridge.
- Cut over the six `tools/` files that reach into it: `setup/spawn.py`
  (spawn command list), `setup/version_bump.py` (stamps the bridge version),
  `release_evidence.py` (fingerprints `python/bridge_mcp_ghidra`),
  `gen_readme_api_reference.py` (imports the static tool names),
  `mcp_http.py` (imports the bridge's key names), `setup/ghidra.py` (looks
  for the wheel).
- Retire the offline HTTP tier (`tests/offline/` fake server and replay
  plugin, and its CI job): it exists to prove the bridge speaks the protocol.
  The AST check of integration-test calls
  (`tests/unit/test_integration_call_contract.py`) stays.

**Cleanup enabled by it:**

1. **Python is dev tooling only.** CI's 3.10–3.13 matrix and the Windows
   Python job collapse to one version; `pyproject.toml` stops being a
   published package (`ghidra-mcp-bridge`, console script, hatch wheel
   targets) and becomes a dev-only project.
2. **Docker.** The single-instance compose becomes one container. The
   multi-instance compose, which deliberately has no MCP today (the bridge
   must share one container's loopback, and a scaled service has none),
   serves `/mcp` through its existing nginx, so scaled headless gets MCP for
   the first time. nginx must pass SSE unbuffered and keep a session on one
   backend (sticky routing on `Mcp-Session-Id`).
3. **Configuration and groups in Java.** The bridge's environment variables
   move into Ghidra through #636's settings stack (also 8.0), so no setting
   has two homes. `CORE_GROUPS` moves next to the `category` annotation, and
   `tools/audit_endpoint_categories.py` shrinks to match. Once native passes
   the gate, the corpus snapshots are re-baselined against it and the
   corpus's bridge transport is deleted.
4. **`ghidra-mcp-setup.ps1` (1,331 lines).** Measure how much duplicates
   `tools.setup` or served only the bridge (Python discovery, `uv sync`, the
   wheel build), then retire it or cut it to what is unique. Its Pester tests
   and doc references move with it.

### Maven removal (decided by Ben; separate stream, not on the gate)

8.0 also builds with Gradle only. This runs as its own PRs, independent of the
bridge gate: Gradle forms for the three Maven-only items (the endpoint-catalog
regenerator, which needs `-Dregenerate` forwarded to the test JVM; the JaCoCo
coverage gate; the `headless` and `docker` profiles), CI and release
workflows moved to Gradle, then `pom.xml`, `tools/setup/maven.py` and the
`install-file` steps deleted, and `CLAUDE.md`'s two-backend sections rewritten.

### Verification

- **First PR: the conformance client is rewritten** before any native code.
  It gains notifications, resources and subscriptions, cancellation and
  progress, pagination, sessions, and both protocol eras, and the corpus is
  extended (decided by Ben) to cover lazy groups and `tools/list_changed`,
  facade and hybrid modes, pagination, resources and invalidation after writes,
  cancellation and progress, the 8 MiB cap, the session guard, the project
  check, and the 2026-07-28 protocol. Every new case passes against the frozen
  bridge first, so it records today's behaviour, not the new code's.
- Java unit tests for the protocol layer, transport groundwork and each
  behaviour in the table, ported from the bridge's tests where they exist.
- **`/mcp` in CI** (decided by Ben). The corpus needs a live Ghidra and no
  self-hosted runner exists, so the gate alone would catch `/mcp` regressions
  only when someone runs it by hand. The real-Ghidra tier
  (`src/test/java/com/xebyte/core/*GhidraTest.java`, `ProgramBuilder`, no
  running Ghidra) therefore starts an `McpHttpServer` in-process with the core
  services over a built program and drives `/mcp` through a real socket, on
  TCP and the Unix socket: initialize and negotiation for each protocol
  version, `tools/list` paging, `tools/call`, a streamed progress
  notification, cancellation, the session store surviving a server
  stop/start, the project check, and the security rules (Origin, content
  type, preflight, token). These classes live in `com.xebyte.core` so CI's
  test glob selects them.
- The gate: the full corpus against the bridge, native `/mcp` over HTTP, and
  the launcher over stdio (Unix socket and TCP). All must match, or each
  difference is reviewed and accepted in the corpus.
- Restart checks: close the owning tool window, Stop/Restart the server, and
  restart Ghidra mid-session; a stdio client continues with its groups
  loaded, a URL client re-initializes.
- Live check on both servers, with Claude Code and Claude Desktop configured
  through "Copy MCP client config" only, on a machine with **no Python and no
  suitable `java` on PATH**.

### PR order

1. Conformance client rewrite and corpus extension (passes against the bridge).
2. Unix socket streaming; `/mcp` executor and stream accounting.
3. `/mcp` protocol layer, session store, security rules, project check.
4. Behaviour parity, table row by row.
5. Launcher and "Copy MCP client config". → **7.4 preview release.**
6. Bridge removal, the cleanup above, and doc moves. → **8.0.**

The debugger port and the Maven removal run separately and land whenever they
are ready.

## Left to the builder

- How the launcher speaks HTTP over the Unix socket (the JDK's HTTP client does
  not support UDS; a minimal HTTP/1.1 client over `SocketChannel`).
- Package layout, and whether the launcher is a separate module or a second
  jar from the same build.
- How cancellation reaches a running tool body (most service methods are not
  interruptible; at minimum the response is dropped and the slot freed, as the
  bridge does).
- The exact copy location for the launcher jar, within the rule above.
- Splitting step 4 into reviewable PRs.
